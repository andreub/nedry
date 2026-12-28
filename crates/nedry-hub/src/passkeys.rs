//! The passkeys that people created here, once for every host. The hub only keeps their public keys, and being here gives
//! nothing on a host: each one trusts a passkey only after a pairing.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode, header};
use nedry_approval::{Site, check_passkey};
use nedry_core::{NewPasskey, fingerprint, unb64};
use serde::{Deserialize, Serialize};

use crate::history::What;
use crate::identity::Peer;
use crate::list::from_our_page;
use crate::push::write_private;
use crate::{Shared, lock};

const MAX_PASSKEYS: usize = 20;

#[derive(Clone, Serialize, Deserialize)]
struct Stored {
    /// Name of the device that created it.
    device: String,
    created_at: u64,
    passkey: NewPasskey,
}

/// What the pages show.
#[derive(Serialize)]
pub struct Shown {
    id: String,
    device: String,
    created_at: u64,
    fingerprint: String,
    es256: String,
}

pub struct Passkeys {
    /// `None` without a data folder: then nobody can create one.
    file: Option<PathBuf>,
    all: Mutex<Vec<Stored>>,
}

impl Passkeys {
    pub fn load(data: Option<&Path>) -> Result<Self, String> {
        let file = data.map(|d| d.join("passkeys.json"));
        let all = match file.as_ref().map(std::fs::read) {
            Some(Ok(bytes)) => serde_json::from_slice(&bytes).map_err(|e| format!("passkeys.json: {e}"))?,
            Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("passkeys.json: {e}")),
            _ => Vec::new(),
        };
        Ok(Passkeys { file, all: Mutex::new(all) })
    }

    pub fn shown(&self) -> Vec<Shown> {
        let show = |s: &Stored| {
            let (id, bytes) = (&s.passkey.assertion.credential_id, |t: &str| unb64(t).unwrap_or_default());
            Shown {
                id: id.clone(),
                device: s.device.clone(),
                created_at: s.created_at,
                es256: s.passkey.es256.clone(),
                fingerprint: fingerprint(id, &bytes(&s.passkey.es256), &bytes(&s.passkey.mldsa65)),
            }
        };
        lock(&self.all).iter().map(show).collect()
    }

    /// The keys of a passkey that is here, and the device that created it.
    pub fn find(&self, id: &str) -> Option<(String, NewPasskey)> {
        let all = lock(&self.all);
        all.iter().find(|s| s.passkey.assertion.credential_id == id).map(|s| (s.device.clone(), s.passkey.clone()))
    }

    /// Saves the list as `change` leaves it, or keeps the old one if it says no.
    fn change(&self, change: impl FnOnce(&mut Vec<Stored>) -> Result<(), StatusCode>) -> StatusCode {
        let Some(file) = &self.file else { return StatusCode::NOT_FOUND };
        let mut all = lock(&self.all);
        let mut next = all.clone();
        if let Err(status) = change(&mut next) {
            return status;
        }
        let saved = serde_json::to_vec(&next).map_err(std::io::Error::other).and_then(|bytes| write_private(file, &bytes));
        if let Err(e) = saved {
            eprintln!("nedry-hub: {}: {e}", file.display());
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
        *all = next;
        StatusCode::OK
    }
}

/// Origin and name of this hub, as the browser sees them. Call it only after `from_our_page`.
pub fn seen_by_the_browser(headers: &HeaderMap) -> (String, String) {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or_default();
    (format!("https://{host}"), host.split(':').next().unwrap_or_default().to_owned())
}

pub async fn add(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    Json(passkey): Json<NewPasskey>,
) -> StatusCode {
    if !from_our_page(&headers) {
        return StatusCode::FORBIDDEN;
    }
    let Ok(device) = hub.viewer(peer).await else { return StatusCode::FORBIDDEN };
    let (origin, rp_id) = seen_by_the_browser(&headers);
    if check_passkey(&passkey, &Site { origin: &origin, rp_id: &rp_id }).is_err() {
        return StatusCode::BAD_REQUEST;
    }
    let created_at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let name = device.name.clone();
    let status = hub.passkeys.change(|all| {
        let known = all.iter().any(|s| s.passkey.assertion.credential_id == passkey.assertion.credential_id);
        if known || all.len() >= MAX_PASSKEYS {
            return Err(StatusCode::CONFLICT);
        }
        all.push(Stored { device: device.name, created_at, passkey });
        Ok(())
    });
    if status == StatusCode::OK {
        hub.note(What::PasskeyCreated, &name, &name);
    }
    status
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Which {
    id: String,
}

/// New hosts will not see it. The ones that trust it already go on until their admin removes it there.
pub async fn remove(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    Json(Which { id }): Json<Which>,
) -> StatusCode {
    if !from_our_page(&headers) {
        return StatusCode::FORBIDDEN;
    }
    let Ok(here) = hub.viewer(peer).await else { return StatusCode::FORBIDDEN };
    let name = hub.passkeys.find(&id).map(|(device, _)| device).unwrap_or_default();
    let status = hub.passkeys.change(|all| {
        let before = all.len();
        all.retain(|s| s.passkey.assertion.credential_id != id);
        if all.len() == before { Err(StatusCode::NOT_FOUND) } else { Ok(()) }
    });
    if status == StatusCode::OK {
        hub.note(What::PasskeyRemoved, &name, &here.name);
    }
    status
}
