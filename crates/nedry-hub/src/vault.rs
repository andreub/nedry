//! What the page that gives access keeps between visits. That page encrypts it with its own passkey, so this hub only stores
//! it: it can lose it, but not read it nor change it.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use nedry_core::unb64;
use serde::{Deserialize, Serialize};

use crate::identity::Peer;
use crate::list::from_our_page;
use crate::push::write_private;
use crate::{Shared, lock};

const MAX_BYTES: usize = 128 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vault {
    /// Address of the page that can open it.
    page: String,
    vault: String,
}

/// The part that is not encrypted.
#[derive(Deserialize)]
struct Outside {
    keys: std::collections::BTreeMap<String, String>,
}

impl Vault {
    /// The passkeys that open it. `None` if it is something else.
    fn passkeys(&self) -> Option<Vec<String>> {
        let outside: Outside = serde_json::from_slice(&unb64(&self.vault)?).ok()?;
        Some(outside.keys.into_keys().collect()).filter(|k: &Vec<String>| !k.is_empty())
    }
}

#[derive(Default)]
pub struct Kept {
    file: Option<PathBuf>,
    now: Mutex<Option<Vault>>,
}

impl Kept {
    pub fn load(data: Option<&Path>) -> Result<Self, String> {
        let file = data.map(|d| d.join("access.json"));
        let now = match file.as_ref().map(std::fs::read) {
            Some(Ok(bytes)) => Some(serde_json::from_slice(&bytes).map_err(|e| format!("access.json: {e}"))?),
            Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("access.json: {e}")),
            _ => None,
        };
        Ok(Kept { file, now: Mutex::new(now) })
    }
}

pub async fn show(State(hub): Shared, ConnectInfo(peer): ConnectInfo<Peer>) -> Response {
    if hub.viewer(peer).await.is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let now = lock(&hub.vault.now).clone();
    now.map_or_else(|| StatusCode::NO_CONTENT.into_response(), |v| Json(v).into_response())
}

/// A new version. It has to be of the same page and open with one of the same passkeys, so a mistake or another web page cannot
/// put something else in its place. To start again, somebody removes the file.
pub async fn keep(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    Json(new): Json<Vault>,
) -> StatusCode {
    if !from_our_page(&headers) || hub.viewer(peer).await.is_err() {
        return StatusCode::FORBIDDEN;
    }
    // Without a place to keep it, saying yes would lose the key of the App at the next start.
    let Some(file) = &hub.vault.file else { return StatusCode::NOT_IMPLEMENTED };
    let fits = new.vault.len() <= MAX_BYTES && new.page.len() <= 300 && new.page.starts_with("https://");
    let Some(passkeys) = new.passkeys().filter(|_| fits) else { return StatusCode::BAD_REQUEST };
    let mut now = lock(&hub.vault.now);
    if let Some(old) = now.as_ref() {
        let known = old.passkeys().unwrap_or_default();
        if old.page != new.page || !passkeys.iter().any(|k| known.contains(k)) {
            return StatusCode::CONFLICT;
        }
    }
    let saved = serde_json::to_vec(&new).map_err(std::io::Error::other).and_then(|bytes| write_private(file, &bytes));
    if let Err(e) = saved {
        eprintln!("nedry-hub: {}: {e}", file.display());
        return StatusCode::INTERNAL_SERVER_ERROR;
    }
    *now = Some(new);
    StatusCode::OK
}
