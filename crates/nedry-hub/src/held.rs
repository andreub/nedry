//! Which passkeys each host trusts, as the host says. With it the page knows where nobody can approve, and nobody removes
//! the last passkey of a host. It is only a courtesy: the host itself refuses to lose its last one.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use nedry_approval::{Site, check_endorsement};
use nedry_core::{Endorsement, HubMessage};

use crate::history::What;
use crate::identity::Peer;
use crate::list::from_our_page;
use crate::passkeys::seen_by_the_browser;
use crate::push::write_private;
use crate::{Hub, Shared, lock};

const MAX_HELD: usize = 200;
/// How long the phone waits for the hosts.
const PATIENCE: Duration = Duration::from_secs(3);

#[derive(Default)]
pub struct Held {
    file: Option<PathBuf>,
    all: Mutex<BTreeMap<String, Vec<String>>>,
}

impl Held {
    /// The hosts say it again when they connect, so a broken file does not stop the hub.
    pub fn load(data: Option<&Path>) -> Self {
        let file = data.map(|d| d.join("held.json"));
        let read = file.as_ref().and_then(|f| std::fs::read(f).ok());
        let all = read.and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default();
        Held { file, all: Mutex::new(all) }
    }

    fn change(&self, change: impl FnOnce(&mut BTreeMap<String, Vec<String>>)) {
        let mut all = lock(&self.all);
        change(&mut all);
        let Some(file) = &self.file else { return };
        let saved = serde_json::to_vec(&*all).map_err(std::io::Error::other).and_then(|bytes| write_private(file, &bytes));
        if let Err(e) = saved {
            eprintln!("nedry-hub: {}: {e}", file.display());
        }
    }

    /// `None` if that host has not said it: it is older, or has not connected yet.
    pub fn of(&self, host: &str) -> Option<Vec<String>> {
        lock(&self.all).get(host).cloned()
    }

    pub fn without(&self, host: &str) {
        self.change(|all| drop(all.remove(host)));
    }
}

/// The IDs of the passkeys that a host trusts now.
pub async fn report(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    Json(ids): Json<Vec<String>>,
) -> StatusCode {
    let host = match hub.host(&headers, peer).await {
        Ok((host, _)) => host,
        Err(status) => return status,
    };
    if ids.len() > MAX_HELD {
        return StatusCode::BAD_REQUEST;
    }
    hub.held.change(|all| drop(all.insert(host, ids)));
    StatusCode::OK
}

impl Hub {
    /// The hosts that would be left without any passkey, counting the ones that are on their way out.
    pub fn only_on(&self, id: &str) -> Vec<String> {
        let held = lock(&self.held.all).clone();
        let last = |(host, ids): &(String, Vec<String>)| {
            ids.iter().any(|i| i == id) && !ids.iter().any(|i| i != id && !self.removals.leaving(i, host))
        };
        held.into_iter().filter(last).map(|(host, _)| host).collect()
    }
}

/// Somebody accepts another passkey, with one that the hosts trust already. It goes to the connected hosts that trust the
/// one that signs, and each one checks it again. Answers with the hosts that took it.
pub async fn endorse(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    Json(mut endorsement): Json<Endorsement>,
) -> Result<Json<Vec<String>>, StatusCode> {
    if !from_our_page(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    let Ok(here) = hub.viewer(peer).await else { return Err(StatusCode::FORBIDDEN) };
    let (origin, rp_id) = seen_by_the_browser(&headers);
    let (_, signer) = hub.passkeys.find(&endorsement.by.assertion.credential_id).ok_or(StatusCode::FORBIDDEN)?;
    let same_keys = (&signer.es256, &signer.mldsa65) == (&endorsement.by.es256, &endorsement.by.mldsa65);
    let id = endorsement.passkey.assertion.credential_id.clone();
    // What was registered here, whatever the page sends.
    (endorsement.device, endorsement.passkey) = hub.passkeys.find(&id).ok_or(StatusCode::NOT_FOUND)?;
    if !same_keys || check_endorsement(&endorsement, &Site { origin: &origin, rp_id: &rp_id }).is_err() {
        return Err(StatusCode::FORBIDDEN);
    }
    let signer = endorsement.by.assertion.credential_id.clone();
    let mut line = serde_json::to_vec(&HubMessage::Trust { endorsement: Box::new(endorsement) })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    line.push(b'\n');
    let has = |host: &str, id: &String| hub.held.of(host).is_some_and(|ids| ids.contains(id));
    let streams: Vec<_> = lock(&hub.streams).iter().map(|(h, s)| (h.clone(), s.clone())).collect();
    let mut asked = Vec::new();
    for (host, stream) in streams {
        if has(&host, &signer) && !has(&host, &id) && stream.try_send(line.clone().into()).is_ok() {
            asked.push(host);
        }
    }
    // In its own task, so that it is written down also if the phone leaves.
    let work = tokio::spawn(async move {
        let has = |host: &String| hub.held.of(host).is_some_and(|ids| ids.contains(&id));
        let start = tokio::time::Instant::now();
        while start.elapsed() < PATIENCE && !asked.iter().all(has) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        asked.retain(has);
        if !asked.is_empty() {
            hub.note(What::HostTrusts, &asked.join(", "), &here.name);
        }
        asked
    });
    work.await.map(Json).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}
