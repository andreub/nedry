//! Passkeys that somebody removed here and that the hosts must forget too. This hub only carries the signed order: each
//! host checks it with the keys that it has, so a hub that lies cannot take the passkey of anybody away.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use nedry_core::{HubMessage, Removal};
use serde::{Deserialize, Serialize};

use crate::identity::Peer;
use crate::push::write_private;
use crate::{Hub, Shared, lock};

/// How long the phone waits for the hosts that are connected.
const PATIENCE: Duration = Duration::from_secs(3);

#[derive(Clone, Serialize, Deserialize)]
struct Pending {
    removal: Removal,
    /// Name of the device that created the passkey.
    device: String,
    /// The hosts that have not forgotten it. True if the host said no, so it has to be done there.
    hosts: BTreeMap<String, bool>,
}

/// What the page shows.
#[derive(Serialize)]
pub struct Shown {
    device: String,
    /// They will do it when they connect.
    waiting: Vec<String>,
    /// Somebody has to do it on them.
    refused: Vec<String>,
}

#[derive(Default)]
pub struct Removals {
    file: Option<PathBuf>,
    all: Mutex<Vec<Pending>>,
    /// Taken from the first check to the end, or two removals at once could take the last two passkeys of a host.
    pub turn: Mutex<()>,
}

impl Removals {
    pub fn load(data: Option<&Path>) -> Result<Self, String> {
        let file = data.map(|d| d.join("removals.json"));
        let all = match file.as_ref().map(std::fs::read) {
            Some(Ok(bytes)) => serde_json::from_slice(&bytes).map_err(|e| format!("removals.json: {e}"))?,
            Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("removals.json: {e}")),
            _ => Vec::new(),
        };
        Ok(Removals { file, all: Mutex::new(all), turn: Mutex::default() })
    }

    /// Changes the list and saves it, or leaves it as it was. What has nothing left goes away.
    fn change(&self, change: impl FnOnce(&mut Vec<Pending>)) -> bool {
        let mut all = lock(&self.all);
        let mut next = all.clone();
        change(&mut next);
        next.retain(|p| !p.hosts.is_empty());
        if let Some(file) = &self.file {
            let saved = serde_json::to_vec(&next).map_err(std::io::Error::other).and_then(|bytes| write_private(file, &bytes));
            if let Err(e) = saved {
                eprintln!("nedry-hub: {}: {e}", file.display());
                return false;
            }
        }
        *all = next;
        true
    }

    /// The passkey stayed here after all.
    pub fn undo(&self, id: &str) {
        self.change(|all| all.retain(|p| p.removal.id != id));
    }

    pub fn shown(&self) -> Vec<Shown> {
        let some = |p: &Pending, refused: bool| p.hosts.iter().filter(|(_, r)| **r == refused).map(|(h, _)| h.clone()).collect();
        lock(&self.all)
            .iter()
            .map(|p| Shown { device: p.device.clone(), waiting: some(p, false), refused: some(p, true) })
            .collect()
    }

    /// That passkey is on its way out of that host.
    pub fn leaving(&self, id: &str, host: &str) -> bool {
        lock(&self.all).iter().any(|p| p.removal.id == id && p.hosts.get(host) == Some(&false))
    }

    /// That host is not here any more, so nobody will ask it.
    pub fn without(&self, host: &str) {
        self.change(|all| all.iter_mut().for_each(|p| p.hosts.retain(|h, _| h != host)));
    }

    /// What a host has not done yet, as it goes in its stream.
    pub fn lines(&self, host: &str) -> Vec<Bytes> {
        let line = |p: &Pending| {
            let mut line = serde_json::to_vec(&HubMessage::Forget { removal: Box::new(p.removal.clone()) }).ok()?;
            line.push(b'\n');
            Some(line.into())
        };
        lock(&self.all).iter().filter(|p| p.hosts.get(host) == Some(&false)).filter_map(line).collect()
    }
}

impl Hub {
    /// Writes down that every host has to forget it. False if it could not be saved.
    pub fn order(&self, removal: Removal, device: String) -> bool {
        let id = removal.id.clone();
        let hosts: BTreeMap<String, bool> = self.known_hosts().into_iter().map(|h| (h.name, false)).collect();
        self.removals.change(|all| {
            all.retain(|p| p.removal.id != id);
            all.push(Pending { removal, device, hosts });
        })
    }

    /// Sends the order to the hosts that are connected, and waits a little for them. The others get it when they connect.
    pub async fn forget_everywhere(self: &Arc<Self>, id: String) -> Vec<Shown> {
        let streams: Vec<_> = lock(&self.streams).iter().map(|(h, s)| (h.clone(), s.clone())).collect();
        for (host, stream) in &streams {
            for line in self.removals.lines(host) {
                // If it does not fit now, it goes with the next heartbeat.
                let _ = stream.try_send(line);
            }
        }
        let connected = |p: &Pending| p.hosts.iter().any(|(h, r)| !r && streams.iter().any(|(s, tx)| s == h && !tx.is_closed()));
        let start = tokio::time::Instant::now();
        while start.elapsed() < PATIENCE && lock(&self.removals.all).iter().any(|p| p.removal.id == id && connected(p)) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.removals.shown()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    id: String,
    /// False if the signature was not good enough for that host.
    done: bool,
}

pub async fn report(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    Json(Report { id, done }): Json<Report>,
) -> StatusCode {
    let host = match hub.host(&headers, peer).await {
        Ok((host, _)) => host,
        Err(status) => return status,
    };
    let saved = hub.removals.change(|all| {
        for p in all.iter_mut().filter(|p| p.removal.id == id) {
            if done {
                p.hosts.remove(&host);
            } else if let Some(refused) = p.hosts.get_mut(&host) {
                *refused = true;
            }
        }
    });
    if saved { StatusCode::OK } else { StatusCode::INTERNAL_SERVER_ERROR }
}
