//! Passkeys that somebody removed here and that the hosts must forget too. This hub only carries the signed order: each
//! host checks it with the keys that it has, so a hub that lies cannot take the passkey of anybody away.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use nedry_core::{HubMessage, Removal};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::Sender;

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
}

impl Removals {
    pub fn load(data: Option<&Path>) -> Result<Self, String> {
        let file = data.map(|d| d.join("removals.json"));
        let all = match file.as_ref().map(std::fs::read) {
            Some(Ok(bytes)) => serde_json::from_slice(&bytes).map_err(|e| format!("removals.json: {e}"))?,
            Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("removals.json: {e}")),
            _ => Vec::new(),
        };
        Ok(Removals { file, all: Mutex::new(all) })
    }

    /// Changes the list and saves it. What has nothing left goes away.
    fn change(&self, change: impl FnOnce(&mut Vec<Pending>)) {
        let mut all = lock(&self.all);
        change(&mut all);
        all.retain(|p| !p.hosts.is_empty());
        let Some(file) = &self.file else { return };
        let saved = serde_json::to_vec(&*all).map_err(std::io::Error::other).and_then(|bytes| write_private(file, &bytes));
        if let Err(e) = saved {
            eprintln!("nedry-hub: {}: {e}", file.display());
        }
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

    /// Sends to a host what it has not done yet.
    pub fn send(&self, host: &str, stream: &Sender<axum::body::Bytes>) {
        for p in lock(&self.all).iter().filter(|p| p.hosts.get(host) == Some(&false)) {
            if let Ok(mut line) = serde_json::to_vec(&HubMessage::Forget { removal: Box::new(p.removal.clone()) }) {
                line.push(b'\n');
                let _ = stream.try_send(line.into());
            }
        }
    }
}

impl Hub {
    /// Sends the order to every host, and waits a little for the ones that are connected.
    pub async fn forget_everywhere(self: &Arc<Self>, removal: Removal, device: String) -> Vec<Shown> {
        let id = removal.id.clone();
        let hosts: BTreeMap<String, bool> = self.known_hosts().into_iter().map(|h| (h.name, false)).collect();
        self.removals.change(|all| {
            all.retain(|p| p.removal.id != id);
            all.push(Pending { removal, device, hosts });
        });
        let streams: Vec<_> = lock(&self.streams).iter().map(|(h, s)| (h.clone(), s.clone())).collect();
        for (host, stream) in &streams {
            self.removals.send(host, stream);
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
    hub.removals.change(|all| {
        for p in all.iter_mut().filter(|p| p.removal.id == id) {
            if done {
                p.hosts.remove(&host);
            } else if let Some(refused) = p.hosts.get_mut(&host) {
                *refused = true;
            }
        }
    });
    StatusCode::OK
}
