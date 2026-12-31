//! Who came in and who left: hosts and passkeys. It is what this hub saw, not a proof: the log of each host is.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use nedry_core::random_id;
use serde::{Deserialize, Serialize};

use crate::push::write_private;
use crate::{Hub, lock};

const MAX_KEPT: usize = 50;
/// A notification is about what happened in this time: as long as the push service keeps it.
const NEWS: u64 = 86_400;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum What {
    HostAdded,
    /// A host that was already in got the passkey of one more approver or device.
    HostTrusts,
    HostRemoved,
    /// The policy of a host is not the one of the folder where its files come from.
    PolicyDiffers,
    PasskeyCreated,
    PasskeyRemoved,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    /// Two events may be equal in everything else, and a notification must know which ones are new.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    id: String,
    at: u64,
    what: What,
    /// The host, or the device that created the passkey.
    name: String,
    /// The device where somebody did it. Empty on the machine of the hub.
    from: String,
}

#[derive(Default)]
pub struct History {
    file: Option<PathBuf>,
    /// Newest first.
    all: Mutex<Vec<Event>>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl History {
    /// Losing it does no harm, so a file that is broken does not stop the hub.
    pub fn load(data: Option<&Path>) -> Self {
        let file = data.map(|d| d.join("history.json"));
        let read = file.as_ref().and_then(|f| std::fs::read(f).ok());
        let all = read.map(|bytes| {
            serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                eprintln!("nedry-hub: history.json: {e}. It starts empty");
                Vec::new()
            })
        });
        History { file, all: Mutex::new(all.unwrap_or_default()) }
    }

    pub fn shown(&self) -> Vec<Event> {
        lock(&self.all).clone()
    }

    pub fn news(&self) -> Vec<Event> {
        let since = now().saturating_sub(NEWS);
        lock(&self.all).iter().filter(|e| e.at >= since).cloned().collect()
    }
}

impl Hub {
    /// Writes it down, refreshes the open lists and tells every device, also the one where somebody did it.
    pub fn note(&self, what: What, name: &str, from: &str) {
        let mut all = lock(&self.history.all);
        all.insert(
            0,
            Event { id: random_id().unwrap_or_default(), at: now(), what, name: name.to_owned(), from: from.to_owned() },
        );
        all.truncate(MAX_KEPT);
        if let Some(file) = &self.history.file {
            let saved = serde_json::to_vec(&*all).map_err(std::io::Error::other).and_then(|bytes| write_private(file, &bytes));
            if let Err(e) = saved {
                eprintln!("nedry-hub: {}: {e}", file.display());
            }
        }
        drop(all);
        self.refresh();
        if let Some(push) = &self.push {
            push.news();
        }
    }
}
