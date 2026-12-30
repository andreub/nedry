//! The requests that were answered, in files, so that the history is still there after an update. They are only to look at:
//! an old request cannot be answered, and the log of each host is what proves what ran.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::SystemTime;

use nedry_core::{b64, unb64};
use serde::{Deserialize, Serialize};

use crate::list::Summary;
use crate::push::write_private;
use crate::{Entry, Status};

const MAX_KEPT: usize = 200;
const MAX_BYTES: u64 = 32 * 1024 * 1024;
/// Waiting to be written. A host that sends more than the disk can take loses rows of the history, and not the hub its memory.
const MAX_WAITING: usize = 32;

#[derive(Serialize, Deserialize)]
struct Kept {
    host: String,
    expires_at: u64,
    request: String,
    summary: Summary,
    status: Status,
}

/// A thread writes, so nobody waits for the disk.
pub struct Archive(Option<SyncSender<(String, Kept)>>);

/// As `random_id` makes them. The name of a file comes from it, and a host chose it.
fn is_id(id: &str) -> bool {
    id.len() == 43 && unb64(id).is_some_and(|b| b.len() == 32)
}

impl Archive {
    /// A file that is broken is skipped: losing it does no harm.
    pub fn load(data: Option<&Path>) -> std::io::Result<(Self, Vec<(String, Entry)>)> {
        let Some(folder) = data.map(|d| d.join("requests")) else { return Ok((Archive(None), Vec::new())) };
        match std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700).create(&folder) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        let mut found = Vec::new();
        for file in std::fs::read_dir(&folder)?.flatten() {
            let name = file.file_name().to_string_lossy().into_owned();
            let Some(id) = name.strip_suffix(".json").filter(|id| is_id(id)) else { continue };
            match read(&file.path()) {
                Ok(entry) => found.push((id.to_owned(), entry)),
                Err(e) => eprintln!("nedry-hub: {}: {e}", file.path().display()),
            }
        }
        let (tx, rx) = sync_channel(MAX_WAITING);
        std::thread::Builder::new().name("archive".into()).spawn(move || write_all(&folder, &rx))?;
        Ok((Archive(Some(tx)), found))
    }

    pub fn keep(&self, id: &str, entry: &Entry, status: Status) {
        let Some(tx) = self.0.as_ref().filter(|_| is_id(id)) else { return };
        let kept = Kept {
            host: entry.host.clone(),
            expires_at: entry.expires_at,
            request: b64(&entry.bytes),
            summary: entry.summary.clone(),
            status,
        };
        if tx.try_send((id.to_owned(), kept)).is_err() {
            eprintln!("nedry-hub: the disk is too slow, so the history misses a change of {id}");
        }
    }
}

fn read(file: &Path) -> Result<Entry, Box<dyn std::error::Error>> {
    let kept: Kept = serde_json::from_slice(&std::fs::read(file)?)?;
    let bytes = unb64(&kept.request).ok_or("the request is not base64url")?;
    let entry = Entry::new(kept.host, bytes.into(), kept.expires_at, Vec::new(), kept.summary);
    entry.status.send_replace(kept.status);
    Ok(entry)
}

fn write_all(folder: &Path, orders: &Receiver<(String, Kept)>) {
    for (id, kept) in orders {
        let file = folder.join(format!("{id}.json"));
        let saved = serde_json::to_vec(&kept).map_err(std::io::Error::other).and_then(|bytes| write_private(&file, &bytes));
        if let Err(e) = saved.and_then(|()| forget_old(folder)) {
            eprintln!("nedry-hub: {}: {e}", file.display());
        }
    }
}

fn forget_old(folder: &Path) -> std::io::Result<()> {
    let mut all: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
    for file in std::fs::read_dir(folder)?.flatten() {
        let about = file.metadata()?;
        all.push((about.modified()?, about.len(), file.path()));
    }
    all.sort();
    let mut bytes = 0u64;
    for (n, (_, size, file)) in all.iter().rev().enumerate() {
        bytes = bytes.saturating_add(*size);
        if n >= MAX_KEPT || bytes > MAX_BYTES {
            std::fs::remove_file(file)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_cannot_choose_the_name_of_a_file() {
        assert!(is_id(&nedry_core::random_id().unwrap()));
        for id in ["", "../../etc/passwd", &"x/".repeat(22)[..43], &"A".repeat(42), &"A".repeat(44)] {
            assert!(!is_id(id), "{id}");
        }
    }

    #[test]
    fn only_the_newest_are_kept() {
        let folder = std::env::temp_dir().join(format!("nedry-archive-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        for n in 0..MAX_KEPT + 3 {
            let file = std::fs::File::create(folder.join(n.to_string())).unwrap();
            file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(n as u64)).unwrap();
        }
        forget_old(&folder).unwrap();
        let left = std::fs::read_dir(&folder).unwrap().count();
        let gone = (0..4).map(|n| folder.join(n.to_string()).exists()).collect::<Vec<_>>();
        std::fs::remove_dir_all(&folder).unwrap();
        assert_eq!((left, gone), (MAX_KEPT, vec![false, false, false, true]));
    }
}
