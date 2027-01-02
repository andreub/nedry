//! The only part of Nedry that can write to GitHub. It takes orders that a host and an approver signed, and it runs inside the
//! hub or in a container of its own. See `docs/design.md`.

pub mod api;
pub mod github;
pub mod keeper;
pub mod order;
pub mod see;
pub mod send;
pub mod serve;
pub mod ssh;
pub mod trust;
pub mod used;
pub mod write;

use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub const USAGE: &str = "\
nedry-keeper trust          believe a host: it reads what `sudo nedry keeper trust` prints there
nedry-keeper hosts          the hosts that it believes, and who approves for each one
nedry-keeper forget HOST    take no more orders of that host";

/// What the owner does in the terminal. In level 1 it is `nedry-hub keeper ...`.
pub fn command(data: &Path, args: &[String]) -> Result<(), String> {
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["trust"] => {
            let mut text = String::new();
            std::io::stdin().take(256 * 1024).read_to_string(&mut text).map_err(|e| e.to_string())?;
            let name = trust::add(data, &text)?;
            let all = trust::load(data)?;
            for host in all.iter().filter(|h| h.host == name) {
                println!(
                    "The keeper believes this host now. Its keys have to be the ones that it printed:\n{}",
                    trust::describe(host)
                );
            }
        }
        ["hosts"] => trust::load(data)?.iter().for_each(|h| println!("{}", trust::describe(h))),
        ["forget", host] => {
            trust::remove(data, host)?;
            println!("The keeper takes no more orders of {host}.");
        }
        _ => return Err(format!("\n{USAGE}")),
    }
    Ok(())
}

/// Whole or not at all, and only for this user.
pub(crate) fn write_private(file: &Path, bytes: &[u8]) -> Result<(), String> {
    let new = file.with_extension("new");
    let write = || {
        let _ = std::fs::remove_file(&new);
        let mut to = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
        to.write_all(bytes)?;
        to.sync_all()?;
        std::fs::rename(&new, file)?;
        // Without this, a power cut could bring the old one back.
        file.parent().map_or(Ok(()), |folder| std::fs::File::open(folder)?.sync_all())
    };
    write().map_err(|e| format!("{}: {e}", file.display()))
}
