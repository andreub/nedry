//! Deploy keys, that can only read: one for each requester and repository, made here and kept here. Nobody but root and the
//! program that reads the repository ever has the private one. The keys that write are in the keeper.

use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use nedry_core::Repo;

use crate::config;

pub const USAGE: &str = "\
nedry key add REQUESTER REPO      make a key to read that repository, and say where to register it
nedry key list
nedry key remove REQUESTER REPO
REPO is github:owner/name
Options: --config DIR (default /etc/nedry)";
const KEYGEN: &str = "/usr/bin/ssh-keygen";

pub fn main(args: &[String]) -> i32 {
    let (mut dir, mut words) = ("/etc/nedry".to_owned(), Vec::new());
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--config" {
            dir = args.next().cloned().unwrap_or_default();
        } else {
            words.push(arg.as_str());
        }
    }
    let dir = Path::new(&dir);
    let result = if !rustix::process::geteuid().is_root() {
        Err("only root can do this (sudo)".to_owned())
    } else {
        match words.as_slice() {
            ["add", who, repo] => repo.parse().and_then(|repo| add(dir, who, &repo)),
            ["remove", who, repo] => repo.parse().and_then(|repo| remove(dir, who, &repo)),
            ["list"] => list(dir),
            _ => Err(USAGE.to_owned()),
        }
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn folder(dir: &Path, who: &str, repo: &Repo) -> PathBuf {
    dir.join("keys").join(who).join("github").join(repo.owner())
}

/// The private key to read that repository. `Repo` has no `..` and no `/` in its parts, and `who` comes from the list of requesters.
pub fn read_key(dir: &Path, who: &str, repo: &Repo) -> PathBuf {
    folder(dir, who, repo).join(format!("{}.read", repo.name()))
}

fn public(key: &Path) -> PathBuf {
    let mut path = key.as_os_str().to_owned();
    path.push(".pub");
    path.into()
}

/// A mark next to the key while it is not known if GitHub has it.
fn mark(dir: &Path, who: &str, repo: &Repo) -> PathBuf {
    folder(dir, who, repo).join(format!("{}.unsure", repo.name()))
}
/// Before GitHub is asked for it.
pub fn unsure(dir: &Path, who: &str, repo: &Repo) -> Result<(), String> {
    let mark = mark(dir, who, repo);
    std::fs::write(&mark, "").map_err(|e| format!("{}: {e}", mark.display()))
}
pub fn sure(dir: &Path, who: &str, repo: &Repo) {
    let _ = std::fs::remove_file(mark(dir, who, repo));
}
/// Whether there is a key that GitHub has, as far as this host knows.
pub fn registered(dir: &Path, who: &str, repo: &Repo) -> bool {
    read_key(dir, who, repo).is_file() && !mark(dir, who, repo).exists()
}

fn add(dir: &Path, who: &str, repo: &Repo) -> Result<(), String> {
    let config = config::load(dir)?;
    config.github()?;
    let host = config.host;
    if !config::requesters(dir)?.contains_key(who) {
        return Err(format!("{who:?} is not a requester of this host"));
    }
    let title = title(&host, who);
    let (text, new) = make(dir, &host, who, repo)?;
    if !new {
        println!("There is a key already.");
    }
    println!("Register it at GitHub, without write access:\n");
    println!("  https://github.com/{}/{}/settings/keys/new", repo.owner(), repo.name());
    println!("  Title: {title}\n  Key:   {text}");
    if config::policy(dir)?.read(who, repo).is_none() {
        println!("\nThe policy does not let {who} do that yet: it needs a rule with can: git-read.");
    }
    Ok(())
}

/// The name of the key at GitHub.
pub fn title(host: &str, who: &str) -> String {
    format!("nedry/{host}/{who}/read")
}

/// The public part of the key, which is made if there is none, and whether it is new.
pub fn make(dir: &Path, host: &str, who: &str, repo: &Repo) -> Result<(String, bool), String> {
    let _lock = config::lock_keys(dir)?;
    let (key, title) = (read_key(dir, who, repo), title(host, who));
    let new = !key.exists();
    if new {
        let parent = folder(dir, who, repo);
        DirBuilder::new().recursive(true).mode(0o700).create(&parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        let made = Command::new(KEYGEN)
            .args(["-q", "-t", "ed25519", "-N", "", "-C", &title, "-f"])
            .arg(&key)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("{KEYGEN}: {e}. Install the SSH client first"))?;
        if !made.status.success() {
            return Err(format!("{KEYGEN}: {}", String::from_utf8_lossy(&made.stderr).trim()));
        }
    }
    let text = std::fs::read_to_string(public(&key)).map_err(|e| format!("{}: {e}", public(&key).display()))?;
    Ok((text.trim().to_owned(), new))
}

/// Whether there is any key there. A folder without one does not count.
pub fn any(folder: &Path) -> bool {
    std::fs::read_dir(folder).is_ok_and(|all| {
        all.flatten().any(|one| one.file_type().is_ok_and(|kind| if kind.is_dir() { any(&one.path()) } else { true }))
    })
}

/// Takes away a key that was made for an access that nobody gave.
pub fn discard(dir: &Path, who: &str, repo: &Repo) {
    let key = read_key(dir, who, repo);
    if let Ok(_lock) = config::lock_keys(dir) {
        let _ = std::fs::remove_file(public(&key));
        let _ = std::fs::remove_file(key);
    }
}

fn remove(dir: &Path, who: &str, repo: &Repo) -> Result<(), String> {
    // Also of a requester that is not in the list any more, but never a path.
    if !nedry_core::valid_name(who) {
        return Err(format!("{who:?} is not the name of a requester"));
    }
    let _lock = config::lock_keys(dir)?;
    let key = read_key(dir, who, repo);
    std::fs::remove_file(&key).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => "there is no such key".to_owned(),
        _ => format!("{}: {e}", key.display()),
    })?;
    let _ = std::fs::remove_file(public(&key));
    sure(dir, who, repo);
    println!("Removed here. Remove it at GitHub too:  https://github.com/{}/{}/settings/keys", repo.owner(), repo.name());
    Ok(())
}

fn list(dir: &Path) -> Result<(), String> {
    let names = |path: &Path| -> Vec<String> {
        let found = std::fs::read_dir(path).into_iter().flatten().flatten();
        let mut names: Vec<_> = found.filter_map(|e| e.file_name().into_string().ok()).collect();
        names.sort();
        names
    };
    let top = dir.join("keys");
    for who in names(&top) {
        let github = top.join(&who).join("github");
        for owner in names(&github) {
            for file in names(&github.join(&owner)) {
                if let Some(name) = file.strip_suffix(".read") {
                    println!("{who}\tgithub:{owner}/{name}\tread");
                }
            }
        }
    }
    Ok(())
}
