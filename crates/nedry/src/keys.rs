//! Deploy keys: one to read and another one to write for each requester and repository, made here and kept here. Nobody but
//! root and the program that reads the repository, or sends an approved push, ever has the private one.

use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use nedry_core::Repo;

use crate::{config, gate};

pub const USAGE: &str = "\
nedry key add REQUESTER REPO      make a key to read that repository, and say where to register it
nedry key list
nedry key remove REQUESTER REPO
nedry key gate REPO               print the workflow that does the approved pushes in that repository
REPO is github:owner/name
With --write, add and remove are about the key for approved pushes, which is another one
Options: --config DIR (default /etc/nedry)";
const KEYGEN: &str = "/usr/bin/ssh-keygen";

/// Two keys, so that the one that can write is only around while an approved push is sent.
#[derive(Clone, Copy, PartialEq)]
enum Use {
    Read,
    Write,
}

impl Use {
    fn name(self) -> &'static str {
        match self {
            Use::Read => "read",
            Use::Write => "write",
        }
    }
}

pub fn main(args: &[String]) -> i32 {
    let (mut dir, mut words, mut what) = ("/etc/nedry".to_owned(), Vec::new(), Use::Read);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--config" {
            dir = args.next().cloned().unwrap_or_default();
        } else if arg == "--write" {
            what = Use::Write;
        } else {
            words.push(arg.as_str());
        }
    }
    let dir = Path::new(&dir);
    let result = if !rustix::process::geteuid().is_root() {
        Err("only root can do this (sudo)".to_owned())
    } else {
        match words.as_slice() {
            ["add", who, repo] => repo.parse().and_then(|repo| add(dir, who, &repo, what)),
            ["remove", who, repo] => repo.parse().and_then(|repo| remove(dir, who, &repo, what)),
            ["gate", repo] => repo.parse().and_then(|repo| {
                let settings = config::load(dir)?;
                let (policy, pinned) = (config::policy(dir)?, config::approvers(dir)?);
                let text = gate::workflow(&policy, &pinned, &repo, &settings.origin, &settings.hub_name)?;
                print!("{text}");
                Ok(())
            }),
            ["list"] if what == Use::Read => list(dir),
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
    key_of(dir, who, repo, Use::Read)
}

pub fn write_key(dir: &Path, who: &str, repo: &Repo) -> PathBuf {
    key_of(dir, who, repo, Use::Write)
}

fn key_of(dir: &Path, who: &str, repo: &Repo, what: Use) -> PathBuf {
    folder(dir, who, repo).join(format!("{}.{}", repo.name(), what.name()))
}

fn public(key: &Path) -> PathBuf {
    let mut path = key.as_os_str().to_owned();
    path.push(".pub");
    path.into()
}

fn add(dir: &Path, who: &str, repo: &Repo, what: Use) -> Result<(), String> {
    let host = config::load(dir)?.host;
    if !config::requesters(dir)?.contains_key(who) {
        return Err(format!("{who:?} is not a requester of this host"));
    }
    let _lock = config::lock_keys(dir)?;
    let key = key_of(dir, who, repo, what);
    let title = format!("nedry/{host}/{who}/{}", what.name());
    if key.exists() {
        println!("There is a key already.");
    } else {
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
    match what {
        Use::Read => println!("Register it at GitHub, without write access:\n"),
        Use::Write => println!("Register it at GitHub, and turn on \"Allow write access\":\n"),
    }
    println!("  https://github.com/{}/{}/settings/keys/new", repo.owner(), repo.name());
    println!("  Title: {title}\n  Key:   {}", text.trim());
    let policy = config::policy(dir)?;
    let (allowed, rule) = match what {
        Use::Read => (policy.read(who, repo).is_some(), "git-read"),
        Use::Write => (policy.pushes_to(who, repo), "git-push"),
    };
    if !allowed {
        println!("\nThe policy does not let {who} do that yet: it needs a rule with can: {rule}.");
    }
    Ok(())
}

fn remove(dir: &Path, who: &str, repo: &Repo, what: Use) -> Result<(), String> {
    // Also of a requester that is not in the list any more, but never a path.
    if !nedry_core::valid_name(who) {
        return Err(format!("{who:?} is not the name of a requester"));
    }
    let _lock = config::lock_keys(dir)?;
    let key = key_of(dir, who, repo, what);
    std::fs::remove_file(&key).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => "there is no such key".to_owned(),
        _ => format!("{}: {e}", key.display()),
    })?;
    let _ = std::fs::remove_file(public(&key));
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
                for what in [Use::Read, Use::Write] {
                    if let Some(name) = file.strip_suffix(&format!(".{}", what.name())) {
                        println!("{who}\tgithub:{owner}/{name}\t{}", what.name());
                    }
                }
            }
        }
    }
    Ok(())
}
