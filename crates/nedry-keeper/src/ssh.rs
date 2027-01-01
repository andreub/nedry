//! The keys that write, and the connection that uses them. Only `ssh` and `ssh-keygen` run here, never `git`.

use std::io::{ErrorKind, Read};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use nedry_core::Repo;
use serde::Deserialize;

use crate::send::{Move, send};

const SSH: &str = "/usr/bin/ssh";
const KEYGEN: &str = "/usr/bin/ssh-keygen";
/// The post-quantum ones. With none of them there is no connection.
const KEY_EXCHANGE: [&str; 3] = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"];

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Server {
    pub host: String,
    pub port: u16,
    /// Its public key. A server with another one gets no connection.
    pub host_key: String,
}

impl Default for Server {
    fn default() -> Self {
        Server {
            host: "github.com".into(),
            port: 22,
            // From https://api.github.com/meta, 2026-12-29.
            host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl".into(),
        }
    }
}

/// `Repo` has no `..` and no `/` in its parts.
fn key(data: &Path, repo: &Repo) -> PathBuf {
    data.join("keys").join(repo.owner()).join(format!("{}.write", repo.name()))
}

/// The public part of the key that writes to that repository. It is made the first time.
pub fn write_key(data: &Path, repo: &Repo) -> Result<String, String> {
    let key = key(data, repo);
    let fail = |e: std::io::Error| format!("{}: {e}", key.display());
    if !key.exists() {
        let folder = key.parent().ok_or("there is no folder for the keys")?;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(folder).map_err(fail)?;
        // Under another name until it is whole.
        let new = key.with_extension("new");
        let _ = std::fs::remove_file(&new);
        let made = Command::new(KEYGEN)
            .env_clear()
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "nedry/keeper/write", "-f"])
            .arg(&new)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("{KEYGEN}: {e}"))?;
        if !made.status.success() {
            return Err(format!("{KEYGEN}: {}", String::from_utf8_lossy(&made.stderr).trim()));
        }
        std::fs::File::open(&new).and_then(|f| f.sync_all()).and_then(|()| std::fs::rename(&new, &key)).map_err(fail)?;
        let _ = std::fs::remove_file(key.with_extension("new.pub"));
    }
    let public = Command::new(KEYGEN).env_clear().args(["-y", "-f"]).arg(&key).stdin(Stdio::null()).output().map_err(fail)?;
    let text = String::from_utf8_lossy(&public.stdout).trim().to_owned();
    if public.status.success() && text.starts_with("ssh-ed25519 ") {
        Ok(text)
    } else {
        Err(format!("{}: it is damaged", key.display()))
    }
}

fn key_exchange() -> Result<String, String> {
    let known = Command::new(SSH).env_clear().args(["-Q", "kex"]).output().map(|o| o.stdout).unwrap_or_default();
    let known = String::from_utf8_lossy(&known);
    let exchange: Vec<_> = KEY_EXCHANGE.into_iter().filter(|k| known.lines().any(|l| l == *k)).collect();
    if exchange.is_empty() {
        Err(format!("{SSH} is missing, or has no post-quantum key exchange"))
    } else {
        Ok(exchange.join(","))
    }
}

/// Makes that one change, or nothing. After `limit` it is stopped.
pub fn push(
    data: &Path,
    server: &Server,
    repo: &Repo,
    change: &Move,
    pack: &mut (impl Read + Send),
    limit: Duration,
) -> Result<(), String> {
    let key = key(data, repo);
    if !key.exists() {
        return Err(format!("the keeper has no key for {repo}: ask for access to it first"));
    }
    let known = data.join("known-hosts");
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&known)
        .and_then(|mut f| std::io::Write::write_all(&mut f, format!("github {}\n", server.host_key).as_bytes()))
        .map_err(|e| format!("{}: {e}", known.display()))?;
    let options = [
        "BatchMode=yes".to_owned(),
        "IdentitiesOnly=yes".into(),
        "IdentityAgent=none".into(),
        "PreferredAuthentications=publickey".into(),
        "StrictHostKeyChecking=yes".into(),
        "HostKeyAlias=github".into(),
        format!("UserKnownHostsFile={}", known.display()),
        "GlobalKnownHostsFile=none".into(),
        "UpdateHostKeys=no".into(),
        "ClearAllForwardings=yes".into(),
        "ConnectTimeout=15".into(),
        "ServerAliveInterval=10".into(),
        format!("KexAlgorithms={}", key_exchange()?),
    ];
    let mut child = Command::new(SSH)
        .env_clear()
        .args(["-F", "none", "-T", "-i"])
        .arg(&key)
        .args(options.into_iter().flat_map(|o| ["-o".to_owned(), o]))
        .args(["-p", &server.port.to_string()])
        .arg(format!("git@{}", server.host))
        .arg(format!("git-receive-pack '{}/{}.git'", repo.owner(), repo.name()))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{SSH}: {e}"))?;
    let (Some(to), Some(from), Some(errors)) = (child.stdin.take(), child.stdout.take(), child.stderr.take()) else {
        return Err("ssh did not start".into());
    };
    // Read all the time, or a server that says a lot would wait for ever.
    let errors = std::thread::spawn(move || {
        let (mut errors, mut said) = (errors, Vec::new());
        let _ = errors.by_ref().take(16 * 1024).read_to_end(&mut said);
        let _ = std::io::copy(&mut errors, &mut std::io::sink());
        String::from_utf8_lossy(&said).into_owned()
    });
    let (end, ended) = mpsc::channel();
    let (sent, late) = std::thread::scope(|s| {
        let work = s.spawn(move || {
            let sent = send(from, to, pack, change);
            let _ = end.send(());
            sent
        });
        let late = matches!(ended.recv_timeout(limit), Err(mpsc::RecvTimeoutError::Timeout));
        // With `ssh` gone, both ends of `send` close.
        let _ = child.kill();
        let _ = child.wait();
        (work.join().unwrap_or_else(|_| Err(std::io::Error::other("the push failed"))), late)
    });
    let said = errors.join().unwrap_or_default();
    sent.map_err(|e| {
        if late {
            return "GitHub took too long, and it is not known if it was pushed: look at the branch before you push again".into();
        }
        // Cut in the middle: the reason is in what `ssh` said.
        let cut = matches!(e.kind(), ErrorKind::UnexpectedEof | ErrorKind::BrokenPipe);
        let line = said.lines().map(str::trim).rfind(|l| !l.is_empty()).filter(|_| cut);
        let plain = |l: &str| l.chars().filter(|c| !c.is_control()).take(300).collect::<String>();
        line.map_or_else(|| e.to_string(), |l| format!("GitHub did not take it: {}", plain(l)))
    })
}
