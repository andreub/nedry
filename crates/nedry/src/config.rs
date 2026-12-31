//! Files in `/etc/nedry`. They are read again for each request, so a change applies at once.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use nedry_approval::PinnedKey;
use nedry_core::unb64;
use nedry_policy::{Account, Policy, requesters_of};
use serde::Deserialize;

const MAX_CONFIG: u64 = 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub host: String,
    pub run_dir: String,
    /// Name and address of the hub. The address is separate so that tests can go through a slow link.
    pub hub_name: String,
    pub hub_address: String,
    pub origin: String,
    pub hub_ca: String,
    /// Where `nedry-notify` listens. Without it there are no notifications.
    #[serde(default)]
    pub notify_socket: Option<String>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub runner: Runner,
    /// Folder where each pending request is written as a plain HTML page, for comparison with the hub's page.
    /// It has to be under `run_dir`: the systemd unit cannot write elsewhere. Created if missing; it must belong to root and not be writable by group or others. Without it, no pages.
    #[serde(default)]
    pub view_dir: Option<String>,
    /// Address where the phone finds those pages, without the last `/`.
    #[serde(default)]
    pub view_url: Option<String>,
    /// Who changes the policy: `policy.yaml`, and `requesters.yaml` if the policy has no requesters section.
    #[serde(default)]
    pub policy: PolicySource,
    /// Where the files of the policy come from, such as a checkout of a repository. It is only compared, never applied.
    #[serde(default)]
    pub policy_folder: Option<PolicyFolder>,
    #[serde(default)]
    pub github: GitHub,
    /// Address of the page that gives access to repositories, without the last `/`. Neither the hub nor a host serves it.
    #[serde(default)]
    pub access_page: Option<String>,
}

/// Where the repositories are read from.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GitHub {
    pub host: String,
    pub port: u16,
    /// Its public key. A server with another one gets no connection.
    pub host_key: String,
    /// Where an approved push is given to the gate of its repository.
    pub api: String,
    /// The certificates that are good for that address.
    pub ca: String,
    /// How long the gate has to do a push. GitHub gives a machine in seconds, except on a bad day.
    pub gate_seconds: u64,
}

impl Default for GitHub {
    fn default() -> Self {
        GitHub {
            host: "github.com".into(),
            port: 22,
            // From https://api.github.com/meta, 2026-12-29.
            host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl".into(),
            api: "https://api.github.com".into(),
            ca: "/etc/ssl/certs/ca-certificates.crt".into(),
            gate_seconds: 240,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFolder {
    pub path: String,
    /// How long it has to be different before the phone hears about it: whoever changes it needs a moment to install it.
    #[serde(default = "an_hour")]
    pub after_minutes: u64,
}

fn an_hour() -> u64 {
    60
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicySource {
    /// Only root, here.
    #[default]
    File,
    /// Also somebody with a passkey that has `policy: true`, from the phone.
    Signed,
}

/// The origin of that page and the name of its passkeys. A browser lets a page use the passkeys of the names above its own, so
/// the name of the hub cannot be below it.
fn site_of<'a>(page: &'a str, hub: &str) -> Result<(&'a str, &'a str), String> {
    let name = page.strip_prefix("https://").and_then(|rest| rest.split('/').next()).unwrap_or_default();
    let plain = page.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-._:/".contains(c)) && !page.ends_with('/');
    let origin = page.get(..name.len().saturating_add("https://".len())).filter(|_| plain && !name.ends_with(":443"));
    let site = origin.zip(name.split(':').next().filter(|n| !n.is_empty()));
    let (origin, rp_id) = site.ok_or("nedryd.yaml: access_page needs https://, only lowercase, and no :443 nor / at the end")?;
    let hub = hub.to_ascii_lowercase();
    if hub.strip_suffix(rp_id).is_some_and(|rest| rest.is_empty() || rest.ends_with('.')) {
        return Err("nedryd.yaml: access_page has to be on another name than the hub, which could use its passkey".into());
    }
    Ok((origin, rp_id))
}

impl Config {
    /// The origin of the page that gives access, and the name that its passkeys belong to.
    pub fn access_site(&self) -> Result<Option<(&str, &str)>, String> {
        self.access_page.as_deref().map(|page| site_of(page, &self.hub_name)).transpose()
    }

    /// Where the second view of this host is, if it takes policies from the phone. That page is what a hub that lies cannot
    /// change, so without it there are no signed policies.
    pub fn signed_view(&self) -> Result<Option<&str>, String> {
        match (self.policy, &self.view_dir, &self.view_url) {
            (PolicySource::File, ..) => Ok(None),
            (PolicySource::Signed, Some(_), Some(url)) if url.starts_with("https://") && !url.ends_with('/') => Ok(Some(url)),
            _ => Err("nedryd.yaml: `policy: signed` needs `view_dir`, and `view_url` with https:// and no / at the end".into()),
        }
    }
}

/// How commands start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Runner {
    #[default]
    Systemd,
    /// Children of the daemon. Only for containers without systemd.
    Direct,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Requests of one requester that wait for an answer at the same time.
    pub waiting: usize,
    pub per_hour: usize,
    pub denials: u32,
    pub pause_seconds: u64,
    pub command_seconds: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { waiting: 10, per_hour: 20, denials: 2, pause_seconds: 300, command_seconds: 900 }
    }
}

/// Reads a file that only root may change or read.
fn read_private(path: &Path) -> Result<String, String> {
    let fail = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let file = std::fs::File::open(path).map_err(|e| fail(&e))?;
    let meta = file.metadata().map_err(|e| fail(&e))?;
    if meta.uid() != 0 || meta.mode() & 0o077 != 0 {
        return Err(fail(&"must belong to root with mode 0600"));
    }
    let mut text = String::new();
    file.take(MAX_CONFIG).read_to_string(&mut text).map_err(|e| fail(&e))?;
    Ok(text)
}

pub fn load(dir: &Path) -> Result<Config, String> {
    serde_saphyr::from_str(&read_private(&dir.join("nedryd.yaml"))?).map_err(|e| format!("nedryd.yaml: {e}"))
}

/// Connects as this host.
pub fn hub_client(config: &Config, dir: &Path) -> Result<nedry_http::Client, String> {
    let ca = std::fs::read(&config.hub_ca).map_err(|e| format!("{}: {e}", config.hub_ca))?;
    Ok(nedry_http::Client {
        tls: nedry_http::client_config(&ca).map_err(|e| e.to_string())?,
        name: config.hub_name.clone(),
        address: config.hub_address.clone(),
        token: Some(token(dir)?),
        says: Some((nedry_core::PROTOCOL_HEADER, nedry_core::Speaks::this().to_string())),
    })
}

/// A file that only root reads, made the first time.
pub fn secret(dir: &Path, name: &str, make: impl FnOnce() -> Result<String, String>) -> Result<String, String> {
    let _lock = lock_keys(dir)?;
    let path = dir.join(name);
    if !path.exists() {
        replace(&path, &make()?)?;
    }
    read_private(&path)
}

/// The first time, it creates it. It is never shown: the admin compares a code made from its hash.
fn token(dir: &Path) -> Result<String, String> {
    let path = dir.join("hub-token");
    let fail = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let token = nedry_core::random_id().ok_or("no randomness available")?;
    match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
        Ok(mut file) => {
            file.write_all(token.as_bytes()).and_then(|()| file.sync_all()).map_err(|e| fail(&e))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(fail(&e)),
    }
    let token = read_private(&path)?.trim().to_owned();
    if token.len() < 32 { Err(fail(&"it is too short; delete it to create another")) } else { Ok(token) }
}

/// Code of this host, to compare when the hub accepts it.
pub fn host_code(config: &Config, dir: &Path) -> Result<String, String> {
    Ok(nedry_core::host_code(&config.host, &token_hash(dir)?))
}

/// What the hub keeps of the token of this host.
pub fn token_hash(dir: &Path) -> Result<String, String> {
    Ok(nedry_core::hex(&nedry_core::sha256(&[token(dir)?.as_bytes()])))
}

pub fn policy(dir: &Path) -> Result<Policy, String> {
    whole(dir)?;
    Policy::parse(&read_private(&dir.join("policy.yaml"))?).map_err(|e| format!("policy.yaml: {e}"))
}

/// The text of `policy.yaml`, and of `requesters.yaml`, which is empty when that file does not exist.
pub fn policy_texts(dir: &Path) -> Result<(String, String), String> {
    whole(dir)?;
    Ok((read_private(&dir.join("policy.yaml"))?, requesters_file(dir)?))
}

/// Empty when there is no such file. A file with only spaces is an error, not a missing file.
fn requesters_file(dir: &Path) -> Result<String, String> {
    let path = dir.join("requesters.yaml");
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        _ => {
            let text = read_private(&path)?;
            if text.trim().is_empty() {
                return Err(format!("{}: it has only spaces: delete it, or write the requesters in policy.yaml", path.display()));
            }
            Ok(text)
        }
    }
}

/// The policy of a folder that is not the one in use.
pub struct Other {
    /// The files that are different.
    pub names: Vec<&'static str>,
    /// What the folder has for both.
    pub texts: Vec<Vec<u8>>,
}

/// What is different from the folder of the policy, or why it cannot be compared. Anybody may write in that folder, so it
/// only says that they are not equal, and it does not wait for something that is not a file.
pub fn differs_from(folder: &Path, dir: &Path) -> Result<Option<Other>, String> {
    let (policy, requesters) = policy_texts(dir)?;
    let (mut names, mut texts) = (Vec::new(), Vec::new());
    for (name, here) in [("policy.yaml", policy), ("requesters.yaml", requesters)] {
        let path = folder.join(name);
        let fail = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
        let flags = rustix::fs::OFlags::NONBLOCK.bits().cast_signed();
        let there = match std::fs::OpenOptions::new().read(true).custom_flags(flags).open(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && name == "requesters.yaml" => Vec::new(),
            Err(e) => return Err(fail(&e)),
            Ok(file) if !file.metadata().is_ok_and(|m| m.is_file()) => return Err(fail(&"it is not a file")),
            Ok(file) => {
                let mut bytes = Vec::new();
                // One more, or a longer file would look the same.
                file.take(MAX_CONFIG.saturating_add(1)).read_to_end(&mut bytes).map_err(|e| fail(&e))?;
                bytes
            }
        };
        if there != here.as_bytes() {
            names.push(name);
        }
        texts.push(there);
    }
    Ok((!names.is_empty()).then_some(Other { names, texts }))
}

const NEXT_POLICY: &str = "policy.next";

/// While a change is half done, the files of the policy may not belong together: nobody uses them.
fn whole(dir: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(dir.join(NEXT_POLICY)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(format!("a change of the policy is half done ({NEXT_POLICY}), and nedryd is trying to end it")),
    }
}

/// Replaces the policy. It can be two files, so the whole change is written down first: after a cut, `finish_policy` ends it,
/// and a host never uses one file of each. If it fails, the old ones stay. The caller has `lock_keys`.
pub fn write_policy(dir: &Path, policy: &str, requesters: &str) -> Result<(), String> {
    let old = policy_texts(dir)?;
    let both = serde_json::to_string(&(policy, requesters)).map_err(|e| e.to_string())?;
    replace(&dir.join(NEXT_POLICY), &both)?;
    finish_policy(dir).map_err(|why| {
        let back = |name: &str, text: &str| {
            let path = dir.join(name);
            if read_private(&path)? == text { Ok(()) } else { replace(&path, text) }
        };
        let undone = back("policy.yaml", &old.0)
            .and_then(|()| match requesters_file(dir) {
                Ok(now) if now == old.1 => Ok(()),
                _ => set_requesters(dir, &old.1),
            })
            .and_then(|()| std::fs::remove_file(dir.join(NEXT_POLICY)).map_err(|e| e.to_string()));
        match undone {
            Ok(()) => format!("{why}. The old policy stays"),
            Err(_) => format!("{why}. It is half done: this host refuses everything until nedryd can end it"),
        }
    })
}

/// Ends a change that was cut. The caller has `lock_keys`.
pub fn finish_policy(dir: &Path) -> Result<(), String> {
    let next = dir.join(NEXT_POLICY);
    if !next.exists() {
        return Ok(());
    }
    let (policy, requesters): (String, String) =
        serde_json::from_str(&read_private(&next)?).map_err(|e| format!("{NEXT_POLICY}: {e}"))?;
    replace(&dir.join("policy.yaml"), &policy)?;
    set_requesters(dir, &requesters)?;
    std::fs::remove_file(&next).map_err(|e| format!("{NEXT_POLICY}: {e}"))
}

/// Without text there is no `requesters.yaml`: the policy has the section then.
fn set_requesters(dir: &Path, text: &str) -> Result<(), String> {
    let path = dir.join("requesters.yaml");
    if !text.is_empty() {
        return replace(&path, text);
    }
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{}: {e}", path.display())),
        _ => Ok(()),
    }
}

/// In one step, so nobody reads half of it.
fn replace(path: &Path, text: &str) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut new = path.as_os_str().to_owned();
    new.push(".new");
    let _ = std::fs::remove_file(&new);
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new).map_err(fail)?;
    file.write_all(text.as_bytes()).and_then(|()| file.sync_all()).and_then(|()| std::fs::rename(&new, path)).map_err(fail)
}

/// Read each time, because users change while the daemon runs.
pub fn account(name: &str) -> Result<Account, String> {
    nedry_policy::account(name, &std::fs::read_to_string("/etc/passwd").map_err(|e| e.to_string())?)
}

pub fn requesters(dir: &Path) -> Result<BTreeMap<String, u32>, String> {
    let (policy, file) = policy_texts(dir)?;
    requesters_in(&policy, &file)
}

/// Who may ask, from the policy and from `requesters.yaml` (empty when there is no such file).
pub fn requesters_in(policy: &str, requesters: &str) -> Result<BTreeMap<String, u32>, String> {
    let passwd = std::fs::read_to_string("/etc/passwd").map_err(|e| e.to_string())?;
    requesters_of(policy, requesters, &passwd)
}

/// The account of each requester, with its number: the name alone may belong to somebody else tomorrow.
pub fn accounts_in(policy: &str, requesters: &str) -> Result<BTreeMap<String, String>, String> {
    let passwd = std::fs::read_to_string("/etc/passwd").map_err(|e| e.to_string())?;
    let name = |uid: u32| {
        passwd.lines().find_map(|l| {
            let mut fields = l.split(':');
            let user = fields.next()?;
            (fields.nth(1)?.parse() == Ok(uid)).then(|| format!("{user} ({uid})"))
        })
    };
    Ok(requesters_in(policy, requesters)?
        .into_iter()
        .map(|(who, uid)| (who, name(uid).unwrap_or_else(|| uid.to_string())))
        .collect())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyEntry {
    pub name: String,
    pub credential_id: String,
    pub es256_public_key: String,
    pub mldsa65_public_key: String,
    /// It may sign new policies too, not only commands.
    #[serde(default)]
    pub policy: bool,
}

pub type KeyFile = BTreeMap<String, Vec<KeyEntry>>;

pub fn key_file(dir: &Path) -> Result<KeyFile, String> {
    keys_in(dir, APPROVERS)
}

pub const APPROVERS: &str = "approvers.yaml";
/// The passkeys of the page that gives access to repositories. They are good for nothing else.
pub const ACCESS_KEYS: &str = "access.yaml";

pub fn keys_in(dir: &Path, file: &str) -> Result<KeyFile, String> {
    // The one of the page exists only once somebody was added to it.
    if file == ACCESS_KEYS && !dir.join(file).exists() {
        return Ok(KeyFile::new());
    }
    serde_saphyr::from_str(&read_private(&dir.join(file))?).map_err(|e| format!("{file}: {e}"))
}

/// Only one at a time changes the keys, here or in another process, until the answer goes away. Take it before reading, or
/// a passkey that somebody has just removed could come back.
pub fn lock_keys(dir: &Path) -> Result<std::fs::File, String> {
    flock(dir, rustix::fs::FlockOperation::LockExclusive)
}

/// To read files that go together, while no process is in the middle of changing them.
pub fn lock_shared(dir: &Path) -> Result<std::fs::File, String> {
    flock(dir, rustix::fs::FlockOperation::LockShared)
}

fn flock(dir: &Path, how: rustix::fs::FlockOperation) -> Result<std::fs::File, String> {
    let fail = |e: std::io::Error| format!("{}: {e}", dir.display());
    let folder = std::fs::File::open(dir).map_err(fail)?;
    rustix::fs::flock(&folder, how).map_err(|e| fail(e.into()))?;
    Ok(folder)
}

/// One name in each line, or `*` for the whole host. Without the file nothing is locked.
const LOCKED: &str = "locked";
const EVERYTHING: &str = "*";

fn locks(dir: &Path) -> Result<Vec<String>, String> {
    let path = dir.join(LOCKED);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        // Any other problem ends as an error, and an error refuses.
        _ => Ok(read_private(&path)?.lines().map(str::to_owned).collect()),
    }
}

/// An error if the whole host is locked, or that requester. A file that cannot be read locks everything.
pub fn not_locked(dir: &Path, who: Option<&str>) -> Result<(), String> {
    let locks = locks(dir).map_err(|e| format!("this host is locked: {e}"))?;
    if locks.iter().any(|l| l == EVERYTHING) {
        return Err("this host is locked by its admin, and refuses everything".into());
    }
    match who {
        Some(who) if locks.iter().any(|l| l == who) => Err(format!("{who} is locked by the admin of this host")),
        _ => Ok(()),
    }
}

pub fn lock(dir: &Path, who: Option<&str>) -> Result<(), String> {
    let _lock = lock_keys(dir)?;
    let Some(who) = who else {
        // Locking everything has to work also when the file is broken. The locks of each one stay, if they can be read.
        let mut all = locks(dir).unwrap_or_default();
        all.retain(|l| l != EVERYTHING);
        all.push(EVERYTHING.into());
        return replace(&dir.join(LOCKED), &(all.join("\n") + "\n"));
    };
    // A name with a mistake would lock nobody.
    if !requesters(dir)?.contains_key(who) && !policy(dir)?.names(who) {
        return Err(format!("{who:?} is not a requester of this host. Nothing was locked"));
    }
    let mut all = locks(dir)?;
    if !all.iter().any(|l| l == who) {
        all.push(who.to_owned());
    }
    replace(&dir.join(LOCKED), &(all.join("\n") + "\n"))
}

/// Without a name it takes away every lock.
pub fn unlock(dir: &Path, who: Option<&str>) -> Result<(), String> {
    let _lock = lock_keys(dir)?;
    let mut all = if who.is_some() { locks(dir)? } else { Vec::new() };
    if let Some(who) = who {
        if all.iter().any(|l| l == EVERYTHING) {
            return Err("the whole host is locked: sudo nedry unlock takes away every lock".into());
        }
        let before = all.len();
        all.retain(|l| l != who);
        if all.len() == before {
            return Err(format!("{who:?} was not locked"));
        }
    }
    if !all.is_empty() {
        return replace(&dir.join(LOCKED), &(all.join("\n") + "\n"));
    }
    match std::fs::remove_file(dir.join(LOCKED)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{LOCKED}: {e}")),
        _ => Ok(()),
    }
}

/// Replaces the file in one step, so nobody reads half of it. The caller has `lock_keys`. JSON is valid YAML, and quotes every value.
pub fn write_key_file(dir: &Path, keys: &KeyFile) -> Result<(), String> {
    write_keys(dir, APPROVERS, keys)
}

pub fn write_keys(dir: &Path, file: &str, keys: &KeyFile) -> Result<(), String> {
    let mut text = String::from("# Passkeys accepted on this host. Managed by `nedry approver`.\n");
    for (approver, list) in keys {
        text.push_str(&format!("{approver}:\n"));
        for k in list {
            text.push_str(&format!(
                "  - name: {}\n    credential_id: {:?}\n    es256_public_key: {:?}\n    mldsa65_public_key: {:?}\n",
                k.name, k.credential_id, k.es256_public_key, k.mldsa65_public_key
            ));
            if k.policy {
                text.push_str("    policy: true\n");
            }
        }
        if list.is_empty() {
            text.pop();
            text.push_str(" []\n");
        }
    }
    if keys.is_empty() {
        text.push_str("{}\n");
    }
    replace(&dir.join(file), &text)
}

pub fn approvers(dir: &Path) -> Result<Vec<PinnedKey>, String> {
    pinned(dir, APPROVERS)
}

/// Those that may give access to repositories.
pub fn access_approvers(dir: &Path) -> Result<Vec<PinnedKey>, String> {
    pinned(dir, ACCESS_KEYS)
}

fn pinned(dir: &Path, file: &str) -> Result<Vec<PinnedKey>, String> {
    let mut keys = Vec::new();
    for (approver, list) in keys_in(dir, file)? {
        for entry in list {
            let decode = |s: &str| unb64(s).ok_or_else(|| format!("{file}: {approver}: key is not base64url"));
            keys.push(PinnedKey {
                es256: decode(&entry.es256_public_key)?,
                mldsa65: decode(&entry.mldsa65_public_key)?,
                credential_id: entry.credential_id,
                approver: approver.clone(),
                policy: entry.policy,
            });
        }
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hub_cannot_use_the_passkey_of_the_access_page() {
        let hub = "hub.example.com";
        assert_eq!(site_of("https://me.pages.example/nedry", hub).unwrap(), ("https://me.pages.example", "me.pages.example"));
        assert_eq!(site_of("https://localhost:8443", hub).unwrap(), ("https://localhost:8443", "localhost"));
        assert!(site_of("https://b.example.com", hub).is_ok() && site_of("https://ub.example.com", hub).is_ok());
        for bad in ["https://hub.example.com/x", "https://example.com", "https://com", "https://hub.example.com:8443"] {
            assert!(site_of(bad, hub).unwrap_err().contains("another name"), "{bad}");
        }
        assert!(site_of("https://example.com", "HUB.Example.com").is_err());
        for bad in [
            "",
            "https://",
            "https://:1",
            "http://a.example",
            "https://a.example/",
            "https://A.example",
            "https://a@b.example",
            "https://a.example:443/x",
        ] {
            assert!(site_of(bad, hub).unwrap_err().contains("needs https"), "{bad}");
        }
    }
}
