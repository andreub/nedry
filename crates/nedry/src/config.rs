//! Files in `/etc/nedry`. They are read again for each request, so a change applies at once.

use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use nedry_approval::PinnedKey;
use nedry_core::unb64;
use nedry_policy::{Policy, parse_requesters};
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
    #[serde(default)]
    pub limits: Limits,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub per_hour: usize,
    pub denials: u32,
    pub pause_seconds: u64,
    pub command_seconds: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { per_hour: 20, denials: 2, pause_seconds: 300, command_seconds: 900 }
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

pub fn token(dir: &Path) -> Result<String, String> {
    Ok(read_private(&dir.join("hub-token"))?.trim().to_owned())
}

pub fn policy(dir: &Path) -> Result<Policy, String> {
    Policy::parse(&read_private(&dir.join("policy.yaml"))?).map_err(|e| format!("policy.yaml: {e}"))
}

pub fn requesters(dir: &Path) -> Result<BTreeMap<String, u32>, String> {
    let passwd = std::fs::read_to_string("/etc/passwd").map_err(|e| e.to_string())?;
    parse_requesters(&read_private(&dir.join("requesters.yaml"))?, &passwd).map_err(|e| format!("requesters.yaml: {e}"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyEntry {
    #[serde(rename = "name")]
    _name: String,
    credential_id: String,
    es256_public_key: String,
    mldsa65_public_key: String,
}

pub fn approvers(dir: &Path) -> Result<Vec<PinnedKey>, String> {
    let text = read_private(&dir.join("approvers.yaml"))?;
    let entries: BTreeMap<String, Vec<KeyEntry>> = serde_saphyr::from_str(&text).map_err(|e| format!("approvers.yaml: {e}"))?;
    let mut keys = Vec::new();
    for (approver, list) in entries {
        for entry in list {
            let decode = |s: &str| unb64(s).ok_or_else(|| format!("approvers.yaml: {approver}: key is not base64url"));
            keys.push(PinnedKey {
                es256: decode(&entry.es256_public_key)?,
                mldsa65: decode(&entry.mldsa65_public_key)?,
                credential_id: entry.credential_id,
                approver: approver.clone(),
            });
        }
    }
    Ok(keys)
}
