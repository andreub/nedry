//! The hosts that the keeper believes, one file for each. Only the owner adds them, in the terminal of the keeper.

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use nedry_approval::PinnedKey;
use nedry_core::{HostTrust, host_key_id, unb64, valid_name};

use crate::order::Trusted;

type Result<T> = std::result::Result<T, String>;
const SUFFIX: &str = ".json";

fn folder(data: &Path) -> PathBuf {
    data.join("hosts")
}

fn read(text: &str) -> Result<Trusted> {
    let said: HostTrust = serde_json::from_str(text).map_err(|_| "that is not what `nedry keeper trust` prints")?;
    let key = |text: &str, length: usize| {
        unb64(text).filter(|k| k.len() == length).ok_or_else(|| "one of the keys is not valid".to_owned())
    };
    const ES256: usize = 65;
    const ML_DSA_65: usize = 1952;
    if said.v != 1 || !valid_name(&said.host) {
        return Err("that is of another version of Nedry, or has no valid name".into());
    }
    if said.origin.strip_prefix("https://").is_none_or(|h| h.split(':').next() != Some(said.rp_id.as_str())) {
        return Err("the address of the hub is not valid".into());
    }
    if said.approvers.is_empty() {
        return Err("that host has no approvers yet: add a passkey there first".into());
    }
    let approvers = said.approvers.into_iter().map(|k| {
        let (es256, mldsa65) = (key(&k.es256, ES256)?, key(&k.mldsa65, ML_DSA_65)?);
        Ok(PinnedKey { approver: k.approver, credential_id: k.credential_id, es256, mldsa65, policy: k.policy })
    });
    Ok(Trusted {
        approvers: approvers.collect::<Result<_>>()?,
        es256: key(&said.es256, ES256)?,
        mldsa65: key(&said.mldsa65, ML_DSA_65)?,
        host: said.host,
        origin: said.origin,
        rp_id: said.rp_id,
    })
}

/// A file that is damaged is an error for all of them: it is not known what the owner wanted.
pub fn load(data: &Path) -> Result<Vec<Trusted>> {
    let found = match std::fs::read_dir(folder(data)) {
        Ok(found) => found,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", folder(data).display())),
    };
    let mut hosts = Vec::new();
    for file in found {
        let path = file.map_err(|e| e.to_string())?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(SUFFIX)) else { continue };
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let host = read(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if host.host != name {
            return Err(format!("{}: it is of another host", path.display()));
        }
        hosts.push(host);
    }
    hosts.sort_by(|a, b| a.host.cmp(&b.host));
    Ok(hosts)
}

/// Takes the place of what was known of that host. Returns its name.
pub fn add(data: &Path, text: &str) -> Result<String> {
    let host = read(text)?.host;
    let (folder, file) = (folder(data), folder(data).join(format!("{host}{SUFFIX}")));
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    crate::write_private(&file, text.trim().as_bytes())?;
    Ok(host)
}

pub fn remove(data: &Path, host: &str) -> Result<()> {
    if !valid_name(host) {
        return Err(format!("{host:?} is not the name of a host"));
    }
    std::fs::remove_file(folder(data).join(format!("{host}{SUFFIX}"))).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => format!("the keeper does not know {host}"),
        _ => e.to_string(),
    })
}

/// One line for a person: the name, a short name for its keys, which the host prints too, and who approves.
pub fn describe(host: &Trusted) -> String {
    let id = host_key_id(&nedry_core::b64(&host.es256), &nedry_core::b64(&host.mldsa65));
    let mut names: Vec<&str> = host.approvers.iter().map(|k| k.approver.as_str()).collect();
    names.dedup();
    format!("{}\t{}\tapproved by {}", host.host, id.get(..16).unwrap_or(&id), names.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::order::tests::world;

    #[test]
    fn only_what_the_host_printed_is_trusted() {
        let data = std::env::temp_dir().join(format!("nedry-trust-{}", std::process::id()));
        assert!(load(&data).unwrap().is_empty());
        let said = world().says();
        let text = serde_json::to_string(&said).unwrap();
        assert_eq!(add(&data, &format!("{text}\n")).unwrap(), "host-a");
        let all = load(&data).unwrap();
        assert!(all.len() == 1 && all[0].approvers[0].policy && describe(&all[0]).starts_with("host-a\t"));
        for bad in [
            "{}".to_owned(),
            text.replace("host-a", "../host-a"),
            text.replace("\"v\":1", "\"v\":2"),
            text.replace("\"v\":1", "\"v\":1,\"more\":1"),
            text.replace("https://", "http://"),
            text.replace("https://nedry.example.com", "https://nedry.example.com.evil.example"),
            text.replace(&said.mldsa65, "AAAA"),
            serde_json::to_string(&HostTrust { approvers: Vec::new(), ..said.clone() }).unwrap(),
        ] {
            assert!(add(&data, &bad).is_err(), "{bad:.80}");
        }
        assert!(remove(&data, "../hosts/host-a").is_err() && remove(&data, "host-b").is_err());
        // A file under another name, or damaged, stops everything.
        std::fs::copy(data.join("hosts/host-a.json"), data.join("hosts/host-b.json")).unwrap();
        assert!(load(&data).is_err());
        remove(&data, "host-b").unwrap();
        remove(&data, "host-a").unwrap();
        assert!(load(&data).unwrap().is_empty());
        std::fs::remove_dir_all(data).unwrap();
    }
}
