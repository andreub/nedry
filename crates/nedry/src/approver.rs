//! `nedry approver`: which passkeys this host accepts. Only for root, on the host itself.

use std::io::{BufRead, Write};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nedry_approval::{Site, check_enrollment};
use nedry_core::{Enrollment, EnrollmentAnswer, b64, fingerprint, random_id};

use crate::config::{self, KeyEntry};

const USAGE: &str = "\
nedry approver add NAME DEVICE       invite a phone to create its passkey
nedry approver list
nedry approver remove NAME DEVICE
Option: --config DIR (default /etc/nedry)";
const INVITATION: Duration = Duration::from_secs(600);

pub fn main(args: &[String]) -> i32 {
    let (mut dir, mut words) = ("/etc/nedry".to_owned(), Vec::new());
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match (arg.as_str(), arg == "--config") {
            (_, true) => dir = args.next().cloned().unwrap_or_default(),
            (word, _) => words.push(word),
        }
    }
    let dir = Path::new(&dir);
    let result = match words.as_slice() {
        ["add", name, device] => add(dir, name, device),
        ["remove", name, device] => remove(dir, name, device),
        ["list"] => list(dir),
        _ => Err(USAGE.to_owned()),
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn valid(word: &str) -> bool {
    let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    word.len() <= 40 && word.starts_with(|c: char| c.is_ascii_lowercase()) && word.chars().all(ok)
}

fn add(dir: &Path, name: &str, device: &str) -> Result<(), String> {
    if !valid(name) || !valid(device) {
        return Err("names use lowercase letters, digits and hyphens".into());
    }
    if config::key_file(dir)?.get(name).is_some_and(|l| l.iter().any(|k| k.name == device)) {
        return Err(format!("{name} already has a device called {device}: remove it first"));
    }
    let config = config::load(dir)?;
    let client = config::hub_client(&config, dir)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let invitation = Enrollment {
        v: 1,
        id: random_id().ok_or("no randomness available")?,
        host: config.host.clone(),
        approver: name.to_owned(),
        device: device.to_owned(),
        expires_at: now.saturating_add(INVITATION.as_secs()),
    };
    let bytes = serde_json::to_vec(&invitation).map_err(|e| e.to_string())?;
    let path = format!("/api/v1/enrollments/{}", invitation.id);
    // The hub holds each question for up to 25 s, until there is an answer.
    let mut conn = client.connect(Duration::from_secs(40)).map_err(|e| format!("hub not available: {e}"))?;
    let mut call = |method: &str, path: &str, body: &[u8]| {
        client.send(&mut conn, method, path, body, 64 * 1024).map_err(|e| format!("hub not available: {e}"))
    };
    match call("POST", "/api/v1/enrollments", &bytes)?.status {
        200 => {}
        status => return Err(format!("the hub answered {status}")),
    }
    println!("Open this link on the phone (10 minutes):\n\n  {}/enroll/{}\n", config.origin, invitation.id);
    let start = Instant::now();
    let answer: EnrollmentAnswer = loop {
        let answer = call("GET", &format!("{path}/answer"), b"")?;
        match answer.status {
            200 => break serde_json::from_slice(&answer.body).map_err(|e| format!("answer not understood: {e}"))?,
            204 if start.elapsed() < INVITATION => {}
            204 => return Err("nobody used the link in time".into()),
            status => return Err(format!("the hub answered {status}")),
        }
    };
    let site = Site { origin: &config.origin, rp_id: &config.hub_name };
    let mut report = |state: &str| {
        let body = format!(r#"{{"state":"{state}","exit":null}}"#);
        call("POST", &format!("/api/v1/requests/{}/result", invitation.id), body.as_bytes())
    };
    let key = match check_enrollment(&bytes, &answer, name, &site) {
        Ok(key) => key,
        Err(e) => {
            let _ = report("rejected");
            return Err(format!("the passkey did not verify ({e:?}). Nothing was added"));
        }
    };
    println!(
        "The phone shows a fingerprint. It must be exactly:\n\n  {}\n",
        fingerprint(&key.credential_id, &key.es256, &key.mldsa65)
    );
    println!("Whoever has this passkey can approve anything that the policy lets {name} approve on {}.", config.host);
    print!("Is it the same? Type yes to accept: ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
    if line.trim() != "yes" {
        let _ = report("rejected");
        return Err("Nothing was added".into());
    }
    let mut keys = config::key_file(dir)?;
    keys.entry(name.to_owned()).or_default().push(KeyEntry {
        name: device.to_owned(),
        credential_id: key.credential_id,
        es256_public_key: b64(&key.es256),
        mldsa65_public_key: b64(&key.mldsa65),
    });
    config::write_key_file(dir, &keys)?;
    let _ = report("succeeded");
    println!("Added. {name} can approve from {device} now.");
    Ok(())
}

fn list(dir: &Path) -> Result<(), String> {
    for (name, list) in config::key_file(dir)? {
        for k in list {
            println!("{name}\t{}\t{}...", k.name, k.credential_id.chars().take(12).collect::<String>());
        }
    }
    Ok(())
}

fn remove(dir: &Path, name: &str, device: &str) -> Result<(), String> {
    let mut keys = config::key_file(dir)?;
    let list = keys.get_mut(name).ok_or("no such approver")?;
    let before = list.len();
    list.retain(|k| k.name != device);
    if list.len() == before {
        return Err("no such device".into());
    }
    config::write_key_file(dir, &keys)?;
    println!("Removed. It takes effect at once on this host; repeat it on the others.");
    Ok(())
}
