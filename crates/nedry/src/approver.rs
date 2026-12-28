//! `nedry approver`: which passkeys this host accepts. Only for root, on the host itself.

use std::path::Path;
use std::time::{Duration, Instant};

use nedry_approval::{Site, check_pairing, check_removal};
use nedry_core::{MAX_MESSAGE_BYTES, Paired, Pairing, Removal, b64, fingerprint, random_id, unb64, valid_name};

use crate::config::{self, KeyEntry};

const USAGE: &str = "\
nedry approver add NAME              show a link to add this host, or a passkey, from the phone
nedry approver list                  with their fingerprints
nedry approver remove NAME DEVICE
Options: --config DIR (default /etc/nedry)
         --another (for add: a different passkey for somebody who has one here)";
const PATIENCE: Duration = Duration::from_secs(900);

pub fn main(args: &[String]) -> i32 {
    let (mut dir, mut words, mut another) = ("/etc/nedry".to_owned(), Vec::new(), false);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match (arg.as_str(), arg == "--config") {
            (_, true) => dir = args.next().cloned().unwrap_or_default(),
            ("--another", _) => another = true,
            (word, _) => words.push(word),
        }
    }
    let dir = Path::new(&dir);
    let result = match words.as_slice() {
        ["add", name] => add(dir, name, another),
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

/// The name comes from the hub, so only letters, digits and hyphens of it get into the file and the terminal.
fn device_name(raw: &str, taken: &[KeyEntry]) -> String {
    let plain: String = raw.to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).take(30).collect();
    let plain = plain.trim_matches('-');
    let plain = if valid_name(plain) { plain } else { "device" };
    let free = |name: &String| !taken.iter().any(|k| k.name == *name);
    let more = (2u32..).map(|n| format!("{plain}-{n}"));
    std::iter::once(plain.to_owned()).chain(more).find(free).unwrap_or_default()
}

/// Shows a link with a secret and waits until somebody opens it on the phone and says yes with their passkey. The secret
/// goes after `#`, so it does not travel to the hub, and the answer comes with a proof made from it.
///
/// One passkey is for all the devices that share it, so a second one is only added when it is asked for.
pub fn add(dir: &Path, name: &str, another: bool) -> Result<(), String> {
    if !valid_name(name) {
        return Err("names use lowercase letters, digits and hyphens".into());
    }
    let config = config::load(dir)?;
    let client = config::hub_client(&config, dir)?;
    let secret = random_id().ok_or("no randomness available")?;
    let secret_bytes = unb64(&secret).unwrap_or_default();
    let pairing = Pairing { id: Pairing::id_of(&secret_bytes), host: config.host.clone(), approver: name.to_owned() };
    let mut conn = None;
    let mut call = |method: &str, path: &str, body: &[u8]| {
        client
            .send_reusing(&mut conn, Duration::from_secs(10), method, path, &[], body, MAX_MESSAGE_BYTES)
            .map_err(|e| format!("hub not available: {e}"))
    };
    let known: Vec<String> = config::key_file(dir)?.remove(name).unwrap_or_default().into_iter().map(|k| k.name).collect();
    // A host that the hub does not know needs the link, also if it has the passkey.
    if !another && !known.is_empty() && call("POST", "/api/v1/ping", b"")?.status == 200 {
        return Err(format!(
            "{} is added already, and {name} can approve on it with the passkey of {}. Nothing changed.\n\
             To accept a different passkey too: nedry approver add {name} --another",
            config.host,
            known.join(", ")
        ));
    }
    let body = serde_json::to_vec(&pairing).map_err(|e| e.to_string())?;
    match call("POST", "/api/v1/pairings", &body)?.status {
        202 => {}
        404 => return Err("the hub is older than this program: update it first".into()),
        status => return Err(format!("the hub answered {status}")),
    }
    let link = format!("{}/pair#{secret}", config.origin);
    println!();
    if let Ok(code) = qrcode::QrCode::new(&link) {
        // Always black on white: in a dark terminal the colours would be the other way round, and some readers fail.
        for line in code.render::<qrcode::render::unicode::Dense1x2>().build().lines() {
            println!("\x1b[38;5;16;48;5;231m{line}\x1b[0m");
        }
    }
    println!("Scan it with the phone, or open this link there (15 minutes):\n\n  {link}\n");
    println!("Do not share it: whoever opens it can become {name} on {}.", config.host);

    let start = Instant::now();
    let mut told = false;
    let paired: Paired = loop {
        if start.elapsed() > PATIENCE {
            return Err("nobody used the link in time. Nothing was added".into());
        }
        std::thread::sleep(Duration::from_secs(1));
        let answer = match call("GET", &format!("/api/v1/pairings/{}/answer", pairing.id), b"") {
            Ok(answer) => answer,
            Err(e) => {
                if !std::mem::replace(&mut told, true) {
                    println!("{e}. Still trying: the code will work again");
                }
                continue;
            }
        };
        match answer.status {
            200 => break serde_json::from_slice(&answer.body).map_err(|e| format!("answer not understood: {e}"))?,
            202 => {}
            // It has restarted, maybe too fast to notice. The link is still good, because the secret is here.
            404 => {
                if call("POST", "/api/v1/pairings", &body).is_ok_and(|a| a.status == 202) {
                    println!("The hub is back.");
                    told = false;
                }
            }
            410 => return Err("a newer code of this host took its place. Nothing was added with this one".into()),
            status => return Err(format!("the hub answered {status}")),
        }
    };
    let pinned = pin(dir, name, &config, &pairing, &paired, &secret_bytes);
    // The phone waits for this, so it never says that something was added when it was not.
    let outcome = match &pinned {
        Ok((_, true)) => "added",
        Ok((_, false)) => "known",
        Err(_) => "refused",
    };
    let body = serde_json::json!({ "outcome": outcome }).to_string();
    let told = call("POST", &format!("/api/v1/pairings/{}/outcome", pairing.id), body.as_bytes());
    println!("{}", pinned?.0);
    match told {
        Ok(answer) if answer.status == 200 => Ok(()),
        Ok(answer) => Err(format!("but the hub did not add this host ({}): run this again", answer.status)),
        Err(e) => Err(format!("but it could not be told to the hub ({e}): run this again")),
    }
}

/// Checks everything that came from the phone, without believing the hub. Says what happened, and if it is new here.
fn pin(
    dir: &Path,
    name: &str,
    config: &config::Config,
    pairing: &Pairing,
    paired: &Paired,
    secret: &[u8],
) -> Result<(String, bool), String> {
    if !paired.is_from(secret) {
        return Err("ALERT: the answer was not made with this link. Nothing was added. Check the hub before you go on".into());
    }
    let site = Site { origin: &config.origin, rp_id: &config.hub_name };
    let text = pairing.text(&config.hub_name, &config::token_hash(dir)?);
    let key = check_pairing(&text, &paired.passkey, name, &site)
        .map_err(|e| format!("the passkey did not verify ({e:?}). Nothing was added"))?;

    let mut keys = config::key_file(dir)?;
    if let Some((owner, k)) =
        keys.iter().flat_map(|(n, l)| l.iter().map(move |k| (n, k))).find(|(_, k)| k.credential_id == key.credential_id)
    {
        return Ok((format!("This host trusted that passkey already: {owner}, {}. Nothing changed.", k.name), false));
    }
    let list = keys.entry(name.to_owned()).or_default();
    let device = device_name(&paired.device, list);
    list.push(KeyEntry {
        name: device.clone(),
        credential_id: key.credential_id,
        es256_public_key: b64(&key.es256),
        mldsa65_public_key: b64(&key.mldsa65),
    });
    config::write_key_file(dir, &keys)?;
    Ok((format!("Added. {name} can approve on {} with the passkey of {device}.", config.host), true))
}

/// Somebody removed a passkey on the phone. The hub only carries it, so this host checks the signature with the keys that it
/// has: of that passkey, or of an older one of the same person. `None` if it was not here.
pub fn forget(dir: &Path, removal: &Removal, site: &Site) -> Result<Option<(String, String)>, String> {
    let mut keys = config::key_file(dir)?;
    let place = |list: &[KeyEntry], id: &str| list.iter().position(|k| k.credential_id == id);
    let Some((owner, list, target)) = keys.iter_mut().find_map(|(n, l)| place(l, &removal.id).map(|t| (n.clone(), l, t))) else {
        return Ok(None);
    };
    let by = &removal.by;
    let signer = place(list, &by.assertion.credential_id).filter(|s| *s <= target).and_then(|s| list.get(s));
    let signer = signer.ok_or("it is not signed by that passkey, nor by an older one of the same person")?;
    if (&signer.es256_public_key, &signer.mldsa65_public_key) != (&by.es256, &by.mldsa65) {
        return Err("the keys are not the ones of this host".into());
    }
    check_removal(removal, site).map_err(|e| format!("the signature is not good ({e:?})"))?;
    let gone = list.remove(target);
    config::write_key_file(dir, &keys)?;
    Ok(Some((owner, gone.name)))
}

fn list(dir: &Path) -> Result<(), String> {
    for (name, list) in config::key_file(dir)? {
        for k in list {
            let bytes = |text: &str| unb64(text).unwrap_or_default();
            let print = fingerprint(&k.credential_id, &bytes(&k.es256_public_key), &bytes(&k.mldsa65_public_key));
            println!("{name}\t{}\t{print}", k.name);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_from_the_hub_are_harmless() {
        let entry = |name: &str| KeyEntry {
            name: name.into(),
            credential_id: String::new(),
            es256_public_key: String::new(),
            mldsa65_public_key: String::new(),
        };
        for (raw, name) in [
            ("iphone17", "iphone17"),
            ("My Phone", "my-phone"),
            ("a\nevil: []\x1b[2J", "a-evil------2j"),
            ("", "device"),
            ("--", "device"),
            ("\u{202e}ñ", "device"),
        ] {
            assert_eq!(device_name(raw, &[]), name);
        }
        assert!(valid_name(&device_name(&"x".repeat(500), &[])));
        assert_eq!(device_name("phone", &[entry("phone"), entry("phone-2")]), "phone-3");
    }
}
