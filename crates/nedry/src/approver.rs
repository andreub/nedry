//! `nedry approver`: which passkeys this host accepts. Only for root, on the host itself.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nedry_approval::{PinnedKey, Site, check_endorsement, check_pairing, check_removal};
use nedry_core::{
    Endorsement, MAX_MESSAGE_BYTES, NewPasskey, Paired, Pairing, Removal, b64, fingerprint, random_id, unb64, valid_name,
};

use crate::access::HostKey;
use crate::config::{self, KeyEntry};

pub const USAGE: &str = "\
nedry approver add NAME              show a link to add this host, or a passkey, from the phone
nedry approver list                  with their fingerprints
nedry approver remove NAME DEVICE    with --access, one that gives access
nedry approver policy NAME DEVICE on|off   it may also sign new policies for this host
nedry approver access NAME           show a link to let a person who approves here give access to repositories
Options: --config DIR (default /etc/nedry)
         --another (for add: a different passkey for somebody who has one here)";
const PATIENCE: Duration = Duration::from_secs(900);

pub fn main(args: &[String]) -> i32 {
    let (mut dir, mut words, mut another, mut file) = ("/etc/nedry".to_owned(), Vec::new(), false, config::APPROVERS);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match (arg.as_str(), arg == "--config") {
            (_, true) => dir = args.next().cloned().unwrap_or_default(),
            ("--another", _) => another = true,
            ("--access", _) => file = config::ACCESS_KEYS,
            (word, _) => words.push(word),
        }
    }
    let dir = Path::new(&dir);
    let result = match words.as_slice() {
        ["add", name] => add(dir, name, another),
        ["access", name] => give_access(dir, name, another),
        ["remove", name, device] => remove(dir, file, name, device),
        ["policy", name, device, on @ ("on" | "off")] => may_sign_policies(dir, name, device, *on == "on"),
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

/// The page that a passkey belongs to, and where this host keeps it.
struct Target {
    file: &'static str,
    origin: String,
    rp_id: String,
    /// How this host is called in what the passkey signs: the hash of its token, or the one of its keys.
    known_as: String,
    link: String,
    /// What the link has after the secret, for the page that gives access.
    tells: Option<serde_json::Value>,
}

/// Shows a link with a secret and waits until somebody opens it on the phone and says yes with their passkey. The secret
/// goes after `#`, so it does not travel to the hub, and the answer comes with a proof made from it.
///
/// One passkey is for all the devices that share it, so a second one is only added when it is asked for.
pub fn add(dir: &Path, name: &str, another: bool) -> Result<(), String> {
    let config = config::load(dir)?;
    let target = Target {
        file: config::APPROVERS,
        known_as: config::token_hash(dir)?,
        link: format!("{}/pair", config.origin),
        origin: config.origin.clone(),
        rp_id: config.hub_name.clone(),
        tells: None,
    };
    join(dir, &config, name, another, &target)
}

/// The same for the passkey of the page that gives access to repositories. The page is not of the hub, so everything that it
/// has to know, to not believe the hub later, is in the link: the keys of this host, and the ones that approve pushes.
fn give_access(dir: &Path, name: &str, another: bool) -> Result<(), String> {
    let config = config::load(dir)?;
    let (origin, rp_id) = config.access_site()?.ok_or("this host has no `access_page` in nedryd.yaml")?;
    if config.policy != config::PolicySource::Signed {
        return Err("to give access changes the policy: this host needs `policy: signed` in nedryd.yaml first".into());
    }
    // Of everybody who approves here: a rule may name another person, and the gate has every rule of the repository.
    let pinned = config::approvers(dir)?;
    let keys: std::collections::BTreeSet<String> = pinned.iter().map(|k| b64(&k.es256)).collect();
    if !pinned.iter().any(|k| k.approver == name) {
        return Err(format!("{name} does not approve here yet: nedry approver add {name}"));
    }
    let known_as = HostKey::load(dir)?.id();
    let tells = serde_json::json!({ "v": 1, "host": config.host, "approver": name, "hub": config.origin, "keys": keys,
        "host_key": known_as });
    let link = format!("{}/", config.access_page.as_deref().unwrap_or_default());
    let (origin, rp_id) = (origin.to_owned(), rp_id.to_owned());
    let target = Target { file: config::ACCESS_KEYS, origin, rp_id, known_as, link, tells: Some(tells) };
    join(dir, &config, name, another, &target)
}

fn join(dir: &Path, config: &config::Config, name: &str, another: bool, target: &Target) -> Result<(), String> {
    if !valid_name(name) {
        return Err("names use lowercase letters, digits and hyphens".into());
    }
    let client = config::hub_client(config, dir)?;
    let secret = random_id().ok_or("no randomness available")?;
    let secret_bytes = unb64(&secret).unwrap_or_default();
    let page = target.tells.is_some();
    let pairing = Pairing { id: Pairing::id_of(&secret_bytes), host: config.host.clone(), approver: name.to_owned(), page };
    let mut conn = None;
    let mut call = |method: &str, path: &str, body: &[u8]| {
        client
            .send_reusing(&mut conn, Duration::from_secs(10), method, path, &[], body, MAX_MESSAGE_BYTES)
            .map_err(|e| format!("hub not available: {e}"))
    };
    let known: Vec<String> =
        config::keys_in(dir, target.file)?.remove(name).unwrap_or_default().into_iter().map(|k| k.name).collect();
    if page && !another && !known.is_empty() {
        return Err(format!(
            "{name} can give access here already, with the passkey of {}. Nothing changed.\n\
             To show the link again, or for a different passkey: nedry approver access {name} --another",
            known.join(", ")
        ));
    }
    // A host that the hub does not know needs the link, also if it has the passkey.
    if !page && !another && !known.is_empty() && call("POST", "/api/v1/ping", b"")?.status == 200 {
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
        404 | 400 | 422 => return Err("the hub is older than this program: update it first".into()),
        403 if page => return Err(format!("the hub has not accepted this host yet: nedry approver add {name}")),
        status => return Err(format!("the hub answered {status}")),
    }
    let link = match &target.tells {
        None => format!("{}#{secret}", target.link),
        // The secret is only for the page and this terminal: the hub does not get the part after `#` of another site.
        Some(tells) => format!("{}#add.{secret}.{}", target.link, b64(tells.to_string().as_bytes())),
    };
    println!();
    if let Ok(code) = qrcode::QrCode::new(&link) {
        // Always black on white: in a dark terminal the colours would be the other way round, and some readers fail.
        for line in code.render::<qrcode::render::unicode::Dense1x2>().build().lines() {
            println!("\x1b[38;5;16;48;5;231m{line}\x1b[0m");
        }
    }
    println!("Scan it with the phone, or open this link there (15 minutes):\n\n  {link}\n");
    let can = if page { format!("give access to repositories as {name}") } else { format!("become {name}") };
    println!("Do not share it: whoever opens it can {can} on {}.", config.host);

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
    let pinned = pin(dir, name, target, &pairing, &paired, &secret_bytes);
    // The phone waits for this, so it never says that something was added when it was not.
    let outcome = match &pinned {
        Ok((_, true)) => "added",
        Ok((_, false)) => "known",
        Err(_) => "refused",
    };
    let body = serde_json::json!({ "outcome": outcome }).to_string();
    let told = call("POST", &format!("/api/v1/pairings/{}/outcome", pairing.id), body.as_bytes());
    println!("{}", pinned?.0);
    if page {
        return told.map(|_| ());
    }
    if let Ok(ids) = held(dir).and_then(|ids| serde_json::to_vec(&ids).map_err(|e| e.to_string())) {
        let _ = call("POST", "/api/v1/passkeys/held", &ids);
    }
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
    target: &Target,
    pairing: &Pairing,
    paired: &Paired,
    secret: &[u8],
) -> Result<(String, bool), String> {
    if !paired.is_from(secret) {
        return Err("ALERT: the answer was not made with this link. Nothing was added. Check the hub before you go on".into());
    }
    let site = Site { origin: &target.origin, rp_id: &target.rp_id };
    let text = pairing.text(&target.rp_id, &target.known_as);
    let key = check_pairing(&text, &paired.passkey, name, &site)
        .map_err(|e| format!("the passkey did not verify ({e:?}). Nothing was added"))?;

    let _lock = config::lock_keys(dir)?;
    let mut keys = config::keys_in(dir, target.file)?;
    if let Some((owner, k)) =
        keys.iter().flat_map(|(n, l)| l.iter().map(move |k| (n, k))).find(|(_, k)| k.credential_id == key.credential_id)
    {
        return Ok((format!("This host trusted that passkey already: {owner}, {}. Nothing changed.", k.name), false));
    }
    let list = keys.entry(name.to_owned()).or_default();
    let device = device_name(&paired.device, list);
    // The other one is only for this, and root has just said so here.
    list.push(KeyEntry { policy: pairing.page, ..entry(device.clone(), key) });
    config::write_keys(dir, target.file, &keys)?;
    let what = if pairing.page { "give access to repositories" } else { "approve" };
    Ok((format!("Added. {name} can {what} on {} with the passkey of {device}.", pairing.host), true))
}

/// The passkeys of this host, for the orders that somebody signed on the phone. The hub only carries them, so each one is
/// checked with the keys that are here.
pub struct Trusted {
    pub dir: PathBuf,
    pub origin: String,
    pub hub_name: String,
}

type Place = (String, usize);

/// The IDs of all the passkeys of this host.
fn held(dir: &Path) -> Result<Vec<String>, String> {
    Ok(config::key_file(dir)?.into_values().flatten().map(|k| k.credential_id).collect())
}

impl Trusted {
    fn site(&self) -> Site<'_> {
        Site { origin: &self.origin, rp_id: &self.hub_name }
    }

    fn place(keys: &config::KeyFile, id: &str) -> Option<Place> {
        keys.iter().find_map(|(owner, l)| l.iter().position(|k| k.credential_id == id).map(|at| (owner.clone(), at)))
    }

    /// Whose passkey signed it, if it is one of this host.
    fn signer(keys: &config::KeyFile, by: &NewPasskey) -> Result<Place, String> {
        let place = Self::place(keys, &by.assertion.credential_id).ok_or("it is not signed by a passkey of this host")?;
        let pinned = keys.get(&place.0).and_then(|l| l.get(place.1));
        if pinned.is_none_or(|k| (&k.es256_public_key, &k.mldsa65_public_key) != (&by.es256, &by.mldsa65)) {
            return Err("the keys are not the ones of this host".into());
        }
        Ok(place)
    }

    pub fn ids(&self) -> Result<Vec<String>, String> {
        held(&self.dir)
    }

    /// Removes a passkey, if that one signed it, or an older one of the same person. Never the last one: then nobody could
    /// approve anything here. That is only for root, on the terminal. `None` if it was not here.
    pub fn forget(&self, removal: &Removal) -> Result<Option<String>, String> {
        let _lock = config::lock_keys(&self.dir)?;
        let mut keys = config::key_file(&self.dir)?;
        let Some((owner, target)) = Self::place(&keys, &removal.id) else { return Ok(None) };
        let (person, signer) = Self::signer(&keys, &removal.by)?;
        if person != owner || signer > target {
            return Err("it is not signed by that passkey, nor by an older one of the same person".into());
        }
        check_removal(removal, &self.site()).map_err(|e| format!("the signature is not good ({e:?})"))?;
        if keys.values().map(Vec::len).sum::<usize>() < 2 {
            return Err("it is the last one, and nobody could approve anything here".into());
        }
        let list = keys.get_mut(&owner).ok_or("no such approver")?;
        let gone = list.remove(target);
        config::write_key_file(&self.dir, &keys)?;
        Ok(Some(format!("{owner}, {}", gone.name)))
    }

    /// Accepts one more passkey for the same person that signed it. `None` if it was here.
    pub fn accept(&self, order: &Endorsement) -> Result<Option<String>, String> {
        let _lock = config::lock_keys(&self.dir)?;
        config::not_locked(&self.dir, None)?;
        let mut keys = config::key_file(&self.dir)?;
        let (owner, _) = Self::signer(&keys, &order.by)?;
        let new = check_endorsement(order, &self.site()).map_err(|e| format!("the signature is not good ({e:?})"))?;
        if Self::place(&keys, &new.credential_id).is_some() {
            return Ok(None);
        }
        let list = keys.get_mut(&owner).ok_or("no such approver")?;
        let device = device_name(&order.device, list);
        list.push(entry(device.clone(), new));
        config::write_key_file(&self.dir, &keys)?;
        Ok(Some(format!("{owner}, {device}")))
    }
}

fn entry(name: String, key: PinnedKey) -> KeyEntry {
    // Signing policies is a permission that only root gives, on the host. A new passkey never brings it.
    KeyEntry {
        name,
        credential_id: key.credential_id,
        es256_public_key: b64(&key.es256),
        mldsa65_public_key: b64(&key.mldsa65),
        policy: false,
    }
}

fn list(dir: &Path) -> Result<(), String> {
    let access = config::keys_in(dir, config::ACCESS_KEYS)?;
    for (name, list, access) in
        config::key_file(dir)?.into_iter().map(|(n, l)| (n, l, false)).chain(access.into_iter().map(|(n, l)| (n, l, true)))
    {
        for k in list {
            let bytes = |text: &str| unb64(text).unwrap_or_default();
            let print = fingerprint(&k.credential_id, &bytes(&k.es256_public_key), &bytes(&k.mldsa65_public_key));
            println!(
                "{name}\t{}\t{print}{}",
                k.name,
                if access {
                    "\taccess"
                } else if k.policy {
                    "\tpolicy"
                } else {
                    ""
                }
            );
        }
    }
    Ok(())
}

/// Whoever has it can give any permission on this host, so only root gives it, here.
fn may_sign_policies(dir: &Path, name: &str, device: &str, on: bool) -> Result<(), String> {
    let _lock = config::lock_keys(dir)?;
    let mut keys = config::key_file(dir)?;
    let key = keys.get_mut(name).ok_or("no such approver")?.iter_mut().find(|k| k.name == device).ok_or("no such device")?;
    key.policy = on;
    config::write_key_file(dir, &keys)?;
    println!("{name}, {device}: {} sign new policies for this host.", if on { "may now" } else { "can no longer" });
    if on && config::load(dir)?.policy != config::PolicySource::Signed {
        println!("This host does not take them yet: it needs `policy: signed` in nedryd.yaml, and a restart.");
    }
    Ok(())
}

fn remove(dir: &Path, file: &str, name: &str, device: &str) -> Result<(), String> {
    let _lock = config::lock_keys(dir)?;
    let mut keys = config::keys_in(dir, file)?;
    let list = keys.get_mut(name).ok_or("no such approver")?;
    let before = list.len();
    list.retain(|k| k.name != device);
    if list.len() == before {
        return Err("no such device".into());
    }
    config::write_keys(dir, file, &keys)?;
    println!("Removed. It takes effect at once on this host; repeat it on the others.");
    if file == config::APPROVERS && keys.values().all(Vec::is_empty) {
        println!("It was the last one: nobody can approve anything here until you run nedry approver add {name}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use nedry_core::{ENROLL_CONTEXT, TRUST_CONTEXT};
    use nedry_testkey::SoftKey;

    #[test]
    fn names_from_the_hub_are_harmless() {
        let entry = |name: &str| KeyEntry {
            name: name.into(),
            credential_id: String::new(),
            es256_public_key: String::new(),
            mldsa65_public_key: String::new(),
            policy: false,
        };
        for (raw, name) in [
            ("phone17", "phone17"),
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

    const ORIGIN: &str = "https://hub.example.net";
    const NAME: &str = "hub.example.net";

    fn order(new: &SoftKey, by: &SoftKey, at: u64) -> Endorsement {
        let passkey = new.prove(ENROLL_CONTEXT, NAME.as_bytes(), ORIGIN, NAME);
        let mut order = Endorsement { by: passkey.clone(), passkey, device: "tablet".into(), at };
        order.by = by.prove(TRUST_CONTEXT, order.text(NAME).as_bytes(), ORIGIN, NAME);
        order
    }

    /// A hacked hub can send any order. Only the signature of a passkey of this host counts.
    #[test]
    fn the_hub_cannot_add_a_passkey() {
        let (key, thief) = (SoftKey::new(), SoftKey::new());
        let dir = std::env::temp_dir().join(format!("nedry-orders-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = PinnedKey {
            approver: String::new(),
            credential_id: key.id.clone(),
            es256: key.es256_public(),
            mldsa65: key.mldsa65_public(),
            policy: false,
        };
        let keys = [("admin".to_owned(), vec![entry("phone".into(), good)])].into_iter().collect();
        config::write_key_file(&dir, &keys).unwrap();
        let trusted = Trusted { dir: dir.clone(), origin: ORIGIN.into(), hub_name: NAME.into() };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

        let mut keys_too = order(&thief, &thief, now);
        keys_too.by.assertion.credential_id = key.id.clone();
        (keys_too.by.es256, keys_too.by.mldsa65) = (b64(&key.es256_public()), b64(&key.mldsa65_public()));
        let mut swapped = order(&SoftKey::new(), &key, now);
        swapped.passkey = order(&thief, &thief, now).passkey;
        let mut unproven = order(&thief, &key, now);
        unproven.passkey.assertion.es256 = order(&SoftKey::new(), &key, now).passkey.assertion.es256;
        let mut other_use = order(&thief, &key, now);
        other_use.by = key.prove(ENROLL_CONTEXT, other_use.text(NAME).as_bytes(), ORIGIN, NAME);
        for (name, bad) in [
            ("signed by itself", order(&thief, &thief, now)),
            ("with the public keys of the good one", keys_too),
            ("not the one that was signed", swapped),
            ("too old", order(&thief, &key, now - 400)),
            ("from the future", order(&thief, &key, now + 400)),
            ("it does not prove that it works", unproven),
            ("signed for something else", other_use),
        ] {
            assert!(trusted.accept(&bad).is_err(), "{name}");
            assert_eq!(trusted.ids().unwrap(), std::slice::from_ref(&key.id), "{name}");
        }
        assert_eq!(trusted.accept(&order(&thief, &key, now)).unwrap().as_deref(), Some("admin, tablet"));
        assert_eq!(trusted.accept(&order(&thief, &key, now)).unwrap(), None);
        assert_eq!(trusted.ids().unwrap(), [key.id.clone(), thief.id.clone()]);

        // Somebody removes the first one on the terminal just when an order arrives: it must not come back.
        let (new, held) = (order(&SoftKey::new(), &thief, now), config::lock_keys(&dir).unwrap());
        std::thread::scope(|s| {
            let mut keys = config::key_file(&dir).unwrap();
            let accepted = s.spawn(|| trusted.accept(&new));
            std::thread::sleep(Duration::from_millis(300));
            keys.get_mut("admin").unwrap().remove(0);
            config::write_key_file(&dir, &keys).unwrap();
            drop(held);
            assert!(accepted.join().unwrap().unwrap().is_some());
        });
        assert_eq!(trusted.ids().unwrap(), [thief.id.clone(), new.passkey.assertion.credential_id]);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
