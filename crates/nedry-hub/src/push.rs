//! Web push without content: it only says "there is something to see". So nothing has to be encrypted for the phone
//! with classical cryptography, and the push service learns nothing but the moment.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use axum::http::StatusCode;
use nedry_core::b64;
use nedry_http::{Client, ClientTls, Connection, parse_url};
use serde::Deserialize;

use crate::lock;

const MAX_SUBSCRIPTIONS: usize = 50;
/// How long the push service keeps it for a phone that is off: as long as a request lasts.
const REQUEST_LASTS: u32 = 300;
/// As long as its QR code works.
const JOINING_LASTS: u32 = 900;
/// Somebody has to know that a host or a passkey came in, also after a night without the phone.
const NEWS_LASTS: u32 = 86_400;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Only these services, or the hub could be told to call any address. A dot at the start means "ends with".
    #[serde(default = "known_services")]
    services: Vec<String>,
    /// Who runs this hub, for the push service: an https or mailto address.
    #[serde(default = "nobody")]
    contact: String,
    #[serde(default = "system_ca")]
    ca: String,
}

fn known_services() -> Vec<String> {
    [".push.apple.com", "fcm.googleapis.com", ".push.services.mozilla.com"].map(str::to_owned).into()
}
fn nobody() -> String {
    "mailto:nobody@example.com".into()
}
fn system_ca() -> String {
    "/etc/ssl/certs/ca-certificates.crt".into()
}

/// What the browser gives. The keys to encrypt content are not used.
#[derive(Deserialize)]
pub struct Wanted {
    endpoint: String,
}

/// Address of the push service, and the device that asked.
type Subscriptions = BTreeMap<String, String>;

pub struct Push {
    public_key: String,
    services: Vec<String>,
    file: PathBuf,
    subscriptions: Arc<Mutex<Subscriptions>>,
    /// How long the next push to every device has to last, in seconds. Zero if there is none to send. Several at once are
    /// one push, with the longest time.
    owed: Arc<AtomicU32>,
    /// Wakes the sender: to look at `owed`, or to send a test to one address.
    bell: SyncSender<Option<String>>,
}

type Failure = Box<dyn std::error::Error>;

pub fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let new = path.with_extension("new");
    let _ = std::fs::remove_file(&new);
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(new, path)
}

impl Push {
    pub fn start(config: Config, data: &std::path::Path, viewers: &[String]) -> Result<Self, Failure> {
        let key_file = data.join("push-key.pk8");
        if !key_file.exists() {
            let key = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())?;
            write_private(&key_file, key.as_ref())?;
        }
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &std::fs::read(&key_file)?)?;
        let file = data.join("push-subscriptions.json");
        let mut known: Subscriptions = match std::fs::read(&file) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(_) => BTreeMap::new(),
        };
        // A device that is no longer a viewer stops getting them.
        known.retain(|_, device| viewers.contains(device));
        let subscriptions = Arc::new(Mutex::new(known));
        let (bell, rings) = sync_channel(4);
        let owed = Arc::new(AtomicU32::new(0));
        let push = Push {
            public_key: b64(key.public_key().as_ref()),
            services: config.services,
            file: file.clone(),
            subscriptions: subscriptions.clone(),
            owed: owed.clone(),
            bell,
        };
        let tls = nedry_http::client_config(&std::fs::read(&config.ca)?)?;
        let sender = Sender { key, public_key: push.public_key.clone(), contact: config.contact, tls, open: BTreeMap::new() };
        std::thread::spawn(move || sender.work(&rings, &owed, &subscriptions, &file));
        Ok(push)
    }

    pub fn public_key(&self) -> &str {
        &self.public_key
    }

    fn tell_all(&self, lasts: u32) {
        self.owed.fetch_max(lasts, Ordering::SeqCst);
        // If it is full, the sender is awake and looks at `owed` after each one.
        let _ = self.bell.try_send(None);
    }

    /// A request is waiting. Does not wait. Several at once may become one notification.
    pub fn wake(&self) {
        self.tell_all(REQUEST_LASTS);
    }

    /// A host shows its QR code.
    pub fn joining(&self) {
        self.tell_all(JOINING_LASTS);
    }

    /// A host or a passkey came in or left.
    pub fn news(&self) {
        self.tell_all(NEWS_LASTS);
    }

    /// Only an address that this device turned on before.
    pub fn test(&self, device: &str, wanted: Wanted) -> StatusCode {
        if lock(&self.subscriptions).get(&wanted.endpoint).is_none_or(|d| d != device) {
            return StatusCode::NOT_FOUND;
        }
        self.bell.try_send(Some(wanted.endpoint)).map_or(StatusCode::TOO_MANY_REQUESTS, |()| StatusCode::OK)
    }

    pub fn unsubscribe(&self, device: &str, wanted: &Wanted) -> StatusCode {
        let mut all = lock(&self.subscriptions);
        if all.get(&wanted.endpoint).is_some_and(|d| d == device) {
            all.remove(&wanted.endpoint);
        }
        save(&self.file, &all)
    }

    pub fn subscribe(&self, device: String, wanted: Wanted) -> StatusCode {
        let Ok((name, _, _)) = parse_url(&wanted.endpoint) else { return StatusCode::BAD_REQUEST };
        let allowed = |s: &String| if s.starts_with('.') { name.ends_with(s) } else { name == *s };
        if wanted.endpoint.len() > 2048 || !self.services.iter().any(allowed) {
            return StatusCode::BAD_REQUEST;
        }
        let mut all = lock(&self.subscriptions);
        if all.len() >= MAX_SUBSCRIPTIONS && !all.contains_key(&wanted.endpoint) {
            return StatusCode::INSUFFICIENT_STORAGE;
        }
        all.insert(wanted.endpoint, device);
        save(&self.file, &all)
    }
}

fn save(file: &std::path::Path, all: &Subscriptions) -> StatusCode {
    match serde_json::to_vec(all).map_err(std::io::Error::other).and_then(|bytes| write_private(file, &bytes)) {
        Ok(()) => StatusCode::OK,
        Err(e) => {
            eprintln!("nedry-hub: {}: {e}", file.display());
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

struct Sender {
    key: EcdsaKeyPair,
    public_key: String,
    contact: String,
    tls: Arc<ClientTls>,
    /// Open connections, by address.
    open: BTreeMap<String, Option<Connection>>,
}

impl Sender {
    fn work(
        mut self,
        rings: &Receiver<Option<String>>,
        owed: &AtomicU32,
        subscriptions: &Mutex<Subscriptions>,
        file: &std::path::Path,
    ) {
        while let Ok(only) = rings.recv() {
            if let Some(endpoint) = only {
                self.push(&endpoint, REQUEST_LASTS, subscriptions, file);
            }
            let lasts = owed.swap(0, Ordering::SeqCst);
            if lasts > 0 {
                let endpoints: Vec<String> = lock(subscriptions).keys().cloned().collect();
                endpoints.iter().for_each(|e| self.push(e, lasts, subscriptions, file));
            }
        }
    }

    fn push(&mut self, endpoint: &str, lasts: u32, subscriptions: &Mutex<Subscriptions>, file: &std::path::Path) {
        match self.send(endpoint, &lasts.to_string()) {
            Ok(200..=299) => {}
            // The person removed the page, or the permission.
            Ok(404 | 410) => {
                let mut all = lock(subscriptions);
                all.remove(endpoint);
                save(file, &all);
            }
            Ok(status) => eprintln!("nedry-hub: the push service answered {status}"),
            Err(e) => eprintln!("nedry-hub: push not sent: {e}"),
        }
    }

    fn send(&mut self, endpoint: &str, lasts: &str) -> Result<u16, Failure> {
        let (name, address, path) = parse_url(endpoint)?;
        let audience = endpoint.strip_suffix(path.as_str()).unwrap_or(endpoint);
        let authorization = format!("vapid t={}, k={}", self.token(audience)?, self.public_key);
        let headers = [("Authorization", authorization.as_str()), ("TTL", lasts), ("Urgency", "high")];
        let client = Client { tls: self.tls.clone(), name, address: address.clone(), token: None, says: None };
        let slot = self.open.entry(address).or_default();
        Ok(client.send_reusing(slot, Duration::from_secs(10), "POST", &path, &headers, b"", 64 * 1024)?.status)
    }

    /// Proves to the push service that it is always the same hub (RFC 8292).
    fn token(&self, audience: &str) -> Result<String, Failure> {
        let hour = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs().saturating_add(3600);
        let claims = serde_json::json!({ "aud": audience, "exp": hour, "sub": self.contact });
        let text = format!("{}.{}", b64(br#"{"typ":"JWT","alg":"ES256"}"#), b64(claims.to_string().as_bytes()));
        let signature = self.key.sign(&SystemRandom::new(), text.as_bytes())?;
        Ok(format!("{text}.{}", b64(signature.as_ref())))
    }
}
