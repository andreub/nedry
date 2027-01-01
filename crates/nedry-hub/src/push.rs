//! Web push without content: it only says "there is something to see". So nothing has to be encrypted for the phone
//! with classical cryptography, and the push service learns nothing but the moment.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use axum::http::StatusCode;
use nedry_core::b64;
use nedry_http::{Client, ClientTls, Connection, parse_url};
use serde::{Deserialize, Serialize};

use crate::lock;

const MAX_SUBSCRIPTIONS: usize = 50;
/// The least that the push service keeps it for a phone that is off. One that waits longer is kept as long as it waits.
const REQUEST_LASTS: u32 = 300;
/// A request does not wait any more. As long as the longest request, so that a phone that was off removes it later.
const SETTLED_LASTS: u32 = 86_400;
/// As long as its QR code works.
const JOINING_LASTS: u32 = 900;
/// Somebody has to know that a host or a passkey came in, also after a night without the phone.
const NEWS_LASTS: u32 = 86_400;
/// An iPhone does not close a notification in its first 30 seconds, so the push that asks for it waits a bit more.
const CLOSES_AFTER: Duration = Duration::from_secs(35);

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
pub fn system_ca() -> String {
    "/etc/ssl/certs/ca-certificates.crt".into()
}

/// What the browser gives. The keys to encrypt content are not used.
#[derive(Deserialize)]
pub struct Wanted {
    endpoint: String,
    #[serde(default)]
    closes: Closes,
}

/// When a browser can remove a notification. The page says it, because it knows its browser. A false one only leaves old
/// notifications on that device.
#[derive(Deserialize, Serialize, Clone, Copy, Default, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
enum Closes {
    #[default]
    Now,
    /// Safari on a phone or tablet: not in the first 30 seconds.
    Later,
    /// Safari on a Mac: what it closes stays on the screen, and a push has to show something, so it would be one more.
    Never,
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(from = "Stored")]
struct Subscriber {
    device: String,
    closes: Closes,
}

/// Until 0.5.0 there was only the device.
#[derive(Deserialize)]
#[serde(untagged)]
enum Stored {
    Device(String),
    Both { device: String, closes: Closes },
}

impl From<Stored> for Subscriber {
    fn from(stored: Stored) -> Self {
        match stored {
            Stored::Device(device) => Subscriber { device, closes: Closes::Now },
            Stored::Both { device, closes } => Subscriber { device, closes },
        }
    }
}

/// By address of the push service.
type Subscriptions = BTreeMap<String, Subscriber>;

pub struct Push {
    public_key: String,
    services: Vec<String>,
    file: PathBuf,
    subscriptions: Arc<Mutex<Subscriptions>>,
    owed: Arc<Mutex<Owed>>,
    /// Wakes the sender: to look at `owed`, or to send a test to one address.
    bell: SyncSender<Option<String>>,
}

/// The next push to every device. Several at once are one, because it has no content.
#[derive(Default)]
struct Owed {
    /// How long it has to last, in seconds. Zero if there is nothing new to tell.
    lasts: u32,
    settled: Option<Settled>,
}

/// Some request does not wait any more, so its notification has to go.
struct Settled {
    /// The address where somebody answered. That page removes its own notification, without a push.
    except: Option<String>,
}

impl Owed {
    fn settle(&mut self, except: Option<String>) {
        // Answers from two places: each one has to hear of the other.
        let except = if self.settled.as_ref().is_none_or(|s| s.except == except) { except } else { None };
        self.settled = Some(Settled { except });
    }

    fn take(&mut self) -> Option<Next> {
        let Owed { lasts, settled } = std::mem::take(self);
        match settled {
            // Something new goes to everybody, and the phone asks for all of it at once.
            Some(_) if lasts > 0 => Some(Next::New { lasts: lasts.max(SETTLED_LASTS), settled: true }),
            Some(s) => Some(Next::Settled { except: s.except }),
            None => (lasts > 0).then_some(Next::New { lasts, settled: false }),
        }
    }
}

#[derive(PartialEq, Debug)]
enum Next {
    /// `settled`: something else does not wait any more.
    New { lasts: u32, settled: bool },
    /// `except` is the address that does not need it.
    Settled { except: Option<String> },
}

/// The push for the browsers that cannot remove a notification yet.
#[derive(Default)]
struct Late {
    /// When the last notification was sent.
    rang: Option<Instant>,
    due: Option<(Instant, Option<String>)>,
}

impl Late {
    /// What a hub that stopped still had to send. It is not known when the last notification was sent, so it waits all the time.
    fn read(file: &std::path::Path, now: Instant) -> Self {
        let except = std::fs::read(file).ok().and_then(|bytes| serde_json::from_slice::<Option<String>>(&bytes).ok());
        Late { rang: None, due: except.map(|e| (now.checked_add(CLOSES_AFTER).unwrap_or(now), e)) }
    }

    fn keep(&self, file: &std::path::Path) {
        let done = match &self.due {
            Some((_, except)) => {
                serde_json::to_vec(except).map_err(std::io::Error::other).and_then(|bytes| write_private(file, &bytes))
            }
            None => {
                std::fs::remove_file(file).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) })
            }
        };
        if let Err(e) = done {
            eprintln!("nedry-hub: {}: {e}", file.display());
        }
    }

    fn sent(&mut self, next: &Next, now: Instant) {
        let except = match next {
            Next::New { settled, .. } => {
                self.rang = Some(now);
                // What it could not remove goes with the next one.
                if !settled && self.due.is_none() {
                    return;
                }
                None
            }
            Next::Settled { except } if self.due.as_ref().is_none_or(|(_, e)| e == except) => except.clone(),
            Next::Settled { .. } => None,
        };
        let free = self.rang.and_then(|r| r.checked_add(CLOSES_AFTER)).unwrap_or(now);
        self.due = Some((free.max(now), except));
    }

    fn left(&self, now: Instant) -> Option<Duration> {
        self.due.as_ref().map(|(at, _)| at.saturating_duration_since(now))
    }

    /// The address that does not need it, if it is time.
    fn take(&mut self, now: Instant) -> Option<Option<String>> {
        self.due.take_if(|(at, _)| *at <= now).map(|(_, except)| except)
    }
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
        known.retain(|_, s| viewers.contains(&s.device));
        let subscriptions = Arc::new(Mutex::new(known));
        let (bell, rings) = sync_channel(4);
        let owed = Arc::new(Mutex::new(Owed::default()));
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
        let mut owed = lock(&self.owed);
        owed.lasts = owed.lasts.max(lasts);
        drop(owed);
        self.ring();
    }

    fn ring(&self) {
        // If it is full, the sender is awake and looks at `owed` after each one.
        let _ = self.bell.try_send(None);
    }

    /// A request is waiting. Does not wait. Several at once may become one notification.
    pub fn wake(&self, expires_at: u64) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let left = u32::try_from(expires_at.saturating_sub(now)).unwrap_or(u32::MAX);
        self.tell_all(left.clamp(REQUEST_LASTS, SETTLED_LASTS));
    }

    /// A request was answered, cancelled or expired. `except` is the address of the page that answered, if it said so.
    pub fn settled(&self, except: Option<String>) {
        lock(&self.owed).settle(except);
        self.ring();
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
        if lock(&self.subscriptions).get(&wanted.endpoint).is_none_or(|s| s.device != device) {
            return StatusCode::NOT_FOUND;
        }
        self.bell.try_send(Some(wanted.endpoint)).map_or(StatusCode::TOO_MANY_REQUESTS, |()| StatusCode::OK)
    }

    pub fn unsubscribe(&self, device: &str, wanted: &Wanted) -> StatusCode {
        let mut all = lock(&self.subscriptions);
        if all.get(&wanted.endpoint).is_some_and(|s| s.device == device) {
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
        all.insert(wanted.endpoint, Subscriber { device, closes: wanted.closes });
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
        owed: &Mutex<Owed>,
        subscriptions: &Mutex<Subscriptions>,
        file: &std::path::Path,
    ) {
        // On the disk, because the approved command may be the one that updates this hub, and that is quicker.
        let kept = file.with_file_name("push-late.json");
        let mut late = Late::read(&kept, Instant::now());
        loop {
            let ring = match late.left(Instant::now()) {
                Some(left) => rings.recv_timeout(left),
                None => rings.recv().map_err(RecvTimeoutError::from),
            };
            match ring {
                Ok(Some(endpoint)) => self.push(&endpoint, REQUEST_LASTS, true, subscriptions, file),
                Ok(None) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            let next = lock(owed).take();
            if let Some(next) = next {
                let all = |_| true;
                match &next {
                    Next::New { lasts, .. } => self.push_to(all, None, *lasts, true, subscriptions, file),
                    Next::Settled { except } => {
                        self.push_to(|c| c == Closes::Now, except.as_ref(), SETTLED_LASTS, false, subscriptions, file);
                    }
                }
                late.sent(&next, Instant::now());
                late.keep(&kept);
            }
            if let Some(except) = late.take(Instant::now()) {
                late.keep(&kept);
                self.push_to(|c| c == Closes::Later, except.as_ref(), SETTLED_LASTS, false, subscriptions, file);
            }
        }
    }

    fn push_to(
        &mut self,
        who: impl Fn(Closes) -> bool,
        except: Option<&String>,
        lasts: u32,
        urgent: bool,
        subscriptions: &Mutex<Subscriptions>,
        file: &std::path::Path,
    ) {
        let endpoints: Vec<String> =
            lock(subscriptions).iter().filter(|(e, s)| who(s.closes) && Some(*e) != except).map(|(e, _)| e.clone()).collect();
        endpoints.iter().for_each(|e| self.push(e, lasts, urgent, subscriptions, file));
    }

    fn push(&mut self, endpoint: &str, lasts: u32, urgent: bool, subscriptions: &Mutex<Subscriptions>, file: &std::path::Path) {
        match self.send(endpoint, &lasts.to_string(), if urgent { "high" } else { "normal" }) {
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

    fn send(&mut self, endpoint: &str, lasts: &str, urgency: &str) -> Result<u16, Failure> {
        let (name, address, path) = parse_url(endpoint)?;
        let audience = endpoint.strip_suffix(path.as_str()).unwrap_or(endpoint);
        let authorization = format!("vapid t={}, k={}", self.token(audience)?, self.public_key);
        let headers = [("Authorization", authorization.as_str()), ("TTL", lasts), ("Urgency", urgency)];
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn several_pushes_at_once_are_one() {
        let phone = || Some("phone".to_owned());
        let mut owed = Owed::default();
        assert_eq!(owed.take(), None);
        owed.settle(phone());
        owed.settle(phone());
        assert_eq!(owed.take(), Some(Next::Settled { except: phone() }));
        assert_eq!(owed.take(), None);
        // Answered in two places, in any order: both have something to remove.
        for (one, other) in [(phone(), Some("tablet".to_owned())), (phone(), None), (None, phone())] {
            owed.settle(one);
            owed.settle(other);
            assert_eq!(owed.take(), Some(Next::Settled { except: None }));
        }
        // A new request is for everybody, also where somebody has just answered another one.
        owed.settle(phone());
        owed.lasts = REQUEST_LASTS;
        assert_eq!(owed.take(), Some(Next::New { lasts: SETTLED_LASTS, settled: true }));
        owed.settle(phone());
        owed.lasts = NEWS_LASTS;
        assert_eq!(owed.take(), Some(Next::New { lasts: NEWS_LASTS, settled: true }));
    }

    #[test]
    fn an_iphone_is_told_when_it_can_remove_it() {
        let phone = || Some("phone".to_owned());
        let start = Instant::now();
        let at = |s: u64| start.checked_add(Duration::from_secs(s)).unwrap();
        let new = |settled| Next::New { lasts: REQUEST_LASTS, settled };
        let settled = |except| Next::Settled { except };
        let mut late = Late::default();
        late.sent(&new(false), at(0));
        assert_eq!(late.left(at(0)), None);
        late.sent(&settled(phone()), at(10));
        assert_eq!(late.left(at(10)), Some(Duration::from_secs(25)));
        assert_eq!(late.take(at(34)), None);
        assert_eq!(late.take(at(35)), Some(phone()));
        assert_eq!(late.take(at(36)), None, "only once");
        // The notification is old enough.
        late.sent(&settled(None), at(60));
        assert_eq!(late.take(at(60)), Some(None));
        // Another request arrives before: its notification has to be old enough too, and everybody has something to remove.
        late.sent(&new(false), at(100));
        late.sent(&settled(phone()), at(110));
        late.sent(&new(false), at(120));
        assert_eq!(late.take(at(154)), None);
        assert_eq!(late.take(at(155)), Some(None));
        // Answered in two places.
        late.sent(&settled(phone()), at(200));
        late.sent(&settled(Some("tablet".to_owned())), at(200));
        assert_eq!(late.take(at(200)), Some(None));
        // Both at once.
        late.sent(&new(true), at(300));
        assert_eq!(late.left(at(300)), Some(CLOSES_AFTER));
    }

    #[test]
    fn the_file_of_an_older_hub_is_read() {
        let old: Subscriptions = serde_json::from_str(r#"{"https://a/1":"phone"}"#).unwrap();
        assert!(old["https://a/1"].device == "phone" && old["https://a/1"].closes == Closes::Now);
        let new: Subscriptions = serde_json::from_str(&serde_json::to_string(&old).unwrap()).unwrap();
        assert_eq!(new["https://a/1"].device, "phone");
        let odd = serde_json::from_str::<Wanted>(r#"{"endpoint":"x","closes":"never"}"#).unwrap();
        assert_eq!(odd.closes, Closes::Never);
    }
}
