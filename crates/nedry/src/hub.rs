//! Link with the hub: one connection that sends, and one stream that receives. Both stay open.

use std::collections::BTreeMap;
use std::io::{Error, Result};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nedry_core::{Assertion, CREDENTIALS_HEADER, HubMessage};
use nedry_http::{Client, Connection};

use crate::approver::Trusted;
use crate::limiter::lock;

/// The hub sends an empty line every 10 s, so a longer silence means a dead connection.
const SILENCE: Duration = Duration::from_secs(25);
const MAX_ANSWER: usize = 64 * 1024;

pub enum Answer {
    Assertion(Box<Assertion>),
    Denied,
    /// The CLI left: nobody waits for the result any more.
    Cancelled,
}

struct Waiting {
    bytes: Vec<u8>,
    credentials: String,
    answer: Sender<Answer>,
}

type Slot = Mutex<Option<Connection>>;

struct Report {
    id: String,
    state: &'static str,
    exit: Option<i32>,
}

#[derive(Clone)]
pub struct Hub {
    client: Client,
    /// Name of this host, and its code for the first time.
    host: String,
    code: String,
    sending: Arc<Slot>,
    waiting: Arc<Mutex<BTreeMap<String, Waiting>>>,
    reports: Sender<Report>,
}

impl Hub {
    pub fn new(client: Client, host: String, code: String) -> Self {
        let (reports, queue) = channel::<Report>();
        let hub = Hub { client, host, code, sending: Arc::default(), waiting: Arc::default(), reports };
        let sender = hub.client.clone();
        // Reports have their own connection and order, so no command waits for them.
        std::thread::spawn(move || {
            let slot = Slot::default();
            for Report { id, state, exit } in queue {
                let body = serde_json::json!({ "state": state, "exit": exit }).to_string();
                let _ = post(&sender, &slot, &format!("/api/v1/requests/{id}/result"), &[], body.as_bytes());
            }
        });
        hub
    }

    /// Publishes a request. The answer, if any, arrives through `answer`. `credentials` are the ids of the passkeys
    /// that may approve it, so that the phone offers the right one.
    pub fn publish(&self, id: &str, bytes: &[u8], credentials: &[String], answer: Sender<Answer>) -> Result<()> {
        let credentials = credentials.join(",");
        let waiting = Waiting { bytes: bytes.to_vec(), credentials: credentials.clone(), answer };
        lock(&self.waiting).insert(id.to_owned(), waiting);
        self.send_request(bytes, &credentials)
    }

    fn send_request(&self, bytes: &[u8], credentials: &str) -> Result<()> {
        match post(&self.client, &self.sending, "/api/v1/requests", &[(CREDENTIALS_HEADER, credentials)], bytes)? {
            200 => Ok(()),
            status => Err(Error::other(format!("the hub answered {status}"))),
        }
    }

    pub fn forget(&self, id: &str) {
        lock(&self.waiting).remove(id);
    }

    /// Tells the hub what is happening. Only for display, so it does not wait and errors are ignored.
    pub fn report(&self, id: &str, state: &'static str, exit: Option<i32>) {
        let _ = self.reports.send(Report { id: id.to_owned(), state, exit });
    }

    /// Receives answers for ever, and the signed orders about the passkeys of this host.
    pub fn listen(&self, trusted: &Trusted) {
        let mut wait = Duration::from_millis(100);
        let mut told = false;
        // The same error is written once, or a hub that is down for a day would fill the log.
        let mut last = String::new();
        let mut started = true;
        loop {
            match self.listen_once(&mut started, trusted) {
                Ok(()) => {
                    wait = Duration::from_millis(100);
                    last.clear();
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    // Not accepted yet, or removed. It asks again, so it starts to work as soon as the admin accepts it.
                    let body = serde_json::json!({ "host": self.host }).to_string();
                    let asked = post(&self.client, &self.sending, "/api/v1/hosts/join", &[], body.as_bytes());
                    if !std::mem::replace(&mut told, true) {
                        match asked {
                            Ok(202) => eprintln!(
                                "waiting for the hub to accept this host: nedry-hub host accept {} {}",
                                self.host, self.code
                            ),
                            Ok(status) => eprintln!("the hub does not take new hosts ({status})"),
                            Err(e) => eprintln!("hub: {e}"),
                        }
                    }
                    wait = Duration::from_secs(2);
                }
                Err(e) => {
                    let error = e.to_string();
                    if error != last {
                        eprintln!("hub stream: {error}");
                        last = error;
                    }
                    wait = wait.saturating_mul(2).min(Duration::from_secs(10));
                }
            }
            std::thread::sleep(wait);
        }
    }

    /// Which passkeys this host trusts, when it changes: also from the terminal. A hub that is older does not mind.
    fn tell_held(&self, trusted: &Trusted, told: &mut Option<Vec<String>>) -> Result<()> {
        let Ok(ids) = trusted.ids() else { return Ok(()) };
        if told.as_ref() != Some(&ids) {
            let body = serde_json::to_vec(&ids).map_err(Error::other)?;
            post(&self.client, &self.sending, "/api/v1/passkeys/held", &[], &body)?;
            *told = Some(ids);
        }
        Ok(())
    }

    /// `Ok` if the stream worked for a while and then ended.
    /// `started` is true until the hub knows that this process is new, and that what it had before is over.
    fn listen_once(&self, started: &mut bool, trusted: &Trusted) -> Result<()> {
        let path = if *started { "/api/v1/stream?started=true" } else { "/api/v1/stream" };
        let mut stream = self.client.open_stream(self.client.connect(SILENCE)?, path)?;
        *started = false;
        // The hub keeps requests in memory: after a restart it needs them again.
        let pending: Vec<_> = lock(&self.waiting).values().map(|w| (w.bytes.clone(), w.credentials.clone())).collect();
        for (bytes, credentials) in pending {
            self.send_request(&bytes, &credentials)?;
        }
        let mut told = None;
        self.tell_held(trusted, &mut told)?;
        while let Ok(line) = stream.read_line() {
            if line.is_empty() {
                self.tell_held(trusted, &mut told)?;
                // Keeps the other connection open too, so that a request never waits for a new one.
                post(&self.client, &self.sending, "/api/v1/ping", &[], b"")?;
                continue;
            }
            let (id, answer) = match serde_json::from_str(&line) {
                Ok(HubMessage::Assertion { id, assertion }) => (id, Answer::Assertion(Box::new(assertion))),
                Ok(HubMessage::Denied { id }) => (id, Answer::Denied),
                Ok(HubMessage::Forget { removal }) => {
                    let done = trusted.forget(&removal);
                    match &done {
                        Ok(Some(who)) => eprintln!("a passkey was removed, signed on the phone: {who}"),
                        Ok(None) => {}
                        Err(e) => eprintln!("a passkey was not removed: {e}"),
                    }
                    self.tell_held(trusted, &mut told)?;
                    let body = serde_json::json!({ "id": removal.id, "done": done.is_ok() }).to_string();
                    post(&self.client, &self.sending, "/api/v1/passkeys/forgotten", &[], body.as_bytes())?;
                    continue;
                }
                Ok(HubMessage::Trust { endorsement }) => {
                    match trusted.accept(&endorsement) {
                        Ok(Some(who)) => eprintln!("a passkey was added, signed on the phone: {who}"),
                        Ok(None) => {}
                        Err(e) => eprintln!("a passkey was not added: {e}"),
                    }
                    self.tell_held(trusted, &mut told)?;
                    continue;
                }
                Err(_) => continue,
            };
            // Removing it here means that only the first answer counts.
            if let Some(waiting) = lock(&self.waiting).remove(&id) {
                let _ = waiting.answer.send(answer);
            }
        }
        Ok(())
    }
}

fn post(client: &Client, slot: &Slot, path: &str, extra: &[(&str, &str)], body: &[u8]) -> Result<u16> {
    let mut slot = lock(slot);
    client.send_reusing(&mut slot, Duration::from_secs(10), "POST", path, extra, body, MAX_ANSWER).map(|a| a.status)
}
