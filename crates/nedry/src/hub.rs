//! Link with the hub: one connection that sends, and one stream that receives. Both stay open.

use std::collections::BTreeMap;
use std::io::{Error, Result};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nedry_core::{Assertion, CREDENTIALS_HEADER, HubMessage};
use nedry_http::{Client, Connection};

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
    sending: Arc<Slot>,
    waiting: Arc<Mutex<BTreeMap<String, Waiting>>>,
    reports: Sender<Report>,
}

impl Hub {
    pub fn new(client: Client) -> Self {
        let (reports, queue) = channel::<Report>();
        let hub = Hub { client, sending: Arc::default(), waiting: Arc::default(), reports };
        let sender = hub.client.clone();
        // Reports have their own connection and order, so no command waits for them.
        std::thread::spawn(move || {
            let slot = Slot::default();
            for Report { id, state, exit } in queue {
                let body = serde_json::json!({ "state": state, "exit": exit }).to_string();
                let _ = post(&sender, &slot, &format!("/api/v1/requests/{id}/result"), None, body.as_bytes());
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
        match post(&self.client, &self.sending, "/api/v1/requests", Some((CREDENTIALS_HEADER, credentials)), bytes)? {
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

    /// Receives answers for ever.
    pub fn listen(&self) {
        let mut wait = Duration::from_millis(100);
        loop {
            match self.listen_once() {
                Ok(()) => wait = Duration::from_millis(100),
                Err(e) => {
                    eprintln!("hub stream: {e}");
                    wait = wait.saturating_mul(2).min(Duration::from_secs(10));
                }
            }
            std::thread::sleep(wait);
        }
    }

    /// `Ok` if the stream worked for a while and then ended.
    fn listen_once(&self) -> Result<()> {
        let mut stream = self.client.open_stream(self.client.connect(SILENCE)?, "/api/v1/stream")?;
        // The hub keeps requests in memory: after a restart it needs them again.
        let pending: Vec<_> = lock(&self.waiting).values().map(|w| (w.bytes.clone(), w.credentials.clone())).collect();
        for (bytes, credentials) in pending {
            self.send_request(&bytes, &credentials)?;
        }
        while let Ok(line) = stream.read_line() {
            if line.is_empty() {
                // Keeps the other connection open too, so that a request never waits for a new one.
                post(&self.client, &self.sending, "/api/v1/ping", None, b"")?;
                continue;
            }
            let (id, answer) = match serde_json::from_str(&line) {
                Ok(HubMessage::Assertion { id, assertion }) => (id, Answer::Assertion(Box::new(assertion))),
                Ok(HubMessage::Denied { id }) => (id, Answer::Denied),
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

fn post(client: &Client, slot: &Slot, path: &str, extra: Option<(&str, &str)>, body: &[u8]) -> Result<u16> {
    let mut slot = lock(slot);
    // An idle connection may have been closed by the other side: in that case, one more try with a new one.
    if let Some(mut conn) = slot.take()
        && let Ok(answer) = client.send_with(&mut conn, "POST", path, extra, body, MAX_ANSWER)
    {
        *slot = Some(conn);
        return Ok(answer.status);
    }
    let mut conn = client.connect(Duration::from_secs(10))?;
    let answer = client.send_with(&mut conn, "POST", path, extra, body, MAX_ANSWER)?;
    *slot = Some(conn);
    Ok(answer.status)
}
