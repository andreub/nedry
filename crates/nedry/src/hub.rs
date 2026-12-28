//! Link with the hub: one connection that sends, and one stream that receives. Both stay open.

use std::collections::BTreeMap;
use std::io::{Error, Result};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nedry_core::{Assertion, HubMessage};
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
    answer: Sender<Answer>,
}

#[derive(Clone)]
pub struct Hub {
    client: Client,
    sending: Arc<Mutex<Option<Connection>>>,
    waiting: Arc<Mutex<BTreeMap<String, Waiting>>>,
}

impl Hub {
    pub fn new(client: Client) -> Self {
        Hub { client, sending: Arc::default(), waiting: Arc::default() }
    }

    fn post(&self, path: &str, body: &[u8]) -> Result<u16> {
        let mut slot = lock(&self.sending);
        // An idle connection may have been closed by the other side: in that case, one more try with a new one.
        if let Some(mut conn) = slot.take()
            && let Ok(answer) = self.client.send(&mut conn, "POST", path, body, MAX_ANSWER)
        {
            *slot = Some(conn);
            return Ok(answer.status);
        }
        let mut conn = self.client.connect(Duration::from_secs(10))?;
        let answer = self.client.send(&mut conn, "POST", path, body, MAX_ANSWER)?;
        *slot = Some(conn);
        Ok(answer.status)
    }

    /// Publishes a request. The answer, if any, arrives through `answer`.
    pub fn publish(&self, id: &str, bytes: &[u8], answer: Sender<Answer>) -> Result<()> {
        lock(&self.waiting).insert(id.to_owned(), Waiting { bytes: bytes.to_vec(), answer });
        match self.post("/api/v1/requests", bytes) {
            Ok(200) => Ok(()),
            Ok(status) => Err(Error::other(format!("the hub answered {status}"))),
            Err(e) => Err(e),
        }
    }

    pub fn forget(&self, id: &str) {
        lock(&self.waiting).remove(id);
    }

    /// Tells the hub how it ended. Only for display, so errors are ignored.
    pub fn close(&self, id: &str, state: &str, exit: Option<i32>) {
        let body = serde_json::json!({ "state": state, "exit": exit }).to_string();
        let _ = self.post(&format!("/api/v1/requests/{id}/result"), body.as_bytes());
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
        let pending: Vec<Vec<u8>> = lock(&self.waiting).values().map(|w| w.bytes.clone()).collect();
        for bytes in pending {
            self.post("/api/v1/requests", &bytes)?;
        }
        while let Ok(line) = stream.read_line() {
            if line.is_empty() {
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
