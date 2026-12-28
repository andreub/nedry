//! What every platform shares: queue, retries, updates of earlier messages.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nedry_core::{Event, EventKind};
use nedry_http::{Client, ClientTls, Connection, Response};

use crate::Reply;
use crate::texts::{Language, button, text};

const TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ANSWER: usize = 256 * 1024;
const MAX_WAIT: Duration = Duration::from_secs(30);
/// How long the end of a request is worth telling.
const LATE: u64 = 300;

pub struct Message<'a> {
    pub event: &'a Event,
    pub text: &'a str,
    /// Only while the request waits for an answer: label of the link.
    pub button: Option<&'a str>,
}

pub enum SendError {
    /// Worth trying again, maybe after the time that the platform asks for.
    Temporary(String, Option<Duration>),
    Permanent(String),
}

/// A platform. It only sends: there is deliberately no way to receive an answer.
pub trait Channel: Send {
    /// Returns a reference to the message, if the platform gives one.
    fn send(&mut self, message: &Message) -> Result<Option<String>, SendError>;

    /// Changes an earlier message, silently. By default the platform cannot.
    fn update(&mut self, _reference: &str, _message: &Message) -> Result<(), SendError> {
        Ok(())
    }
}

pub struct Site {
    pub tls: Arc<ClientTls>,
}

/// An address of the platform. The connection stays open between messages.
pub struct Endpoint {
    client: Client,
    connection: Option<Connection>,
    pub path: String,
}

impl Endpoint {
    pub fn new(url: &str, token: Option<String>, site: &Site) -> Result<Self, String> {
        let rest = url.strip_prefix("https://").ok_or("the address must start with https://")?;
        let (host, path) = rest.split_once('/').map_or((rest, String::new()), |(h, p)| (h, format!("/{p}")));
        let (name, port) = host.rsplit_once(':').unwrap_or((host, "443"));
        let valid = |c: char| c.is_ascii_graphic() && c != '@';
        if name.is_empty() || port.parse::<u16>().is_err() || !rest.chars().all(valid) {
            return Err("the address is not valid".into());
        }
        let client = Client { tls: site.tls.clone(), name: name.into(), address: format!("{name}:{port}"), token };
        Ok(Endpoint { client, connection: None, path })
    }

    pub fn post(&mut self, path: &str, body: &serde_json::Value) -> Result<Response, SendError> {
        let body = body.to_string();
        self.client
            .send_reusing(&mut self.connection, TIMEOUT, "POST", path, None, body.as_bytes(), MAX_ANSWER)
            .map_err(|e| SendError::Temporary(e.to_string(), None))
    }
}

pub struct Job {
    event: Event,
    reply: Reply,
    tries: u32,
    at: Instant,
}

impl Job {
    pub fn new(event: Event, reply: Reply) -> Self {
        Job { event, reply, tries: 0, at: Instant::now() }
    }
}

/// Sends the events of one channel, for ever. Each channel has its own thread, so a slow one delays nobody else.
pub fn work(id: &str, mut platform: Box<dyn Channel>, language: Language, events: &[EventKind], todo: &Receiver<Job>) {
    let mut waiting: Vec<Job> = Vec::new();
    let mut sent = Sent::default();
    loop {
        let next = waiting.iter().map(|j| j.at).min();
        let pause = next.map_or(Duration::from_secs(3600), |at| at.saturating_duration_since(Instant::now()));
        match todo.recv_timeout(pause) {
            Ok(job) => {
                // What is still waiting for the same request is old news.
                waiting.retain(|j| j.event.id != job.event.id || j.event.kind == EventKind::Test);
                waiting.push(job);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        let Some(ready) = waiting.iter().position(|j| j.at <= Instant::now()) else { continue };
        let mut job = waiting.remove(ready);
        match deliver(platform.as_mut(), language, events, &job.event, &mut sent) {
            Ok(()) => job.reply.send(id, Ok(())),
            Err(SendError::Permanent(why)) => {
                eprintln!("nedry-notify: {id}: not sent: {why}");
                job.reply.send(id, Err(&why));
            }
            Err(SendError::Temporary(why, after)) => {
                job.tries = job.tries.saturating_add(1);
                let wait = after.unwrap_or(Duration::from_secs(1 << job.tries.min(5))).min(MAX_WAIT);
                let limit = if job.event.kind == EventKind::Pending { 0 } else { LATE };
                let late = now().saturating_add(wait.as_secs()) >= job.event.expires_at.saturating_add(limit);
                eprintln!("nedry-notify: {id}: {why}{}", if late { ", given up" } else { ", trying again" });
                if late || job.event.kind == EventKind::Test {
                    job.reply.send(id, Err(&why));
                } else {
                    job.at = Instant::now().checked_add(wait).unwrap_or(job.at);
                    waiting.push(job);
                }
            }
        }
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// References to the messages of requests that have not finished: reference, and when it can be forgotten.
type Sent = BTreeMap<String, (String, u64)>;

fn deliver(
    platform: &mut dyn Channel,
    language: Language,
    events: &[EventKind],
    event: &Event,
    sent: &mut Sent,
) -> Result<(), SendError> {
    let text = text(language, event);
    let message = Message { event, text: &text, button: (event.kind == EventKind::Pending).then(|| button(language)) };
    if event.kind == EventKind::Test {
        return platform.send(&message).map(|_| ());
    }
    if event.kind == EventKind::Pending {
        sent.retain(|_, (_, until)| *until > now());
        if events.contains(&EventKind::Pending)
            && let Some(reference) = platform.send(&message)?
        {
            // Commands may take long, so it is kept for a day.
            sent.insert(event.id.clone(), (reference, now().saturating_add(86_400)));
        }
        return Ok(());
    }
    if let Some((reference, _)) = sent.get(&event.id) {
        match platform.update(reference, &message) {
            // Someone may have deleted it: not worth losing the new message.
            Err(SendError::Permanent(why)) => eprintln!("nedry-notify: message not updated: {why}"),
            other => other?,
        }
    }
    if events.contains(&event.kind) {
        platform.send(&message)?;
    }
    if event.kind != EventKind::Running {
        sent.remove(&event.id);
    }
    Ok(())
}
