//! Requests from one host for another. The hub says to each side who the other one is, and carries what happens back. It
//! keeps that in memory only while somebody waits for it.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use nedry_core::{CliEvent, EXIT_UNAVAILABLE, FarAsk, FarAsked, FarEvents, HubMessage, PROTOCOL_FAR, unb64, valid_name};
use tokio::sync::{mpsc, watch};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;

use crate::identity::Peer;
use crate::{HEARTBEAT, Hub, Shared, lock};

/// Of all hosts, of one that asks, of one requester there, and for one host (`nedryd` attends as many). So neither a
/// requester nor a host leaves the others without room. All count until the hub forgets them, also the closed ones.
const MAX_ASKS: usize = 200;
const MAX_FROM: usize = 24;
const MAX_WHO: usize = 16;
const MAX_TO: usize = 32;
/// What comes back of one request, as text. A host sends less than this.
const MAX_BACK: usize = 4 * 1024 * 1024;
/// The other host takes it at once, or not at all.
const TO_TAKE: Duration = Duration::from_secs(15);
/// Without the host that asked, which comes back within seconds if only the connection was lost.
const TO_READ: Duration = Duration::from_secs(30);
/// The host that runs it says something every 10 s.
const TO_SPEAK: Duration = Duration::from_secs(60);
const TIDY: Duration = Duration::from_secs(5);

struct Far {
    from: String,
    /// Empty if the hub started again since then, and only knows it from the host that runs it.
    who: String,
    to: String,
    /// Until the other host has it.
    asked: Option<FarAsked>,
    /// The other host has fetched it, and will say something with its next beat.
    taken: bool,
    /// One line for each event.
    back: Vec<Bytes>,
    size: usize,
    /// The last event is there.
    over: bool,
    /// Nobody waits for it, or it cannot go on. It stays until the other host has heard so.
    closed: bool,
    /// The host that asked has gone, so nothing has to be kept for it.
    left: bool,
    since: Instant,
    /// When the host that runs it spoke last.
    heard: Instant,
    readers: usize,
    /// Since when nobody reads.
    alone: Instant,
    changed: watch::Sender<()>,
}

impl Far {
    fn new(from: String, who: String, to: String, asked: Option<FarAsked>) -> Self {
        let now = Instant::now();
        Far {
            from,
            who,
            to,
            asked,
            taken: false,
            back: Vec::new(),
            size: 0,
            over: false,
            closed: false,
            left: false,
            since: now,
            heard: now,
            readers: 0,
            alone: now,
            changed: watch::Sender::new(()),
        }
    }

    fn push(&mut self, event: &CliEvent) {
        if let Ok(mut line) = serde_json::to_vec(event) {
            line.push(b'\n');
            self.size = self.size.saturating_add(line.len());
            self.over |= matches!(event, CliEvent::Done { .. } | CliEvent::Refused { .. });
            self.back.push(line.into());
        }
    }

    fn nobody_took_it(&self) -> bool {
        self.asked.is_some() && !self.taken && self.since.elapsed() > TO_TAKE
    }

    /// It ends here, and whoever asked hears why.
    fn give_up(&mut self, why: String) {
        if !self.over {
            self.push(&CliEvent::Refused { exit: EXIT_UNAVAILABLE, why });
        }
        self.asked = None;
        self.closed = true;
        self.changed.send_replace(());
    }

    /// Nobody waits for it. True the first time: then the other host has to know, also when it is over, to forget it.
    fn hang_up(&mut self) -> bool {
        let first = !self.left;
        (self.closed, self.left, self.asked) = (true, true, None);
        self.back.clear();
        self.changed.send_replace(());
        first
    }
}

#[derive(Default)]
pub struct Asks(Mutex<BTreeMap<String, Far>>);

impl Hub {
    fn send_to(&self, host: &str, message: &HubMessage) -> bool {
        let Ok(mut line) = serde_json::to_vec(message) else { return false };
        line.push(b'\n');
        lock(&self.streams).get(host).is_some_and(|s| s.try_send(line.into()).is_ok())
    }

    fn hang_up_all(&self, which: impl Fn(&Far) -> bool) {
        let mut calls = Vec::new();
        for (id, far) in lock(&self.asks.0).iter_mut().filter(|(_, f)| which(f)) {
            if far.hang_up() {
                calls.push((far.to.clone(), id.clone()));
            }
        }
        for (to, id) in calls {
            self.send_to(&to, &HubMessage::HangUp { id });
        }
    }

    /// `nedryd` of that host has just started, or the host is not here any more: what it had with others is over.
    pub fn asks_without(&self, host: &str) {
        self.hang_up_all(|f| f.from == host);
        for far in lock(&self.asks.0).values_mut().filter(|f| f.to == host && !f.closed) {
            far.give_up("nedryd started again there, so nobody knows how it ended".into());
        }
    }

    fn tidy_asks(&self) {
        self.hang_up_all(|f| f.readers == 0 && !f.left && f.alone.elapsed() > TO_READ);
        let mut asks = lock(&self.asks.0);
        for far in asks.values_mut().filter(|f| f.nobody_took_it()) {
            far.give_up("it did not answer".into());
        }
        // The readers of one that goes away see it, ask again, and hear that it is not here.
        asks.retain(|_, f| f.heard.elapsed() <= TO_SPEAK);
    }
}

pub async fn keep_tidy(hub: Arc<Hub>) {
    loop {
        tokio::time::sleep(TIDY).await;
        hub.tidy_asks();
    }
}

fn good_id(id: &str) -> bool {
    id.len() <= 64 && unb64(id).is_some_and(|b| b.len() == 32)
}

/// A host asks for something on another one.
pub async fn ask(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    Json(FarAsk { id, on, who, ask }): Json<FarAsk>,
) -> StatusCode {
    let from = match hub.host(&headers, peer).await {
        Ok((host, _)) => host,
        Err(status) => return status,
    };
    let plain = !who.is_empty() && who.len() <= 32 && !who.contains(|c: char| c.is_control() || c == '@');
    if !good_id(&id) || !valid_name(&on) || on == from || !plain || ask.on.is_some() {
        return StatusCode::BAD_REQUEST;
    }
    match hub.hosts.protocol(&on) {
        Some(protocol) if protocol < PROTOCOL_FAR => return StatusCode::NOT_IMPLEMENTED,
        _ => {}
    }
    {
        let mut asks = lock(&hub.asks.0);
        if let Some(old) = asks.get(&id) {
            // The same call twice, because its answer was lost.
            return if old.from == from && old.to == on { StatusCode::OK } else { StatusCode::CONFLICT };
        }
        let count = |which: &dyn Fn(&Far) -> bool| asks.values().filter(|f| which(f)).count();
        if asks.len() >= MAX_ASKS
            || count(&|f| f.from == from && !f.who.is_empty()) >= MAX_FROM
            || count(&|f| f.from == from && f.who == who) >= MAX_WHO
            || count(&|f| f.to == on) >= MAX_TO
        {
            return StatusCode::TOO_MANY_REQUESTS;
        }
        asks.insert(id.clone(), Far::new(from.clone(), who.clone(), on.clone(), Some(FarAsked { from, who, ask })));
    }
    if hub.send_to(&on, &HubMessage::Ask { id: id.clone() }) {
        return StatusCode::OK;
    }
    lock(&hub.asks.0).remove(&id);
    StatusCode::SERVICE_UNAVAILABLE
}

/// The other host fetches it.
pub async fn asked(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let (host, _) = hub.host(&headers, peer).await?;
    let mut asks = lock(&hub.asks.0);
    let far = asks.get_mut(&id).filter(|f| f.to == host).ok_or(StatusCode::NOT_FOUND)?;
    let asked = Json(far.asked.as_ref().ok_or(StatusCode::NOT_FOUND)?).into_response();
    (far.taken, far.heard) = (true, Instant::now());
    Ok(asked)
}

/// What happens with it, from the host that runs it. Without any event it only says that it is still there.
pub async fn tell(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(FarEvents { from, first, events }): Json<FarEvents>,
) -> StatusCode {
    let host = match hub.host(&headers, peer).await {
        Ok((host, _)) => host,
        Err(status) => return status,
    };
    let mut asks = lock(&hub.asks.0);
    if !asks.contains_key(&id) {
        // The hub has started again since it was asked.
        if !good_id(&id) || !hub.hosts.knows(&from) || from == host {
            return StatusCode::BAD_REQUEST;
        }
        // It counts for the host that says so, whatever other host it names.
        if asks.len() >= MAX_ASKS || asks.values().filter(|f| f.to == host).count() >= MAX_TO {
            return StatusCode::SERVICE_UNAVAILABLE;
        }
        asks.insert(id.clone(), Far::new(from.clone(), String::new(), host.clone(), None));
    }
    let Some(far) = asks.get_mut(&id) else { return StatusCode::NOT_FOUND };
    if far.to != host || far.from != from {
        return StatusCode::FORBIDDEN;
    }
    far.heard = Instant::now();
    if far.closed {
        if far.left {
            // Both sides know. If this answer is lost, the next call finds nothing, and nobody reads that one either.
            asks.remove(&id);
        }
        return StatusCode::GONE;
    }
    far.asked = None;
    if first > far.back.len() {
        return StatusCode::CONFLICT;
    }
    // The ones that it sends again are here already.
    for event in events.iter().skip(far.back.len().saturating_sub(first)) {
        if !far.over && !matches!(event, CliEvent::Report { .. }) {
            far.push(event);
        }
    }
    if far.size > MAX_BACK {
        far.give_up("what it printed does not fit".into());
        return StatusCode::PAYLOAD_TOO_LARGE;
    }
    far.changed.send_replace(());
    StatusCode::OK
}

/// Counts a page or host that reads, until it is dropped.
struct Reader(Arc<Hub>, String);

impl Drop for Reader {
    fn drop(&mut self) {
        if let Some(far) = lock(&self.0.asks.0).get_mut(&self.1) {
            far.readers = far.readers.saturating_sub(1);
            far.alone = Instant::now();
        }
    }
}

/// The host that asked follows it, without the `after` events that it has: one line for each event, and an empty line as heartbeat.
pub async fn follow(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path((id, after)): Path<(String, usize)>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let (host, _) = hub.host(&headers, peer).await?;
    let mut changed = {
        let mut asks = lock(&hub.asks.0);
        let far = asks.get_mut(&id).filter(|f| f.from == host).ok_or(StatusCode::NOT_FOUND)?;
        far.readers = far.readers.saturating_add(1);
        far.changed.subscribe()
    };
    let reader = Reader(hub.clone(), id.clone());
    let (tx, rx) = mpsc::channel::<Bytes>(16);
    tokio::spawn(async move {
        let _reader = reader;
        let mut sent = after;
        loop {
            let (lines, over) = {
                let asks = lock(&hub.asks.0);
                let Some(far) = asks.get(&id) else { return };
                (far.back.get(sent..).unwrap_or_default().to_vec(), far.over || far.closed)
            };
            sent = sent.saturating_add(lines.len());
            for line in lines {
                if tx.send(line).await.is_err() {
                    return;
                }
            }
            if over {
                return;
            }
            tokio::select! {
                changed = changed.changed() => if changed.is_err() { return },
                () = tx.closed() => return,
                () = tokio::time::sleep(HEARTBEAT) => if tx.send(Bytes::from_static(b"\n")).await.is_err() { return },
            }
        }
    });
    Ok(Body::from_stream(ReceiverStream::new(rx).map(Ok::<_, Infallible>)).into_response())
}

/// The host that asked does not wait for it any more: it has the end, or somebody pressed Ctrl+C.
pub async fn close(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> StatusCode {
    let host = match hub.host(&headers, peer).await {
        Ok((host, _)) => host,
        Err(status) => return status,
    };
    let to = {
        let mut asks = lock(&hub.asks.0);
        let Some(far) = asks.get_mut(&id).filter(|f| f.from == host) else { return StatusCode::NOT_FOUND };
        far.hang_up().then(|| far.to.clone())
    };
    if let Some(to) = to {
        hub.send_to(&to, &HubMessage::HangUp { id });
    }
    StatusCode::OK
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn only_what_nobody_fetched_is_given_up_early() {
        let ask = serde_json::from_value(serde_json::json!({ "steps": [] }));
        let asked = FarAsked { from: "a".into(), who: "bot".into(), ask: ask.unwrap() };
        let mut far = Far::new("a".into(), "bot".into(), "b".into(), Some(asked));
        assert!(!far.nobody_took_it());
        far.since = Instant::now().checked_sub(TO_TAKE + Duration::from_secs(1)).unwrap();
        assert!(far.nobody_took_it());
        far.taken = true;
        assert!(!far.nobody_took_it());
    }
}
