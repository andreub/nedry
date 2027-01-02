//! Requests between hosts. The one that asks sends them to the hub and follows what happens; the one that runs them decides
//! with its own policy, and sends back what happens. The hub only carries them.

use std::collections::BTreeMap;
use std::io::{Error, ErrorKind, Read, Result};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nedry_core::{
    Ask, CliEvent, EXIT_DENIED, EXIT_REFUSED, EXIT_UNAVAILABLE, FarAsk, FarAsked, FarEvents, MAX_REQUEST_SECONDS, PROTOCOL_FAR,
    Requester, check_shape, random_id, unb64, valid_name,
};

use crate::daemon::{Asked, Daemon, Out, Stop, audit};
use crate::hub::Answer;
use crate::limiter::lock;

/// What the requester reads when only the exit code comes back. The guide for agents explains it.
pub const OUTPUT_STAYS: &str = "the policy of that host keeps the output there";
/// Requests of other hosts that this one attends at the same time.
const MAX_FAR: usize = 32;
/// Of one request, as it is sent: about 1 MiB of what the command prints. The hub keeps it in memory too.
const MAX_OUTPUT: usize = 1_400_000;
const MAX_BATCH: usize = 256 * 1024;
const MAX_WHY: usize = 2000;
/// The hub removes a request whose host is silent for a minute.
const BEAT: Duration = Duration::from_secs(10);
/// How long the end of a command waits for a hub that is away, on both sides.
const PATIENCE: Duration = Duration::from_secs(600);
/// How long the hub may not know a request that it had: after a restart, the other host tells it again.
const UNKNOWN: Duration = Duration::from_secs(90);

/// Why a request for another host ends here, before the other one says how it went.
#[derive(Default)]
pub struct End {
    why: OnceLock<Stop>,
    runs: AtomicBool,
}

/// What happens with one request, on its way to the host that asked.
#[derive(Default)]
pub struct Outbox {
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    /// Each one with its size as it is sent. Many short pieces weigh more than their text.
    events: Vec<(usize, CliEvent)>,
    output: usize,
    cut: bool,
    /// The rule keeps the output here.
    quiet: bool,
    /// Since when the last event is there.
    over: Option<Instant>,
    /// Nobody waits for it any more.
    gone: bool,
    cancel: Option<Sender<Answer>>,
}

impl Outbox {
    pub fn send(&self, event: &CliEvent) {
        let mut state = lock(&self.state);
        let event = match event {
            CliEvent::Output { .. } => {
                if state.gone || state.quiet || state.cut {
                    return;
                }
                state.output = state.output.saturating_add(size(event));
                if state.output > MAX_OUTPUT {
                    state.cut = true;
                    note("nedry: there is more output, which does not fit\n")
                } else {
                    event.clone()
                }
            }
            CliEvent::Refused { exit, why } => CliEvent::Refused { exit: *exit, why: why.chars().take(MAX_WHY).collect() },
            other => other.clone(),
        };
        if matches!(event, CliEvent::Done { .. } | CliEvent::Refused { .. }) {
            state.over.get_or_insert_with(Instant::now);
        }
        state.events.push((size(&event), event));
        self.changed.notify_all();
    }

    /// From now on only the exit code goes back.
    pub fn without_output(&self) {
        lock(&self.state).quiet = true;
        self.send_note(&format!("nedry: {OUTPUT_STAYS}\n"));
    }

    fn send_note(&self, text: &str) {
        let note = note(text);
        lock(&self.state).events.push((size(&note), note));
        self.changed.notify_all();
    }

    fn hang_up(&self) {
        let mut state = lock(&self.state);
        state.gone = true;
        // Whoever sends learns it now, and not with the next beat.
        self.changed.notify_all();
        if let Some(cancel) = state.cancel.take() {
            let _ = cancel.send(Answer::Cancelled);
        }
    }

    /// It runs or has run, and somebody waits to know how it ends.
    fn owes(&self) -> bool {
        let state = lock(&self.state);
        !state.gone && state.events.iter().any(|(_, e)| matches!(e, CliEvent::Started))
    }

    fn closed(&self) -> bool {
        lock(&self.state).gone
    }

    /// It ended long ago: the rest is not worth keeping, sent or not.
    fn expired(&self, patience: Duration) -> bool {
        lock(&self.state).over.is_some_and(|since| since.elapsed() > patience)
    }

    /// It ended, and nobody waits for it or it was long ago.
    fn given_up(&self, patience: Duration) -> bool {
        let over = lock(&self.state).over.is_some();
        self.expired(patience) || (over && self.closed())
    }

    pub fn when_gone(&self, tell: Sender<Answer>) {
        let mut state = lock(&self.state);
        if state.gone {
            let _ = tell.send(Answer::Cancelled);
        } else {
            state.cancel = Some(tell);
        }
    }

    /// The next ones after `sent`, and whether they are the last ones. Waits a while if there are none.
    fn after(&self, sent: usize) -> (Vec<CliEvent>, bool) {
        let mut state = lock(&self.state);
        if state.events.len() <= sent && !state.gone {
            state = self.changed.wait_timeout(state, BEAT).unwrap_or_else(std::sync::PoisonError::into_inner).0;
        }
        let mut total = 0usize;
        let next: Vec<CliEvent> = state
            .events
            .iter()
            .skip(sent)
            .take_while(|(size, _)| {
                total = total.saturating_add(*size);
                total <= MAX_BATCH
            })
            .map(|(_, event)| event.clone())
            .collect();
        let all = state.over.is_some() && sent.saturating_add(next.len()) >= state.events.len();
        (next, all)
    }
}

/// With the comma that follows it.
fn size(event: &CliEvent) -> usize {
    serde_json::to_vec(event).map_or(usize::MAX, |b| b.len().saturating_add(1))
}

fn note(text: &str) -> CliEvent {
    CliEvent::Output { err: true, data: nedry_core::b64(text.as_bytes()) }
}

/// The requests of other hosts that are here now.
#[derive(Default)]
pub struct Far(Mutex<BTreeMap<String, Arc<Outbox>>>);

impl Far {
    /// A request leaves the list when the hub has all of it.
    pub fn undelivered(&self) -> usize {
        lock(&self.0).values().filter(|o| o.owes()).count()
    }
}

fn path(id: &str, what: &str) -> String {
    format!("/api/v1/asks/{id}{what}")
}

/// It goes into the first line of a request.
fn good_id(id: &str) -> bool {
    id.len() <= 64 && unb64(id).is_some_and(|b| b.len() == 32)
}

impl Daemon {
    /// Another host has something for this one. Never blocks.
    pub fn far_asked(self: &Arc<Self>, id: String) {
        let outbox = Arc::new(Outbox::default());
        {
            let mut all = lock(&self.far.0);
            if !good_id(&id) || all.contains_key(&id) || all.len() >= MAX_FAR {
                return;
            }
            all.insert(id.clone(), outbox.clone());
        }
        let daemon = self.clone();
        std::thread::spawn(move || {
            match daemon.hub.fetch(&path(&id, "")) {
                Ok(asked) => daemon.attend(&id, asked, &outbox),
                Err(e) => eprintln!("nedryd: a request from another host was lost: {e}"),
            }
            lock(&daemon.far.0).remove(&id);
        });
    }

    pub fn far_hung_up(&self, id: &str) {
        if let Some(outbox) = lock(&self.far.0).get(id) {
            outbox.hang_up();
        }
    }

    /// Like `serve`, for somebody of another host. It ends when the other side has everything.
    fn attend(&self, id: &str, asked: FarAsked, outbox: &Arc<Outbox>) {
        let FarAsked { from, who, ask } = asked;
        let who = Requester { uid: None, name: who, from: Some(from.clone()) };
        std::thread::scope(|scope| {
            scope.spawn(|| self.send_back(id, &from, outbox));
            let mut about = Asked::default();
            about.command(&ask);
            // Requests do not go from host to host, or nobody would know where they come from.
            let result = if ask.on.is_some() || !who.from.as_deref().is_some_and(valid_name) {
                Err((EXIT_REFUSED, "request not understood".into()))
            } else {
                self.process(ask, &Arc::new(Out::Far(outbox.clone())), &who, &mut about)
            };
            outbox.send(&self.ended(&who, about, result));
        });
    }

    /// Sends what happens until the other side has it all. It says something every few seconds, so a hub that starts
    /// again in the middle learns where the result goes.
    fn send_back(&self, id: &str, from: &str, outbox: &Outbox) {
        let mut slot = None;
        let mut sent = 0usize;
        loop {
            let (events, _) = outbox.after(sent);
            let count = events.len();
            let batch = FarEvents { from: from.to_owned(), first: sent, events };
            let answer = serde_json::to_vec(&batch)
                .map_err(Error::other)
                .and_then(|body| self.hub.post_on(&mut slot, &path(id, "/events"), &body));
            match answer {
                Ok(200) => {
                    sent = sent.saturating_add(count);
                    // It is closed: one more, so that the hub says so and frees its place at once.
                    if outbox.closed() && !outbox.expired(PATIENCE) {
                        continue;
                    }
                }
                // It does not have the ones before: it has just started.
                Ok(409) => sent = 0,
                // Nobody waits for it, or the hub does not let it go back.
                Ok(400 | 403 | 404 | 410 | 413) => return outbox.hang_up(),
                _ => std::thread::sleep(Duration::from_secs(1)),
            }
            // Also when all goes well: a host that only reads, and never closes it, does not keep a place here.
            // The hub forgets by itself what nobody waits for.
            if outbox.given_up(PATIENCE) {
                return;
            }
        }
    }

    /// Asks for something on another host, for a requester of this one. The other one decides.
    pub fn ask_another(
        self: &Arc<Self>,
        stream: &UnixStream,
        out: &Out,
        who: &Requester,
        mut ask: Ask,
        about: &mut Asked,
    ) -> std::result::Result<i32, Stop> {
        let refuse = |why: String| (EXIT_REFUSED, why);
        let away = |why: String| (EXIT_UNAVAILABLE, why);
        // Only whether this account may talk to Nedry here: a lock, or a name that has another account now.
        self.policy_for(who).map_err(refuse)?;
        let on = ask.on.take().unwrap_or_default();
        if !valid_name(&on) {
            return Err(refuse("--on needs the name of a host".into()));
        }
        if on == self.config.host {
            return Err(refuse(format!("this host is {on}: leave out --on")));
        }
        check_shape(&ask).map_err(refuse)?;
        let link = self.hub.link();
        if link.connected && link.protocol < PROTOCOL_FAR {
            return Err(away(format!("the hub has Nedry {}, too old for --on: update it", link.version)));
        }
        let id = random_id().ok_or_else(|| away("no randomness available".into()))?;
        // The one of the line `asked`. The other host gives the request an `id` of its own, if it asks a person.
        about.set("forwarded_id", id.as_str());
        let detail = serde_json::json!({ "id": id, "on": on, "as": ask.run_as, "steps": ask.steps });
        let body = serde_json::to_vec(&FarAsk { id: id.clone(), on: on.clone(), who: who.name.clone(), ask })
            .map_err(|e| refuse(e.to_string()))?;
        if body.len() > nedry_core::MAX_MESSAGE_BYTES {
            return Err(refuse("the request is too long".into()));
        }
        match self.hub.post_now("/api/v1/asks", &body) {
            Ok(200) => {}
            Ok(429) => return Err(refuse("too many requests for other hosts at once".into())),
            Ok(501) => return Err(away(format!("{on} has a Nedry that is too old for this: update it"))),
            Ok(503) => return Err(away(format!("{on} is not connected to the hub, or there is no host with that name"))),
            Ok(status) => return Err(away(format!("the hub answered {status}"))),
            Err(e) => return Err(away(format!("hub not available: {e}"))),
        }
        audit("asked", &self.config.host, who, detail);
        let end = Arc::new(End::default());
        self.close_at_the_end(stream, &id, who, &end);
        self.follow(&id, &on, out, &end, about)
    }

    /// When the CLI leaves, this host locks the requester while it waits, or this ends: the hub forgets it, and the other
    /// host stops waiting for an answer.
    fn close_at_the_end(self: &Arc<Self>, stream: &UnixStream, id: &str, who: &Requester, end: &Arc<End>) {
        let Ok(mut reader) = stream.try_clone() else { return };
        let _ = reader.set_read_timeout(Some(Duration::from_secs(1)));
        let (daemon, path, who, end) = (self.clone(), path(id, "/close"), who.clone(), end.clone());
        std::thread::spawn(move || {
            let why = loop {
                match reader.read(&mut [0u8; 1]) {
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
                    _ => break (EXIT_DENIED, "cancelled".into()),
                }
                // Only the host that asks knows this lock. A command that already runs goes on.
                if !end.runs.load(Ordering::SeqCst)
                    && let Err(why) = daemon.policy_for(&who)
                {
                    break (EXIT_REFUSED, why);
                }
            };
            let _ = end.why.set(why);
            // Somebody could approve what nobody waits for, so it insists as long as the longest request.
            let start = Instant::now();
            while !matches!(daemon.hub.post_now(&path, b""), Ok(200 | 404)) && start.elapsed().as_secs() < MAX_REQUEST_SECONDS {
                std::thread::sleep(Duration::from_secs(1));
            }
        });
    }

    fn follow(&self, id: &str, on: &str, out: &Out, end: &End, about: &mut Asked) -> std::result::Result<i32, Stop> {
        let mut seen = 0usize;
        // Since when there is no hub, and since when the hub does not know it.
        let (mut alone, mut unknown): (Option<Instant>, Option<Instant>) = (None, None);
        loop {
            // Whoever left does not read again: a hub that has started again would think that somebody still waits.
            if let Some(why) = end.why.get() {
                return Err(why.clone());
            }
            let status = self.hub.follow(&path(id, &format!("/events/{seen}")), |line| {
                if let Some(why) = end.why.get() {
                    return Some(Err(why.clone()));
                }
                (alone, unknown) = (None, None);
                if line.is_empty() {
                    return None;
                }
                seen = seen.saturating_add(1);
                match serde_json::from_str(line) {
                    Ok(CliEvent::Done { exit }) => return Some(Ok(exit)),
                    Ok(CliEvent::Refused { exit, why }) => return Some(Err((exit, format!("{on}: {why}")))),
                    Ok(CliEvent::Report { .. }) | Err(_) => {}
                    Ok(event) => {
                        if matches!(event, CliEvent::Started) {
                            end.runs.store(true, Ordering::SeqCst);
                        }
                        // It comes through the hub, so it has a limit.
                        if let CliEvent::Pending { id, .. } = &event {
                            about.set("id", id.chars().take(64).collect::<String>());
                        }
                        out.send(&event);
                    }
                }
                None
            });
            match status {
                Ok((_, Some(end))) => return end,
                Ok((404, None)) => {
                    alone = None;
                    unknown.get_or_insert_with(Instant::now);
                }
                _ => {
                    alone.get_or_insert_with(Instant::now);
                }
            }
            if unknown.is_some_and(|t| t.elapsed() > UNKNOWN) || alone.is_some_and(|t| t.elapsed() > PATIENCE) {
                let why = format!("nobody knows how it ended: {on} or the hub stopped. See the log of nedryd on {on}");
                return Err((EXIT_UNAVAILABLE, why));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

impl crate::hub::Hub {
    fn fetch(&self, path: &str) -> Result<FarAsked> {
        let (status, body) = self.get_now(path)?;
        if status != 200 {
            return Err(Error::other(format!("the hub answered {status}")));
        }
        serde_json::from_slice(&body).map_err(Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(size: usize) -> CliEvent {
        CliEvent::Output { err: false, data: "x".repeat(size) }
    }

    #[test]
    fn the_output_has_a_limit_and_the_end_always_fits() {
        let outbox = Outbox::default();
        for _ in 0..40 {
            outbox.send(&output(MAX_OUTPUT / 20));
        }
        outbox.send(&CliEvent::Done { exit: 3 });
        let (mut sent, mut got) = (0, Vec::new());
        loop {
            let (events, last) = outbox.after(sent);
            assert!(events.iter().map(size).sum::<usize>() <= MAX_BATCH && !events.is_empty());
            sent += events.len();
            got.extend(events);
            if last {
                break;
            }
        }
        assert_eq!(got.len(), 21, "19 pieces, the note and the end");
        assert!(matches!(got.last(), Some(CliEvent::Done { exit: 3 })));
    }

    /// Each one is much bigger as it is sent than its text.
    #[test]
    fn many_short_pieces_fit_too() {
        let outbox = Outbox::default();
        for _ in 0..200_000 {
            outbox.send(&output(4));
        }
        outbox.send(&CliEvent::Done { exit: 3 });
        let (events, _) = outbox.after(0);
        assert!(serde_json::to_vec(&events).unwrap().len() <= MAX_BATCH + 10);
        let all: Vec<_> = lock(&outbox.state).events.iter().map(|(_, e)| e.clone()).collect();
        assert!(serde_json::to_vec(&all).unwrap().len() < MAX_OUTPUT + 1000);
        assert!(matches!(all.last(), Some(CliEvent::Done { exit: 3 })));
    }

    /// The time to wait for the hub counts from the end of the command, also with several batches still to send.
    #[test]
    fn what_ended_is_not_kept_for_ever() {
        let outbox = Outbox::default();
        for _ in 0..4 {
            outbox.send(&output(MAX_BATCH / 2));
        }
        assert!(!outbox.given_up(Duration::ZERO), "it is still running");
        outbox.send(&CliEvent::Done { exit: 0 });
        assert!(!outbox.after(0).1, "the end does not fit in the first batch");
        assert!(!outbox.given_up(PATIENCE));
        std::thread::sleep(Duration::from_millis(2));
        assert!(outbox.given_up(Duration::from_millis(1)));
        outbox.hang_up();
        assert!(outbox.given_up(PATIENCE), "nobody waits for it");
    }

    #[test]
    fn whoever_sends_does_not_wait_for_somebody_that_left() {
        let outbox = Outbox::default();
        outbox.send(&CliEvent::Done { exit: 0 });
        outbox.hang_up();
        let start = Instant::now();
        assert!(outbox.after(1).1 && start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn hanging_up_reaches_whoever_waits_before_or_after() {
        for before in [true, false] {
            let outbox = Outbox::default();
            let (tx, rx) = std::sync::mpsc::channel();
            if before {
                outbox.hang_up();
                outbox.when_gone(tx);
            } else {
                outbox.when_gone(tx);
                outbox.hang_up();
            }
            assert!(matches!(rx.try_recv(), Ok(Answer::Cancelled)));
        }
    }

    #[test]
    fn a_quiet_rule_sends_only_how_it_ended() {
        let outbox = Outbox::default();
        outbox.without_output();
        outbox.send(&output(5));
        outbox.send(&CliEvent::Done { exit: 0 });
        assert_eq!(outbox.after(0).0.len(), 2);
    }

    #[test]
    fn ids_cannot_change_the_path() {
        assert!(good_id(&random_id().unwrap()));
        for bad in ["", "x", "../requests", "a b", &"A".repeat(400)] {
            assert!(!good_id(bad), "{bad:?}");
        }
    }
}
