//! Hands events to `nedry-notify`. The root process never talks to a platform, and never waits for one.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::time::Duration;

use nedry_core::{Event, EventKind, NotifyReply, REQUEST_SECONDS};

const MAX_REPLIES: u64 = 16 * 1024;

type OnReply = Box<dyn Fn(NotifyReply) + Send>;

#[derive(Clone)]
pub struct Notifier(Option<SyncSender<(Event, OnReply)>>);

impl Notifier {
    pub fn new(socket: Option<String>) -> Self {
        let Some(socket) = socket else { return Notifier(None) };
        let (queue, events) = sync_channel::<(Event, OnReply)>(64);
        // One thread writes, so the events of a request keep their order.
        std::thread::spawn(move || {
            // Said once, not for every request.
            let mut down = false;
            for (event, on_reply) in events {
                let sent = send(Path::new(&socket), &event);
                let was_down = std::mem::replace(&mut down, sent.is_err());
                match sent {
                    Ok(stream) if event.kind == EventKind::Pending => {
                        std::thread::spawn(move || replies(stream, on_reply));
                    }
                    Ok(_) => {}
                    Err(_) if was_down => {}
                    Err(e) => eprintln!("nedryd: nedry-notify is not available: {e}"),
                }
            }
        });
        Notifier(Some(queue))
    }

    /// Does not wait. `on_reply` gets the result of each channel, only for pending requests.
    pub fn send(&self, event: Event, on_reply: impl Fn(NotifyReply) + Send + 'static) {
        if let Some(queue) = &self.0 {
            let _ = queue.try_send((event, Box::new(on_reply)));
        }
    }
}

pub fn send(socket: &Path, event: &Event) -> std::io::Result<UnixStream> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    stream.set_read_timeout(Some(Duration::from_secs(REQUEST_SECONDS)))?;
    let mut line = serde_json::to_vec(event)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    Ok(stream)
}

/// Reads until every channel has finished. The other side has no privileges, so what it says is limited and cleaned.
pub fn replies(stream: UnixStream, on_reply: impl Fn(NotifyReply)) {
    let clean = |text: &str, max| text.chars().filter(|c| !c.is_control()).take(max).collect::<String>();
    for line in BufReader::new(stream.take(MAX_REPLIES)).lines().map_while(Result::ok) {
        if let Ok(reply) = serde_json::from_str::<NotifyReply>(&line) {
            on_reply(NotifyReply { channel: clean(&reply.channel, 40), why: reply.why.map(|w| clean(&w, 300)), ..reply });
        }
    }
}

/// `nedry notify test [CHANNEL]`, for the admin.
pub const USAGE: &str = "nedry notify test [CHANNEL] [--config DIR]    send a test message";

pub fn main(args: &[String]) -> i32 {
    let (mut dir, mut words) = ("/etc/nedry".to_owned(), Vec::new());
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--config" { dir = args.next().cloned().unwrap_or_default() } else { words.push(arg.clone()) }
    }
    if words.first().map(String::as_str) != Some("test") || words.len() > 2 {
        eprintln!("{USAGE}");
        return 2;
    }
    match test(Path::new(&dir), words.pop().filter(|w| w != "test")) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn test(dir: &Path, only: Option<String>) -> Result<(), String> {
    let config = crate::config::load(dir)?;
    let socket = config.notify_socket.ok_or("nedryd.yaml has no notify_socket")?;
    let event = Event {
        v: 1,
        kind: EventKind::Test,
        id: "test".into(),
        host: config.host,
        code: String::new(),
        expires_at: 0,
        approve_url: config.origin,
        only,
    };
    let stream = send(Path::new(&socket), &event).map_err(|e| format!("nedry-notify is not available: {e}"))?;
    let results = std::cell::RefCell::new(Vec::new());
    replies(stream, |r| {
        match &r.why {
            None => println!("{}: sent", r.channel),
            Some(why) => println!("{}: NOT sent: {why}", r.channel),
        }
        results.borrow_mut().push(r.ok);
    });
    let results = results.into_inner();
    if results.is_empty() {
        return Err("no channel with that name".into());
    }
    if results.contains(&false) { Err("some channel failed".into()) } else { Ok(()) }
}
