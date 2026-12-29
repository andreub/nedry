//! `nedry-notify`: receives events from `nedryd` and sends them through the configured channels. It runs as its own
//! user, holds the platform tokens, and never sees a command. Nothing here can approve a request.

mod channel;
mod telegram;
mod texts;
mod webhook;

use std::fs::Permissions;
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use channel::{Channel, Job, Site};
use nedry_core::{Event, EventKind, NotifyReply};
use serde::Deserialize;

const MAX_CONFIG: u64 = 256 * 1024;
const MAX_EVENT: usize = 16 * 1024;
const QUEUE: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u32,
    #[serde(default = "system_ca")]
    ca: String,
    channels: Vec<ChannelConfig>,
}

fn system_ca() -> String {
    "/etc/ssl/certs/ca-certificates.crt".into()
}

// serde cannot refuse unknown fields here, because of `flatten`.
#[derive(Deserialize)]
struct ChannelConfig {
    id: String,
    #[serde(default)]
    language: texts::Language,
    /// What deserves a new message. Earlier messages are always updated.
    #[serde(default = "usual_events")]
    events: Vec<EventKind>,
    #[serde(flatten)]
    platform: Platform,
}

fn usual_events() -> Vec<EventKind> {
    vec![EventKind::Pending, EventKind::Failed, EventKind::Rejected]
}

/// To add a platform: a module that implements `Channel`, one line here and one in `open`.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Platform {
    Telegram(telegram::Config),
    Webhook(webhook::Config),
}

struct Queue {
    id: String,
    jobs: SyncSender<Job>,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| matches!(a.as_str(), "version" | "--version" | "-V")) {
        println!("nedry-notify {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let [dir, socket] = args.as_slice() else {
        eprintln!("nedry-notify CONFIG_DIR SOCKET\nnedry-notify version");
        return ExitCode::from(2);
    };
    match serve(Path::new(dir), Path::new(socket)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nedry-notify: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Reads a file that belongs to root, and that other users cannot read nor its group change.
fn read_private(path: &Path) -> Result<String, String> {
    let fail = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let file = std::fs::File::open(path).map_err(|e| fail(&e))?;
    let meta = file.metadata().map_err(|e| fail(&e))?;
    if meta.uid() != 0 || meta.mode() & 0o027 != 0 {
        return Err(fail(&"must belong to root, with mode 0640 or stricter"));
    }
    let mut text = String::new();
    file.take(MAX_CONFIG).read_to_string(&mut text).map_err(|e| fail(&e))?;
    Ok(text)
}

fn open(platform: Platform, dir: &Path, tls: &Site) -> Result<Box<dyn Channel>, String> {
    let secret = |name: &str| {
        if name.contains('/') {
            return Err("secret_file is a name inside the configuration folder".to_owned());
        }
        Ok(read_private(&dir.join(name))?.trim().to_owned())
    };
    Ok(match platform {
        Platform::Telegram(c) => Box::new(telegram::Telegram::new(c, secret, tls)?),
        Platform::Webhook(c) => Box::new(webhook::Webhook::new(c, secret, tls)?),
    })
}

fn serve(dir: &Path, socket: &Path) -> Result<(), String> {
    if rustix::process::geteuid().is_root() {
        return Err("must not run as root: give it its own user".into());
    }
    let config: Config =
        serde_saphyr::from_str(&read_private(&dir.join("channels.yaml"))?).map_err(|e| format!("channels.yaml: {e}"))?;
    if config.version != 1 {
        return Err("channels.yaml: unknown version".into());
    }
    let ca = std::fs::read(&config.ca).map_err(|e| format!("{}: {e}", config.ca))?;
    let site = Site { tls: nedry_http::client_config(&ca).map_err(|e| e.to_string())? };
    let mut queues: Vec<Queue> = Vec::new();
    for c in config.channels {
        let valid = !c.id.is_empty() && c.id.len() <= 40 && c.id.chars().all(|x| x.is_ascii_alphanumeric() || x == '-');
        if !valid || queues.iter().any(|q| q.id == c.id) {
            return Err(format!("channels.yaml: channel id {:?} is repeated or not valid", c.id));
        }
        let platform = open(c.platform, dir, &site).map_err(|e| format!("channel {}: {e}", c.id))?;
        let (jobs, todo) = sync_channel(QUEUE);
        let (id, language, events) = (c.id.clone(), c.language, c.events);
        std::thread::spawn(move || channel::work(&id, platform, language, &events, &todo));
        queues.push(Queue { id: c.id, jobs });
    }

    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket).map_err(|e| format!("{}: {e}", socket.display()))?;
    std::fs::set_permissions(socket, Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    eprintln!("nedry-notify ready");
    // One at a time: the order of the events matters, and only nedryd can connect.
    for stream in listener.incoming().flatten() {
        if let Err(e) = receive(stream, &queues) {
            eprintln!("nedry-notify: event not accepted: {e}");
        }
    }
    Ok(())
}

fn receive(stream: UnixStream, queues: &[Queue]) -> Result<(), String> {
    let peer = rustix::net::sockopt::socket_peercred(&stream).map_err(|e| e.to_string())?;
    if !peer.uid.is_root() {
        return Err("only root may send events".into());
    }
    let text = |e: std::io::Error| e.to_string();
    stream.set_read_timeout(Some(Duration::from_secs(2))).map_err(text)?;
    stream.set_write_timeout(Some(Duration::from_secs(1))).map_err(text)?;
    let line = nedry_http::read_line(&mut BufReader::new(&stream), MAX_EVENT).map_err(text)?;
    let event: Event = serde_json::from_str(&line).map_err(|e| e.to_string())?;
    if event.v != 1 {
        return Err("unknown version".into());
    }
    let reply = Reply(Arc::new(Mutex::new(stream)));
    for queue in queues.iter().filter(|q| event.only.as_ref().is_none_or(|only| *only == q.id)) {
        let job = Job::new(event.clone(), reply.clone());
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) = queue.jobs.try_send(job) {
            reply.send(&queue.id, Err("too many notifications waiting"));
        }
    }
    Ok(())
}

/// Tells `nedryd` how each channel went. The connection closes when every channel has finished.
#[derive(Clone)]
struct Reply(Arc<Mutex<UnixStream>>);

impl Reply {
    fn send(&self, channel: &str, result: Result<(), &str>) {
        let reply = NotifyReply { channel: channel.to_owned(), ok: result.is_ok(), why: result.err().map(str::to_owned) };
        let mut stream = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Ok(mut line) = serde_json::to_vec(&reply) {
            line.push(b'\n');
            let _ = stream.write_all(&line);
        }
    }
}
