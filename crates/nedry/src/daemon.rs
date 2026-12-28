//! `nedryd`: takes requests from local users, waits for a signed approval and runs exactly what was signed.

use std::fs::{DirBuilder, Permissions};
use std::io::{BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nedry_approval::{AuthorizedRequest, Site, authorize};
use nedry_core::{
    Ask, CliEvent, EXIT_DENIED, EXIT_EXPIRED, EXIT_REFUSED, EXIT_UNAVAILABLE, Event, EventKind, HostFacts, MAX_MESSAGE_BYTES,
    PendingRequest, Requester, b64, build, check, code,
};
use nedry_policy::{Decision, can_enter, flags, refused_program};

use crate::config::{self, Config, Runner};
use crate::hub::{Answer, Hub};
use crate::limiter::{Limiter, lock};
use crate::notifier::Notifier;
use crate::runner;

/// Of one requester: the ones that wait and the ones that run.
const MAX_CONNECTIONS: usize = 32;
const BAD_APPROVAL: &str = "the approval did not verify";
const CANCELLED: &str = "cancelled";

struct Daemon {
    dir: PathBuf,
    config: Config,
    hub: Hub,
    notifier: Notifier,
    limiter: Limiter,
}

/// A finished request: exit code for the CLI, and why it did not run.
type Stop = (i32, String);

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// One JSON line per event, for the journal.
fn audit(event: &str, host: &str, who: &Requester, detail: serde_json::Value) {
    eprintln!("{}", serde_json::json!({ "audit": event, "host": host, "requester": who.name, "uid": who.uid, "detail": detail }));
}

pub fn main(dir: &str) -> i32 {
    match start(Path::new(dir)) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("nedryd: {e}");
            1
        }
    }
}

fn start(dir: &Path) -> Result<(), String> {
    if !rustix::process::geteuid().is_root() {
        return Err("must run as root".into());
    }
    let config = config::load(dir)?;
    if config.runner == Runner::Systemd
        && !(Path::new("/run/systemd/system").is_dir() && Path::new(runner::SYSTEMD_RUN).is_file())
    {
        return Err("systemd is not running here; see `runner` in nedryd.yaml".into());
    }
    // A broken file stops the start, instead of the first request.
    config::policy(dir)?;
    config::approvers(dir)?;
    let requesters = config::requesters(dir)?;

    let hub = Hub::new(config::hub_client(&config, dir)?, config.host.clone(), config::host_code(&config, dir)?);
    let run_dir = PathBuf::from(&config.run_dir);
    let make =
        |name: &str, mode| DirBuilder::new().recursive(true).mode(mode).create(run_dir.join(name)).map_err(|e| e.to_string());
    make("", 0o711)?;
    make("r", 0o711)?;
    // Each job has its own permissions, and its name cannot be guessed.
    make("jobs", 0o711)?;
    runner::clean(&run_dir.join("jobs"), Duration::from_secs(config.limits.command_seconds));

    let notifier = Notifier::new(config.notify_socket.clone());
    let (origin, hub_name) = (config.origin.clone(), config.hub_name.clone());
    let daemon = Arc::new(Daemon { dir: dir.to_owned(), config, notifier, hub: hub.clone(), limiter: Limiter::default() });
    for (name, uid) in requesters {
        let listener =
            listen(&run_dir.join("r").join(format!("{name}.sock")), uid).map_err(|e| format!("socket of {name}: {e}"))?;
        let daemon = daemon.clone();
        std::thread::spawn(move || daemon.accept(&listener, &Requester { uid, name }));
    }
    eprintln!("nedryd ready");
    hub.listen(&|removal| {
        let site = nedry_approval::Site { origin: &origin, rp_id: &hub_name };
        match crate::approver::forget(dir, removal, &site) {
            Ok(Some((approver, device))) => {
                eprintln!("the passkey of {device} was removed from {approver}, signed on the phone");
                true
            }
            Ok(None) => true,
            Err(e) => {
                eprintln!("a passkey was not removed: {e}");
                false
            }
        }
    });
    Ok(())
}

/// A socket that only that user can open.
fn listen(path: &Path, uid: u32) -> std::io::Result<UnixListener> {
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, Permissions::from_mode(0o600))?;
    std::os::unix::fs::chown(path, Some(uid), None)?;
    Ok(listener)
}

struct Cli(Mutex<Option<UnixStream>>);

impl Cli {
    /// After the first failure (the CLI left, or does not read) the rest is dropped.
    fn send(&self, event: &CliEvent) {
        let mut slot = lock(&self.0);
        if let (Some(stream), Ok(mut line)) = (slot.as_mut(), serde_json::to_vec(event)) {
            line.push(b'\n');
            if stream.write_all(&line).is_err() {
                *slot = None;
            }
        }
    }
}

impl Daemon {
    fn accept(self: &Arc<Self>, listener: &UnixListener, who: &Requester) {
        let open = Arc::new(AtomicUsize::new(0));
        for stream in listener.incoming().flatten() {
            // The socket is only readable by that user, and the kernel must say the same.
            let same_user = rustix::net::sockopt::socket_peercred(&stream).is_ok_and(|c| c.uid.as_raw() == who.uid);
            if !same_user || open.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                continue;
            }
            open.fetch_add(1, Ordering::SeqCst);
            let (daemon, who, open) = (self.clone(), who.clone(), open.clone());
            std::thread::spawn(move || {
                daemon.serve(stream, &who);
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    }

    fn serve(&self, stream: UnixStream, who: &Requester) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let Ok(writer) = stream.try_clone() else { return };
        let cli = Arc::new(Cli(Mutex::new(Some(writer))));
        let result = self.handle(&stream, &cli, who);
        match result {
            Ok(exit) => cli.send(&CliEvent::Done { exit }),
            Err((exit, why)) => {
                audit("refused", &self.config.host, who, serde_json::json!({ "exit": exit, "why": why }));
                cli.send(&CliEvent::Refused { exit, why });
            }
        }
        let _ = stream.shutdown(Shutdown::Both);
    }

    fn handle(&self, stream: &UnixStream, cli: &Arc<Cli>, who: &Requester) -> Result<i32, Stop> {
        let refuse = |why: String| (EXIT_REFUSED, why);
        let line = nedry_http::read_line(&mut BufReader::new(stream), MAX_MESSAGE_BYTES).map_err(|e| refuse(e.to_string()))?;
        let ask: Ask = serde_json::from_str(&line).map_err(|e| refuse(format!("request not understood: {e}")))?;

        // Policy first: what it does not allow never reaches the hub or the phone.
        let policy = config::policy(&self.dir).map_err(refuse)?;
        let run_as = ask.run_as.clone().unwrap_or_else(|| "root".into());
        let Decision::Required { rule, approvers } = policy.decide(&who.name, &run_as) else {
            return Err(refuse(format!("the policy does not allow it as {}", run_as.escape_debug())));
        };
        let user = config::account(&run_as).map_err(refuse)?;
        let ask = check(ask).map_err(refuse)?;
        let groups = std::fs::read_to_string("/etc/group").map_err(|e| refuse(e.to_string()))?;
        ask.steps.iter().try_for_each(|s| can_enter(&user, &groups, &s.cwd)).map_err(refuse)?;
        if let Some(why) = ask.steps.iter().find_map(refused_program) {
            return Err(refuse(why));
        }
        let pinned = config::approvers(&self.dir).map_err(refuse)?;
        let credentials: Vec<String> =
            pinned.into_iter().filter(|k| approvers.contains(&k.approver)).map(|k| k.credential_id).collect();
        if credentials.is_empty() {
            return Err(refuse("no approver has a passkey on this host yet".into()));
        }
        let limits = self.config.limits;
        let slot = self.limiter.begin(&who.name, &limits, Instant::now()).map_err(refuse)?;
        let flags = flags(&ask, who.uid);
        let facts = HostFacts { host: self.config.host.clone(), requester: who.clone(), run_as, rule, flags, now: now() };
        let pending = build(ask, facts).map_err(refuse)?;
        let id = pending.request().id.clone();
        let event = Event {
            v: 1,
            kind: EventKind::Pending,
            id: id.clone(),
            host: self.config.host.clone(),
            code: code(pending.bytes()),
            expires_at: pending.request().expires_at,
            approve_url: format!("{}/r/{id}", self.config.origin),
            only: None,
        };
        let tell = |kind| self.notifier.send(Event { kind, ..event.clone() }, |_| {});

        let answer = self.wait_answer(stream, cli, &pending, &credentials, &event);
        self.hub.forget(&id);
        let authorized = answer.and_then(|a| self.decide(pending, a, who));
        drop(slot);
        let job = match authorized {
            Ok(job) => job,
            Err((exit, why)) => {
                let (state, kind) = match exit {
                    EXIT_DENIED if why == CANCELLED => ("cancelled", EventKind::Denied),
                    EXIT_DENIED => ("denied", EventKind::Denied),
                    EXIT_EXPIRED => ("expired", EventKind::Expired),
                    _ if why == BAD_APPROVAL => ("rejected", EventKind::Rejected),
                    _ => ("rejected", EventKind::Denied),
                };
                tell(kind);
                self.hub.report(&id, state, None);
                return Err((exit, why));
            }
        };

        // Written before the command starts.
        audit(
            "run",
            &self.config.host,
            who,
            serde_json::json!({ "id": id, "by": job.by(), "as": job.request().run_as, "steps": job.request().steps }),
        );
        self.hub.report(&id, "running", None);
        tell(EventKind::Running);
        let jobs = Path::new(&self.config.run_dir).join("jobs");
        let exit = runner::run(&job, self.config.runner, &jobs, Duration::from_secs(limits.command_seconds), |err, bytes| {
            cli.send(&CliEvent::Output { err, data: b64(bytes) });
        });
        audit("done", &self.config.host, who, serde_json::json!({ "id": id, "exit": exit }));
        tell(if exit == 0 { EventKind::Done } else { EventKind::Failed });
        self.hub.report(&id, if exit == 0 { "succeeded" } else { "failed" }, Some(exit));
        Ok(exit)
    }

    fn wait_answer(
        &self,
        stream: &UnixStream,
        cli: &Arc<Cli>,
        pending: &PendingRequest,
        credentials: &[String],
        event: &Event,
    ) -> Result<Answer, Stop> {
        let request = pending.request();
        let (tx, rx) = channel();
        self.hub
            .publish(&request.id, pending.bytes(), credentials, tx.clone())
            .map_err(|e| (EXIT_UNAVAILABLE, format!("hub not available: {e}")))?;
        cli.send(&CliEvent::Pending { id: request.id.clone(), code: event.code.clone(), url: event.approve_url.clone() });
        let to = cli.clone();
        self.notifier.send(event.clone(), move |r| to.send(&CliEvent::Notified { channel: r.channel, ok: r.ok }));

        // Ends when the CLI closes its side: nobody waits for the result any more.
        if let Ok(mut reader) = stream.try_clone() {
            let _ = reader.set_read_timeout(None);
            std::thread::spawn(move || {
                let _ = reader.read(&mut [0u8; 1]);
                let _ = tx.send(Answer::Cancelled);
            });
        }
        let left = Duration::from_secs(request.expires_at.saturating_sub(now()));
        rx.recv_timeout(left).map_err(|e| match e {
            RecvTimeoutError::Timeout => (EXIT_EXPIRED, "nobody answered in time".to_owned()),
            RecvTimeoutError::Disconnected => (EXIT_UNAVAILABLE, "the hub link stopped".to_owned()),
        })
    }

    /// Checks the answer against the files in force now, not those of when it was asked.
    fn decide(&self, pending: PendingRequest, answer: Answer, who: &Requester) -> Result<AuthorizedRequest, Stop> {
        let assertion = match answer {
            Answer::Assertion(a) => a,
            Answer::Cancelled => return Err((EXIT_DENIED, CANCELLED.into())),
            Answer::Denied => {
                self.limiter.denied(&who.name, &self.config.limits, Instant::now());
                return Err((EXIT_DENIED, "denied".into()));
            }
        };
        let unavailable = |e| (EXIT_UNAVAILABLE, e);
        let Decision::Required { rule, approvers } =
            config::policy(&self.dir).map_err(unavailable)?.decide(&who.name, &pending.request().run_as)
        else {
            return Err((EXIT_REFUSED, "the policy does not allow it any more".into()));
        };
        if rule != pending.request().rule {
            return Err((EXIT_REFUSED, "the policy changed while waiting".into()));
        }
        let pinned = config::approvers(&self.dir).map_err(unavailable)?;
        let site = Site { origin: &self.config.origin, rp_id: &self.config.hub_name };
        let id = pending.request().id.clone();
        match authorize(pending, &assertion, &site, &pinned, &approvers, now()) {
            Ok(job) => {
                self.limiter.approved(&who.name);
                Ok(job)
            }
            Err(reject) => {
                audit(
                    "ALERT bad approval",
                    &self.config.host,
                    who,
                    serde_json::json!({ "id": id, "why": format!("{reject:?}") }),
                );
                Err((EXIT_UNAVAILABLE, BAD_APPROVAL.into()))
            }
        }
    }
}
