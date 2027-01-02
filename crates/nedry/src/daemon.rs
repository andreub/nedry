//! `nedryd`: takes requests from local users, waits for a signed approval and runs exactly what was signed.

use std::collections::BTreeMap;
use std::fs::{DirBuilder, Permissions};
use std::io::{BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nedry_approval::{AuthorizedRequest, Reject, Site, authorize};
use nedry_core::{
    Access, Ask, AskRead, AskReport, Assertion, CliEvent, EXIT_DENIED, EXIT_EXPIRED, EXIT_REFUSED, EXIT_UNAVAILABLE, Event,
    EventKind, HostFacts, MAX_MESSAGE_BYTES, PROTOCOL_LONG, PendingRequest, PolicyChange, Push, REQUEST_SECONDS, Report, Request,
    Requester, WaitingReport, access_code, b64, build, check, code, policy_code, push_code,
};
use nedry_policy::{Decision, Policy, Wish, can_enter, flags, refused_program};

use crate::approver::Trusted;
use crate::config::{self, Config, Runner};
use crate::far::{Far, Outbox};
use crate::hub::{Answer, Hub, Kind};
use crate::keys;
use crate::limiter::{Limiter, lock};
use crate::notifier::Notifier;
use crate::runner;
use crate::signed;
use crate::view::View;

/// Of one requester: the ones that wait and the ones that run.
const MAX_CONNECTIONS: usize = 32;
/// Repositories that one requester reads at the same time.
const MAX_READS: usize = 4;
const BAD_APPROVAL: &str = "the approval did not verify";
const CANCELLED: &str = "cancelled";

pub struct Daemon {
    pub dir: PathBuf,
    pub config: Config,
    pub hub: Hub,
    notifier: Notifier,
    pub limiter: Limiter,
    pub view: View,
    /// Taken to write when the policy changes: its requesters may be a second file.
    pub rules: RwLock<()>,
    /// A new policy waits for an answer.
    pub proposing: AtomicBool,
    /// Somebody is being asked for access to a repository. One at a time, because each one changes the policy.
    pub giving: AtomicBool,
    sockets: Mutex<BTreeMap<String, Socket>>,
    reading: Mutex<BTreeMap<String, usize>>,
    pub pushing: Mutex<BTreeMap<String, usize>>,
    /// What other hosts ask for here.
    pub far: Far,
}

struct Socket {
    uid: u32,
    closed: Arc<AtomicBool>,
}

/// One repository being read, or one push, until dropped.
pub struct Reading<'a>(&'a Mutex<BTreeMap<String, usize>>, String);

impl<'a> Reading<'a> {
    pub fn begin(all: &'a Mutex<BTreeMap<String, usize>>, who: &str, max: usize) -> Option<Self> {
        let mut open = lock(all);
        let count = open.entry(who.to_owned()).or_default();
        if *count >= max {
            return None;
        }
        *count = count.saturating_add(1);
        Some(Reading(all, who.to_owned()))
    }
}

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        if let Some(count) = lock(self.0).get_mut(&self.1) {
            *count = count.saturating_sub(1);
        }
    }
}

/// What waits for the answer of a person.
pub struct Question<'a> {
    pub id: &'a str,
    pub kind: Kind,
    pub bytes: &'a [u8],
    pub expires_at: u64,
    pub event: &'a Event,
}

/// How a request that did not run is told to the hub and to the notifications.
pub fn state_of((exit, why): &Stop) -> (&'static str, EventKind) {
    match *exit {
        EXIT_DENIED if why == CANCELLED => ("cancelled", EventKind::Denied),
        EXIT_DENIED => ("denied", EventKind::Denied),
        EXIT_EXPIRED => ("expired", EventKind::Expired),
        _ if why == BAD_APPROVAL => ("rejected", EventKind::Rejected),
        _ => ("rejected", EventKind::Denied),
    }
}

/// A finished request: exit code for the CLI, and why it did not run.
pub type Stop = (i32, String);

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Letters of each text of a request that is logged before anything has checked it.
const MAX_LOGGED: usize = 200;

/// What somebody asks for, for the log if it is refused. It has as much as is known until then, and the `id` only if a person
/// was asked.
#[derive(Default)]
pub struct Asked(serde_json::Map<String, serde_json::Value>);

impl Asked {
    pub fn set(&mut self, name: &str, value: impl Into<serde_json::Value>) {
        self.0.insert(name.to_owned(), value.into());
    }

    /// A command. Nothing limits how often one is refused, so only the start of the first step is kept.
    pub fn command(&mut self, ask: &Ask) {
        let cut = |text: &str| text.chars().take(MAX_LOGGED).collect::<String>();
        self.set("kind", "run");
        self.set("as", cut(ask.run_as.as_deref().unwrap_or("root")));
        if let Some(on) = &ask.on {
            self.set("on", cut(on));
        }
        let argv = ask.steps.first().map(|s| s.argv.as_slice()).unwrap_or_default();
        self.set("command", cut(&argv.iter().take(MAX_LOGGED).map(|a| cut(a)).collect::<Vec<_>>().join(" ")));
        self.set("more_steps", ask.steps.len().saturating_sub(1));
    }

    /// The command that a person is going to see: whole, as the line of one that runs.
    fn whole(&mut self, request: &Request) {
        self.set("steps", serde_json::json!(request.steps));
        self.0.remove("command");
        self.0.remove("more_steps");
    }
}

/// One JSON line per event, for the journal.
pub fn audit(event: &str, host: &str, who: &Requester, detail: serde_json::Value) {
    eprintln!(
        "{}",
        serde_json::json!({ "audit": event, "host": host, "requester": who.label(), "uid": who.uid, "detail": detail })
    );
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
    let signed = config.signed_view()?.is_some();
    // If it was cut in the middle of a change.
    {
        let _lock = config::lock_keys(dir)?;
        config::finish_policy(dir)?;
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
    let view = View::open(config.view_dir.as_deref())?;

    let notifier = Notifier::new(config.notify_socket.clone());
    let trusted = Trusted { dir: dir.to_owned(), origin: config.origin.clone(), hub_name: config.hub_name.clone() };
    let daemon = Arc::new(Daemon {
        dir: dir.to_owned(),
        config,
        notifier,
        hub: hub.clone(),
        limiter: Limiter::default(),
        view,
        rules: RwLock::default(),
        proposing: AtomicBool::default(),
        giving: AtomicBool::default(),
        sockets: Mutex::default(),
        reading: Mutex::default(),
        pushing: Mutex::default(),
        far: Far::default(),
    });
    daemon.open_sockets(requesters)?;
    let socket = listen(&run_dir.join("root.sock"), 0).map_err(|e| format!("socket of root: {e}"))?;
    let reporter = daemon.clone();
    std::thread::spawn(move || reporter.answer_root(&socket));
    let follower = daemon.clone();
    std::thread::spawn(move || follower.follow_requesters());
    eprintln!("nedryd ready");
    if let Err(why) = config::not_locked(dir, None) {
        eprintln!("{why}: sudo nedry unlock");
    }
    if signed {
        eprintln!("this host takes new policies from the phone");
    }
    hub.listen(&trusted, &daemon);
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

/// Where a request tells what happens to it.
pub enum Out {
    /// The CLI, on this host.
    Cli(Mutex<Option<UnixStream>>),
    /// Another host.
    Far(Arc<Outbox>),
}

impl Out {
    /// After the first failure (the CLI left, or does not read) the rest is dropped.
    pub fn send(&self, event: &CliEvent) {
        let slot = match self {
            Out::Cli(slot) => slot,
            Out::Far(outbox) => return outbox.send(event),
        };
        let mut slot = lock(slot);
        if let (Some(stream), Ok(mut line)) = (slot.as_mut(), serde_json::to_vec(event)) {
            line.push(b'\n');
            if stream.write_all(&line).is_err() {
                *slot = None;
            }
        }
    }

    /// Says when nobody waits for the result any more: the CLI closed its side, or the other host did.
    fn when_gone(&self, tell: Sender<Answer>) {
        let slot = match self {
            Out::Cli(slot) => slot,
            Out::Far(outbox) => return outbox.when_gone(tell),
        };
        let reader = lock(slot).as_ref().map(UnixStream::try_clone);
        let Some(Ok(mut reader)) = reader else {
            let _ = tell.send(Answer::Cancelled);
            return;
        };
        let _ = reader.set_read_timeout(None);
        std::thread::spawn(move || {
            let _ = reader.read(&mut [0u8; 1]);
            let _ = tell.send(Answer::Cancelled);
        });
    }
}

impl Daemon {
    /// Each requester has a socket. The ones that are not in the list, or have another account now, lose theirs.
    pub fn open_sockets(self: &Arc<Self>, wanted: BTreeMap<String, u32>) -> Result<(), String> {
        let mut sockets = lock(&self.sockets);
        let path = |name: &str| Path::new(&self.config.run_dir).join("r").join(format!("{name}.sock"));
        sockets.retain(|name, socket| {
            let stays = wanted.get(name) == Some(&socket.uid);
            if !stays {
                socket.closed.store(true, Ordering::SeqCst);
                // Wakes it up, so that it sees that it is closed.
                drop(UnixStream::connect(path(name)));
                let _ = std::fs::remove_file(path(name));
            }
            stays
        });
        for (name, uid) in wanted {
            if sockets.contains_key(&name) {
                continue;
            }
            let listener = listen(&path(&name), uid).map_err(|e| format!("socket of {name}: {e}"))?;
            let closed = Arc::new(AtomicBool::default());
            sockets.insert(name.clone(), Socket { uid, closed: closed.clone() });
            let daemon = self.clone();
            std::thread::spawn(move || daemon.accept(&listener, &Requester::local(uid, name), &closed));
        }
        Ok(())
    }

    fn accept(self: &Arc<Self>, listener: &UnixListener, who: &Requester, closed: &AtomicBool) {
        let open = Arc::new(AtomicUsize::new(0));
        for stream in listener.incoming().flatten() {
            if closed.load(Ordering::SeqCst) {
                return;
            }
            // The socket is only readable by that user, and the kernel must say the same.
            let same_user = rustix::net::sockopt::socket_peercred(&stream).is_ok_and(|c| Some(c.uid.as_raw()) == who.uid);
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

    fn serve(self: &Arc<Self>, stream: UnixStream, who: &Requester) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let Ok(writer) = stream.try_clone() else { return };
        let cli = Arc::new(Out::Cli(Mutex::new(Some(writer))));
        let mut asked = Asked::default();
        let result = self.handle(&stream, &cli, who, &mut asked);
        cli.send(&self.ended(who, asked, result));
        let _ = stream.shutdown(Shutdown::Both);
    }

    /// The last thing that whoever asked hears.
    pub fn ended(&self, who: &Requester, mut asked: Asked, result: Result<i32, Stop>) -> CliEvent {
        match result {
            Ok(exit) => CliEvent::Done { exit },
            Err((exit, why)) => {
                asked.set("exit", exit);
                asked.set("why", why.as_str());
                audit("refused", &self.config.host, who, asked.0.into());
                CliEvent::Refused { exit, why }
            }
        }
    }

    /// Follows the changes that root makes in the policy or in `requesters.yaml`, by hand or with `nedry policy set`, and ends
    /// a change that could not be written whole.
    fn follow_requesters(self: &Arc<Self>) {
        let mut last = String::new();
        loop {
            std::thread::sleep(Duration::from_secs(2));
            let half_done = config::lock_shared(&self.dir).and_then(|_lock| config::policy_texts(&self.dir)).is_err();
            let ended = if half_done {
                let _writing = self.rules.write().unwrap_or_else(PoisonError::into_inner);
                config::lock_keys(&self.dir).and_then(|_lock| config::finish_policy(&self.dir))
            } else {
                Ok(())
            };
            let done = ended.and_then(|()| {
                let _reading = self.rules.read().unwrap_or_else(PoisonError::into_inner);
                config::lock_shared(&self.dir)
                    .and_then(|_lock| config::requesters(&self.dir).and_then(|wanted| self.open_sockets(wanted)))
            });
            // The same error is written once. Until it is good again, `policy_for` refuses everybody.
            let error = done.err().unwrap_or_default();
            if error != last && !error.is_empty() {
                eprintln!("nedryd: {error}");
            }
            last = error;
        }
    }

    /// Nothing if it is locked. The policy, if that account is still the one of that requester: a request may have been waiting since before a change.
    pub fn policy_for(&self, who: &Requester) -> Result<Policy, String> {
        let _reading = self.rules.read().unwrap_or_else(PoisonError::into_inner);
        let _lock = config::lock_shared(&self.dir)?;
        // The lock of `bot` is also for a `bot` of another host.
        config::not_locked(&self.dir, Some(&who.name))?;
        config::not_locked(&self.dir, Some(&who.label()))?;
        // One of another host has no account here, and only the rules for that host.
        // Its list still has to be valid as a whole: with two of them, this host refuses everything.
        let requesters = config::requesters(&self.dir)?;
        if who.from.is_none() && requesters.get(&who.name).copied() != who.uid {
            return Err("this account is not that requester any more".into());
        }
        config::policy(&self.dir)
    }

    fn handle(self: &Arc<Self>, stream: &UnixStream, cli: &Arc<Out>, who: &Requester, asked: &mut Asked) -> Result<i32, Stop> {
        let refuse = |why: String| (EXIT_REFUSED, why);
        let mut from = BufReader::new(stream);
        let line = nedry_http::read_line(&mut from, MAX_MESSAGE_BYTES).map_err(|e| refuse(e.to_string()))?;
        if let Ok(read) = serde_json::from_str::<AskRead>(&line) {
            asked.set("kind", "read");
            asked.set("repo", read.git_read.to_string());
            return self.read(stream, cli, who, &read);
        }
        if let Ok(push) = serde_json::from_str(&line) {
            // With what may have come already of the pack.
            return self.push(&mut from, cli, who, push, asked);
        }
        if let Ok(ask) = serde_json::from_str(&line) {
            return self.access(cli, who, ask, asked);
        }
        if let Ok(ask) = serde_json::from_str::<AskReport>(&line) {
            cli.send(&CliEvent::Report { report: Box::new(self.report(Some(who), ask.hosts)) });
            return Ok(0);
        }
        let ask: Ask = serde_json::from_str(&line).map_err(|e| refuse(format!("request not understood: {e}")))?;
        asked.command(&ask);
        if ask.on.is_some() {
            return self.ask_another(stream, cli, who, ask, asked);
        }
        self.process(ask, cli, who, asked)
    }

    /// From a request to its exit code, wherever it comes from.
    pub fn process(&self, ask: Ask, cli: &Arc<Out>, who: &Requester, asked: &mut Asked) -> Result<i32, Stop> {
        let refuse = |why: String| (EXIT_REFUSED, why);
        // Policy first: what it does not allow never reaches the hub or the phone.
        let policy = self.policy_for(who).map_err(refuse)?;
        let run_as = ask.run_as.clone().unwrap_or_else(|| "root".into());
        let no = || refuse(format!("the policy does not allow it as {}", run_as.escape_debug()));
        // Whoever has no rule at all does not learn which programs are here. An update is what every rule covers.
        if policy.decide(who, &run_as, Wish::Update) == Decision::Refused {
            return Err(no());
        }
        let user = config::account(&run_as).map_err(refuse)?;
        let ask = check(ask).map_err(refuse)?;
        let wish = Wish::of(&ask.steps, ask.files.len(), &ask.env);
        let Decision::Required { rule, approvers, seconds, .. } = policy.decide(who, &run_as, wish) else { return Err(no()) };
        // An older hub would close it before.
        let seconds = if self.hub.link().protocol < PROTOCOL_LONG { seconds.min(REQUEST_SECONDS) } else { seconds };
        let groups = std::fs::read_to_string("/etc/group").map_err(|e| refuse(e.to_string()))?;
        ask.steps.iter().try_for_each(|s| can_enter(&user, &groups, &s.cwd)).map_err(refuse)?;
        if let Some(why) = ask.steps.iter().find_map(refused_program) {
            return Err(refuse(why));
        }
        let credentials = self.credentials(&approvers).map_err(refuse)?;
        let limits = self.config.limits;
        let slot = self.limiter.begin(&who.label(), &limits, Instant::now()).map_err(refuse)?;
        // An agent with the same name here is probably the same one.
        let uid = who.uid.or_else(|| config::requesters(&self.dir).ok()?.get(&who.name).copied());
        let flags = flags(&ask, uid);
        let facts =
            HostFacts { host: self.config.host.clone(), requester: who.clone(), run_as, rule, flags, now: now(), seconds };
        let pending = build(ask, facts).map_err(refuse)?;
        let id = pending.request().id.clone();
        asked.whole(pending.request());
        let event = self.event(&id, &code(pending.bytes()), pending.request().expires_at);
        let tell = |kind| self.tell(&event, kind);

        // The second view exists while the request waits, and is gone as soon as it is answered.
        let shown = self.view.show(&pending, &event.code);
        let expires_at = pending.request().expires_at;
        let question = Question { id: &id, kind: Kind::Run, bytes: pending.bytes(), expires_at, event: &event };
        let answer = self.wait_answer(cli, &question, &credentials, asked);
        self.hub.forget(&id);
        drop(shown);
        let authorized = answer.and_then(|a| self.decide(pending, a, who));
        drop(slot);
        let (job, return_output) = match authorized {
            Ok(both) => both,
            Err(stop) => {
                let (state, kind) = state_of(&stop);
                tell(kind);
                self.hub.report(&id, state, None);
                return Err(stop);
            }
        };

        // Written before the command starts.
        audit(
            "run",
            &self.config.host,
            who,
            serde_json::json!({ "id": id, "by": job.by(), "as": job.request().run_as, "steps": job.request().steps }),
        );
        cli.send(&CliEvent::Started);
        if let (Out::Far(outbox), false) = (cli.as_ref(), return_output) {
            outbox.without_output();
        }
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

    /// How this host is. For a requester only what is its own; `None` is root, which sees all.
    fn report(&self, who: Option<&Requester>, hosts: bool) -> Report {
        let reading = self.rules.read().unwrap_or_else(PoisonError::into_inner);
        let mut report = Report {
            host: self.config.host.clone(),
            version: env!("CARGO_PKG_VERSION").into(),
            hub: self.hub.link(),
            undelivered: if who.is_none() { self.far.undelivered() } else { 0 },
            requester: who.cloned(),
            github: self.config.github.is_some(),
            ..Report::default()
        };
        let rules = config::lock_shared(&self.dir).and_then(|_lock| {
            report.locked = config::not_locked(&self.dir, who.map(|w| w.name.as_str())).err();
            if let Some(who) = who
                && config::requesters(&self.dir)?.get(&who.name).copied() != who.uid
            {
                return Err("this account is not that requester any more".into());
            }
            config::policy(&self.dir)
        });
        let mut may_see = who.is_none();
        match (rules, who) {
            (Ok(policy), Some(who)) => {
                report.can = policy.permissions(&who.name);
                may_see = policy.may_update(&who.name);
            }
            (Ok(_), None) => {}
            (Err(e), _) => report.policy_error = Some(e),
        }
        for (bytes, kind) in self.hub.waiting() {
            let mut mine = who.is_none();
            let mut one = |requester: Option<Requester>, code: String, expires_at| {
                mine |= requester.is_some() && requester.as_ref() == who;
                WaitingReport { requester: requester.map(|r| r.label()), code, expires_at }
            };
            let one = match kind {
                Kind::Policy => {
                    serde_json::from_slice::<PolicyChange>(&bytes).map(|c| one(None, policy_code(&bytes), c.expires_at))
                }
                Kind::Push => {
                    serde_json::from_slice::<Push>(&bytes).map(|p| one(Some(p.requester), push_code(&bytes), p.expires_at))
                }
                Kind::Access => {
                    serde_json::from_slice::<Access>(&bytes).map(|a| one(Some(a.requester), access_code(&bytes), a.expires_at))
                }
                Kind::Run => {
                    serde_json::from_slice::<Request>(&bytes).map(|r| one(Some(r.requester), code(&bytes), r.expires_at))
                }
            };
            report.waiting.extend(one.ok().filter(|_| mine));
        }
        report.waiting.sort_by_key(|w| w.expires_at);
        if who.is_none() {
            report.policy_note = signed::folder_note(&self.dir, &self.config);
        }
        drop(reading);
        if hosts && may_see {
            report.hosts = self.hub.hosts();
        }
        report
    }

    /// The socket of root, that only answers how things are. One at a time.
    fn answer_root(&self, listener: &UnixListener) {
        for mut stream in listener.incoming().flatten() {
            let root = rustix::net::sockopt::socket_peercred(&stream).is_ok_and(|c| c.uid.is_root());
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let asked = nedry_http::read_line(&mut BufReader::new(&stream), MAX_MESSAGE_BYTES);
            let asked = asked.ok().and_then(|line| serde_json::from_str::<AskReport>(&line).ok());
            let Some(asked) = asked.filter(|_| root) else { continue };
            if let Ok(mut line) = serde_json::to_vec(&CliEvent::Report { report: Box::new(self.report(None, asked.hosts)) }) {
                line.push(b'\n');
                let _ = stream.write_all(&line);
            }
        }
    }

    /// Reads a repository for a requester. Nobody is asked, so the policy and the lock are all there is, and the key can
    /// only read.
    fn read(&self, stream: &UnixStream, cli: &Arc<Out>, who: &Requester, ask: &AskRead) -> Result<i32, Stop> {
        let refuse = |why: String| (EXIT_REFUSED, why);
        let repo = &ask.git_read;
        let github = self.config.github().map_err(|e| (EXIT_UNAVAILABLE, e))?;
        let allowed = self.policy_for(who).map_err(refuse)?.read(&who.name, repo);
        let allowed = allowed.ok_or_else(|| refuse(format!("the policy does not let {} read {repo}", who.name)))?;
        if self.config.runner != Runner::Systemd {
            return Err((EXIT_UNAVAILABLE, "reading repositories needs a host with systemd".into()));
        }
        let key = keys::read_key(&self.dir, &who.name, repo);
        if !key.is_file() {
            return Err((EXIT_UNAVAILABLE, format!("there is no key for it yet: sudo nedry key add {} {repo}", who.name)));
        }
        let _slot = Reading::begin(&self.reading, &who.name, MAX_READS)
            .ok_or_else(|| refuse(format!("{} is already reading {MAX_READS} repositories: wait for one to end", who.name)))?;
        let id = nedry_core::random_id().ok_or_else(|| (EXIT_UNAVAILABLE, "no randomness available".to_owned()))?;
        let detail = |exit: Option<i32>| serde_json::json!({ "id": id, "by": format!("never:{}", allowed.rule()), "repo": repo, "exit": exit });
        audit("read", &self.config.host, who, detail(None));
        let from = stream.try_clone().map_err(|e| (EXIT_UNAVAILABLE, e.to_string()))?;
        // Git may think for a while before it asks for more, or write slowly to the disk.
        let _ = stream.set_read_timeout(None);
        let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));
        cli.send(&CliEvent::Started);
        let how = runner::GitRead { id: &id, key: &key, github, v2: ask.v2 };
        let limit = Duration::from_secs(self.config.limits.command_seconds);
        let exit = runner::read(&allowed, &how, limit, from, |err, bytes| {
            cli.send(&CliEvent::Output { err, data: b64(bytes) });
        });
        audit("read done", &self.config.host, who, detail(Some(exit)));
        Ok(exit)
    }

    /// The passkeys of those approvers here.
    pub fn credentials(&self, approvers: &[String]) -> Result<Vec<String>, String> {
        let pinned = config::approvers(&self.dir)?;
        let found: Vec<_> = pinned.into_iter().filter(|k| approvers.contains(&k.approver)).map(|k| k.credential_id).collect();
        if found.is_empty() { Err("no approver has a passkey on this host yet".into()) } else { Ok(found) }
    }

    pub fn event(&self, id: &str, code: &str, expires_at: u64) -> Event {
        Event {
            v: 1,
            kind: EventKind::Pending,
            id: id.to_owned(),
            host: self.config.host.clone(),
            code: code.to_owned(),
            expires_at,
            approve_url: format!("{}/r/{id}", self.config.origin),
            only: None,
        }
    }

    pub fn tell(&self, event: &Event, kind: EventKind) {
        self.notifier.send(Event { kind, ..event.clone() }, |_| {});
    }

    pub fn wait_answer(
        &self,
        cli: &Arc<Out>,
        question: &Question,
        credentials: &[String],
        asked: &mut Asked,
    ) -> Result<Answer, Stop> {
        let Question { id, kind, bytes, expires_at, event } = question;
        let (tx, rx) = channel();
        self.hub
            .publish(*kind, id, bytes, credentials, tx.clone())
            .map_err(|e| (EXIT_UNAVAILABLE, format!("hub not available: {e}")))?;
        // From here on, somebody can see it.
        asked.set("id", *id);
        cli.send(&CliEvent::Pending { id: (*id).to_owned(), code: event.code.clone(), url: event.approve_url.clone() });
        let to = cli.clone();
        self.notifier.send((*event).clone(), move |r| to.send(&CliEvent::Notified { channel: r.channel, ok: r.ok }));

        cli.when_gone(tx);
        let left = Duration::from_secs(expires_at.saturating_sub(now()));
        rx.recv_timeout(left).map_err(|e| match e {
            RecvTimeoutError::Timeout => (EXIT_EXPIRED, "nobody answered in time".to_owned()),
            RecvTimeoutError::Disconnected => (EXIT_UNAVAILABLE, "the hub link stopped".to_owned()),
        })
    }

    /// Checks the answer against the files in force now, not those of when it was asked. Also says if the output may go
    /// back to another host.
    fn decide(&self, pending: PendingRequest, answer: Answer, who: &Requester) -> Result<(AuthorizedRequest, bool), Stop> {
        let assertion = self.assertion(answer, who)?;
        let unavailable = |e| (EXIT_UNAVAILABLE, e);
        let asked = pending.request();
        let wish = Wish::of(&asked.steps, asked.files.len(), &asked.env);
        let Decision::Required { rule, approvers, return_output, .. } =
            self.policy_for(who).map_err(unavailable)?.decide(who, &asked.run_as, wish)
        else {
            return Err((EXIT_REFUSED, "the policy does not allow it any more".into()));
        };
        if rule != pending.request().rule {
            return Err((EXIT_REFUSED, "the policy changed while waiting".into()));
        }
        let pinned = config::approvers(&self.dir).map_err(unavailable)?;
        let site = Site { origin: &self.config.origin, rp_id: &self.config.hub_name };
        let id = pending.request().id.clone();
        let done = authorize(pending, &assertion, &site, &pinned, &approvers, now());
        self.checked(done, &id, who).map(|job| (job, return_output))
    }

    /// The signature, or why there is none.
    pub fn assertion(&self, answer: Answer, who: &Requester) -> Result<Assertion, Stop> {
        match answer {
            Answer::Assertion(a) => Ok(*a),
            Answer::Cancelled => Err((EXIT_DENIED, CANCELLED.into())),
            Answer::Denied => {
                self.limiter.denied(&who.label(), &self.config.limits, Instant::now());
                Err((EXIT_DENIED, "denied".into()))
            }
        }
    }

    /// What the check of a signature said.
    pub fn checked<T>(&self, done: Result<T, Reject>, id: &str, who: &Requester) -> Result<T, Stop> {
        match done {
            Ok(job) => {
                self.limiter.approved(&who.label());
                Ok(job)
            }
            Err(reject) => {
                let detail = serde_json::json!({ "id": id, "why": format!("{reject:?}") });
                audit("ALERT bad approval", &self.config.host, who, detail);
                Err((EXIT_UNAVAILABLE, BAD_APPROVAL.into()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use nedry_core::Step;

    use super::*;

    #[test]
    fn a_refused_command_has_a_limit_in_the_log() {
        let long = "x".repeat(100_000);
        let step = Step { argv: vec![long.clone(); 5], cwd: long.clone() };
        let ask =
            Ask { steps: vec![step; 9], run_as: Some(long.clone()), on: Some(long.clone()), reason: long, ..Ask::default() };
        let mut asked = Asked::default();
        asked.command(&ask);
        assert_eq!(asked.0.get("more_steps"), Some(&8.into()));
        assert!(serde_json::to_string(&asked.0).unwrap().len() < 1000);
        // Without any step, which is refused later.
        asked.command(&Ask::default());
        assert_eq!((asked.0.get("as"), asked.0.get("command")), (Some(&"root".into()), Some(&"".into())));
    }
}
