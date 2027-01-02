//! Link with the hub: one connection that sends, and one stream that receives. Both stay open.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Error, ErrorKind, Result};
use std::path::Path;
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use nedry_core::{
    ActivePolicy, Assertion, CREDENTIALS_HEADER, HostReport, HubMessage, HubReport, KeeperState, MAX_SEEN, Order,
    PROTOCOL_HEADER, PROTOCOL_LONG, PolicyRefused, SealedQuestion, Speaks,
};
use nedry_http::{Client, Connection, Head};

use crate::approver::Trusted;
use crate::daemon::Daemon;
use crate::limiter::lock;
use crate::signed::{self, Proposal};

/// The hub sends an empty line every 10 s, so a longer silence means a dead connection.
const SILENCE: Duration = Duration::from_secs(25);
const MAX_ANSWER: usize = 64 * 1024;
/// Longer than what the hub waits for the keeper.
const KEEPER: Duration = Duration::from_secs(330);
const REQUESTS: &str = "/api/v1/requests";
const PUSHES: &str = "/api/v1/pushes";
const ACCESSES: &str = "/api/v1/accesses";
const PULLS: &str = "/api/v1/pulls";

/// What a person is asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Run,
    Policy,
    Push,
    Access,
    Pull,
}

pub enum Answer {
    Assertion(Box<Assertion>),
    Denied,
    /// The CLI left: nobody waits for the result any more.
    Cancelled,
}

#[derive(Clone)]
struct Waiting {
    kind: Kind,
    /// Where it is published.
    path: String,
    bytes: Vec<u8>,
    credentials: String,
    answer: Sender<Answer>,
}

/// How long a report waits for a hub that is away.
const KEEP_REPORT: Duration = Duration::from_secs(3600);

type Slot = Mutex<Option<Connection>>;

enum Report {
    State { id: String, state: &'static str, exit: Option<i32> },
    PolicyRefused(PolicyRefused),
}

/// The passkeys that the hub knows of this host, to say them again only when they change.
#[derive(Default)]
struct Told {
    passkeys: Option<Vec<String>>,
}

#[derive(Clone)]
pub struct Hub {
    client: Client,
    /// Name of this host, and its code for the first time.
    host: String,
    code: String,
    sending: Arc<Slot>,
    /// The policy that the hub knows. Locked while it is read and sent, so an older one never arrives after a newer one.
    policy: Arc<Mutex<Option<ActivePolicy>>>,
    /// Since when the policy is not the one of its folder.
    differs: Arc<Mutex<Option<SystemTime>>>,
    waiting: Arc<Mutex<BTreeMap<String, Waiting>>>,
    reports: Sender<Report>,
    /// How the link is, for `nedry status`.
    link: Arc<Mutex<HubReport>>,
}

/// What the hub answers about the keeper, if this host can use it, or why not.
pub fn keeper_says(status: u16, body: &[u8]) -> std::result::Result<KeeperState, String> {
    if status != 200 {
        return Err("the hub does not have the GitHub module on".into());
    }
    let state: KeeperState = serde_json::from_slice(body).map_err(|_| "the hub did not say how the keeper is")?;
    match state {
        KeeperState { error: Some(why), .. } => Err(format!("the keeper does not work: {why}")),
        KeeperState { host: false, .. } => {
            Err("the keeper does not know this host yet. The admin has to give it what `sudo nedry keeper trust` prints".into())
        }
        KeeperState { app: false, .. } => Err("the keeper has no GitHub App yet: create it in the settings of the hub".into()),
        good => Ok(good),
    }
}

impl Hub {
    pub fn new(client: Client, host: String, code: String) -> Self {
        let (reports, queue) = channel::<Report>();
        let hub = Hub {
            client,
            host,
            code,
            sending: Arc::default(),
            policy: Arc::default(),
            differs: Arc::default(),
            waiting: Arc::default(),
            reports,
            link: Arc::default(),
        };
        let sender = hub.client.clone();
        // Reports have their own connection and order, so no command waits for them.
        std::thread::spawn(move || {
            let slot = Slot::default();
            for report in queue {
                let keep = matches!(report, Report::State { .. });
                let (path, body) = match report {
                    Report::State { id, state, exit } => {
                        (format!("/api/v1/requests/{id}/result"), serde_json::json!({ "state": state, "exit": exit }))
                    }
                    Report::PolicyRefused(why) => ("/api/v1/policies/refused".into(), serde_json::json!(why)),
                };
                let (body, since, mut wait) = (body.to_string(), Instant::now(), Duration::from_millis(500));
                // The command may be the one that updates the hub, so its end is told again until the hub is back.
                while !matches!(post(&sender, &slot, &path, &[], body.as_bytes()), Ok(status) if status < 500)
                    && keep
                    && since.elapsed() < KEEP_REPORT
                {
                    std::thread::sleep(wait);
                    wait = wait.saturating_mul(2).min(Duration::from_secs(10));
                }
            }
        });
        hub
    }

    /// Publishes a request. The answer, if any, arrives through `answer`. `credentials` are the ids of the passkeys
    /// that may approve it, so that the phone offers the right one.
    pub fn publish(&self, kind: Kind, id: &str, bytes: &[u8], credentials: &[String], answer: Sender<Answer>) -> Result<()> {
        let path = match kind {
            Kind::Push => PUSHES,
            Kind::Access => ACCESSES,
            Kind::Pull => PULLS,
            Kind::Run | Kind::Policy => REQUESTS,
        };
        self.publish_at(kind, path.into(), id, bytes, credentials, answer)
    }

    /// The same for a new policy. `proposal` is the one that the phone waits for.
    pub fn publish_policy(
        &self,
        id: &str,
        proposal: &str,
        bytes: &[u8],
        credentials: &[String],
        answer: Sender<Answer>,
    ) -> Result<()> {
        // It comes from the hub, and goes into the first line of a request.
        let plain = proposal.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        let proposal = if plain { proposal } else { "" };
        self.publish_at(Kind::Policy, format!("/api/v1/policies?proposal={proposal}"), id, bytes, credentials, answer)
    }

    pub fn refuse_policy(&self, why: PolicyRefused) {
        let _ = self.reports.send(Report::PolicyRefused(why));
    }

    fn publish_at(
        &self,
        kind: Kind,
        path: String,
        id: &str,
        bytes: &[u8],
        credentials: &[String],
        answer: Sender<Answer>,
    ) -> Result<()> {
        let waiting = Waiting { kind, path, bytes: bytes.to_vec(), credentials: credentials.join(","), answer };
        lock(&self.waiting).insert(id.to_owned(), waiting.clone());
        self.send_request(&waiting)
    }

    pub fn link(&self) -> HubReport {
        lock(&self.link).clone()
    }

    /// What waits for an answer: the bytes of each one, and what it is.
    pub fn waiting(&self) -> Vec<(Vec<u8>, Kind)> {
        lock(&self.waiting).values().map(|w| (w.bytes.clone(), w.kind)).collect()
    }

    fn send_request(&self, w: &Waiting) -> Result<()> {
        // Its answer would never arrive.
        if let Some(why) = lock(&self.link).mismatch.clone() {
            return Err(Error::other(why));
        }
        match post(&self.client, &self.sending, &w.path, &[(CREDENTIALS_HEADER, &w.credentials)], &w.bytes)? {
            200 => Ok(()),
            404 if matches!(w.kind, Kind::Push | Kind::Access | Kind::Pull) => {
                Err(Error::other("it is older than this host and does not know this kind of request: update it"))
            }
            status => Err(Error::other(format!("the hub answered {status}"))),
        }
    }

    pub fn forget(&self, id: &str) {
        lock(&self.waiting).remove(id);
    }

    /// Tells the hub what is happening. Only for display, so nobody waits for it.
    pub fn report(&self, id: &str, state: &'static str, exit: Option<i32>) {
        let _ = self.reports.send(Report::State { id: id.to_owned(), state, exit });
    }

    /// Receives answers for ever, and the signed orders about the passkeys of this host.
    pub fn listen(&self, trusted: &Trusted, daemon: &Arc<Daemon>) {
        let mut wait = Duration::from_millis(100);
        let mut told = false;
        // The same error is written once, or a hub that is down for a day would fill the log.
        let mut last = String::new();
        let mut started = true;
        loop {
            let done = self.listen_once(&mut started, trusted, daemon);
            lock(&self.link).connected = false;
            match done {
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

    /// Which passkeys this host trusts and what policy it has, when it changes: also from the terminal. What the hub did
    /// not take is said again with the next heartbeat, and it is not an error: a hub that is older does not know it.
    fn tell(&self, trusted: &Trusted, daemon: &Daemon, told: &mut Told) -> Result<()> {
        let passkeys = trusted.ids().ok();
        if passkeys.is_some() && told.passkeys != passkeys && self.takes("/api/v1/passkeys/held", &passkeys)? {
            told.passkeys = passkeys;
        }
        self.tell_policy(daemon).map(drop)
    }

    /// Through the connection that is always open.
    pub fn post_now(&self, path: &str, body: &[u8]) -> Result<u16> {
        post(&self.client, &self.sending, path, &[], body)
    }

    /// Through one of whoever calls.
    pub fn post_on(&self, slot: &mut Option<Connection>, path: &str, body: &[u8]) -> Result<u16> {
        self.client.send_reusing(slot, Duration::from_secs(10), "POST", path, &[], body, MAX_ANSWER).map(|a| a.status)
    }

    pub fn get_now(&self, path: &str) -> Result<(u16, Vec<u8>)> {
        let mut slot = lock(&self.sending);
        // Room for what the hub adds.
        let max = nedry_core::MAX_MESSAGE_BYTES.saturating_add(1024);
        self.client.send_reusing(&mut slot, Duration::from_secs(10), "GET", path, &[], b"", max).map(|a| (a.status, a.body))
    }

    /// Whether the keeper can do something for this host. Asked before anybody has to approve it.
    pub fn keeper_ready(&self) -> std::result::Result<KeeperState, String> {
        let (status, body) = self.get_now("/api/v1/keeper").map_err(|e| format!("the hub cannot be reached: {e}"))?;
        keeper_says(status, &body)
    }

    /// Gives the keeper something that was approved, and waits until it is done. What it says, which may be nothing.
    pub fn order(&self, order: &Order, pack: Option<(&File, u64)>) -> std::result::Result<String, String> {
        let text = serde_json::to_vec(order).map_err(|e| e.to_string())?;
        let size = u32::try_from(text.len()).map_err(|_| "the order is too long")?;
        let start = [&size.to_be_bytes()[..], &text].concat();
        let mut conn = self.client.connect(KEEPER).map_err(|e| format!("the hub cannot be reached: {e}"))?;
        let answer = match pack {
            Some(pack) => self.client.send_long(&mut conn, "/api/v1/keeper", &start, pack, MAX_ANSWER),
            None => self.client.send(&mut conn, "POST", "/api/v1/keeper", &start, MAX_ANSWER),
        };
        let answer = answer.map_err(|e| format!("the hub did not answer, so look at GitHub to see if it was done: {e}"))?;
        let said: serde_json::Value = serde_json::from_slice(&answer.body).unwrap_or_default();
        let text = |field: &str| said.get(field).and_then(|v| v.as_str()).map(str::to_owned);
        match answer.status {
            200 => Ok(text("said").unwrap_or_default()),
            status => Err(text("why").unwrap_or_else(|| format!("the hub did not take it to the keeper ({status})"))),
        }
    }

    /// Asks the keeper something that only reads. The answer is JSON, and the hub could read it too.
    pub fn see(&self, question: &SealedQuestion) -> std::result::Result<Vec<u8>, String> {
        let text = serde_json::to_vec(question).map_err(|e| e.to_string())?;
        let mut conn = self.client.connect(KEEPER).map_err(|e| format!("the hub cannot be reached: {e}"))?;
        let answer = self.client.send(&mut conn, "POST", "/api/v1/keeper/see", &text, MAX_SEEN.saturating_add(1024));
        let answer = answer.map_err(|e| format!("the hub did not answer: {e}"))?;
        match answer.status {
            200 => Ok(answer.body),
            404 => Err("the hub cannot do that: it is older than this host, or has the GitHub module off".into()),
            status => {
                let said: serde_json::Value = serde_json::from_slice(&answer.body).unwrap_or_default();
                let why = said.get("why").and_then(|v| v.as_str()).map(str::to_owned);
                Err(why.unwrap_or_else(|| format!("the hub did not take it to the keeper ({status})")))
            }
        }
    }

    /// The hosts that the hub has. Nothing if it does not say it, as an older one.
    pub fn hosts(&self) -> Option<Vec<HostReport>> {
        let (status, body) = self.get_now("/api/v1/hosts").ok()?;
        (status == 200).then(|| serde_json::from_slice(&body).ok()).flatten()
    }

    /// Reads the lines of a stream until `each` has an end or the connection is lost. The status, and that end.
    pub fn follow<T>(&self, path: &str, mut each: impl FnMut(&str) -> Option<T>) -> Result<(u16, Option<T>)> {
        let (head, mut stream) = self.client.open_stream(self.client.connect(SILENCE)?, path)?;
        while head.status == 200
            && let Ok(line) = stream.read_line()
        {
            if let Some(end) = each(&line) {
                return Ok((200, Some(end)));
            }
        }
        Ok((head.status, None))
    }

    fn takes(&self, path: &str, what: &impl serde::Serialize) -> Result<bool> {
        let body = serde_json::to_vec(what).map_err(Error::other)?;
        Ok(post(&self.client, &self.sending, path, &[], &body)? == 200)
    }

    /// Adds to the policy the one of its folder, if they have been different for long enough to tell the phone. An older hub
    /// does not know it.
    fn compare(&self, daemon: &Daemon, policy: &mut ActivePolicy) {
        // Written when they stopped being the same. It outlives nedryd, or each start would hide it from the phone and tell
        // it again. After a restart of the machine, it waits again.
        let mark = Path::new(&daemon.config.run_dir).join("policy-differs");
        let Some((_, other)) = signed::folder(&daemon.dir, &daemon.config) else {
            *lock(&self.differs) = None;
            let _ = std::fs::remove_file(&mark);
            return;
        };
        let written = std::fs::metadata(&mark).and_then(|m| m.modified());
        let since = *lock(&self.differs).get_or_insert_with(|| written.as_ref().map_or_else(|_| SystemTime::now(), |at| *at));
        // Again each time, if the disk was full. One with another time would be worse than none.
        if written.is_err()
            && let Err(e) = std::fs::File::create(&mark).and_then(|file| file.set_modified(since))
        {
            let _ = std::fs::remove_file(&mark);
            eprintln!("nedryd: {}: {e}", mark.display());
        }
        let after = daemon.config.policy_folder.as_ref().map_or(0, |f| f.after_minutes);
        let long = Duration::from_secs(after.saturating_mul(60));
        if since.elapsed().unwrap_or_default() >= long && lock(&self.link).protocol >= PROTOCOL_LONG {
            (policy.differs, policy.folder) = (true, other);
        }
    }

    /// Whether the hub knows the policy of now.
    pub fn tell_policy(&self, daemon: &Daemon) -> Result<bool> {
        let mut told = lock(&self.policy);
        let mut policy = signed::active(&daemon.dir, daemon.config.policy);
        if let Some(policy) = &mut policy {
            self.compare(daemon, policy);
        }
        if policy.is_some() && *told != policy {
            if !self.takes("/api/v1/policies/active", &policy)? {
                return Ok(false);
            }
            *told = policy;
        }
        Ok(true)
    }

    /// Whether the stream is open, and this host and the hub speak the same.
    fn understand(&self, head: &Head) -> Result<()> {
        if head.status == 401 {
            return Err(Error::new(ErrorKind::PermissionDenied, "the hub does not know this host"));
        }
        let hub = Speaks::read(head.header(PROTOCOL_HEADER));
        let mismatch = hub.mismatch("the hub", "this host");
        let version = hub.version().to_owned();
        let connected = head.status == 200 && mismatch.is_none();
        *lock(&self.link) = HubReport { connected, version, protocol: hub.protocol, mismatch: mismatch.clone() };
        match (mismatch, head.status) {
            (Some(why), _) => Err(Error::other(why)),
            (None, 200) => Ok(()),
            (None, status) => Err(Error::other(format!("the hub answered {status}"))),
        }
    }

    /// `Ok` if the stream worked for a while and then ended.
    /// `started` is true until the hub knows that this process is new, and that what it had before is over.
    fn listen_once(&self, started: &mut bool, trusted: &Trusted, daemon: &Arc<Daemon>) -> Result<()> {
        let path = if *started { "/api/v1/stream?started=true" } else { "/api/v1/stream" };
        let (head, mut stream) = self.client.open_stream(self.client.connect(SILENCE)?, path)?;
        self.understand(&head)?;
        *started = false;
        // The hub keeps requests in memory: after a restart it needs them again.
        let pending: Vec<_> = lock(&self.waiting).values().cloned().collect();
        for waiting in pending {
            self.send_request(&waiting)?;
        }
        let mut told = Told::default();
        *lock(&self.policy) = None;
        self.tell(trusted, daemon, &mut told)?;
        while let Ok(line) = stream.read_line() {
            if line.is_empty() {
                self.tell(trusted, daemon, &mut told)?;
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
                    self.tell(trusted, daemon, &mut told)?;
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
                    self.tell(trusted, daemon, &mut told)?;
                    continue;
                }
                Ok(HubMessage::Propose { id, policy, requesters }) => {
                    daemon.propose(Proposal { id, policy, requesters });
                    continue;
                }
                Ok(HubMessage::Ask { id }) => {
                    daemon.far_asked(id);
                    continue;
                }
                Ok(HubMessage::HangUp { id }) => {
                    daemon.far_hung_up(&id);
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
