//! The hub: shows requests and relays answers. It holds no key that can approve anything.

mod archive;
mod asks;
mod certificate;
mod github;
mod held;
mod history;
mod hosts;
mod identity;
mod list;
mod page;
mod pairings;
mod passkeys;
mod policies;
mod push;
mod removals;
mod tailscale;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nedry_core::{Access, Assertion, CREDENTIALS_HEADER, HubMessage, MAX_MESSAGE_BYTES, PullWrite, Push, Request, b64};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::{ReceiverStream, WatchStream};

const MAX_REQUESTS: usize = 1000;
const HEARTBEAT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    certificate: certificate::Source,
    /// How often to look for a renewed certificate.
    #[serde(default = "an_hour")]
    certificate_check_seconds: u64,
    /// Hosts that need no acceptance: name, and SHA-256 (hex) of the token.
    #[serde(default)]
    hosts: BTreeMap<String, String>,
    /// Folder of the hub: accepted hosts, and the key and addresses for push.
    #[serde(default)]
    data: Option<PathBuf>,
    /// Who connects. Without it nobody can see the list, and request links work as always.
    #[serde(default)]
    identity: identity::Provider,
    /// Devices that may see the list and get push notifications.
    #[serde(default)]
    viewers: Vec<String>,
    #[serde(default)]
    push: Option<push::Config>,
    /// The module of GitHub, and where the part that writes runs. Without it, the hub has nothing about repositories.
    #[serde(default)]
    keeper: Option<github::Config>,
}

fn an_hour() -> u64 {
    3600
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Pending,
    /// An answer was sent to the host, which decides.
    Answered,
    Running,
    Denied,
    /// The program that asked left before there was an answer.
    Cancelled,
    Expired,
    Rejected,
    Succeeded,
    Failed,
    /// The host stopped in the middle, so nobody knows how it ended.
    Lost,
}

impl Phase {
    fn is_final(self) -> bool {
        !matches!(self, Phase::Pending | Phase::Answered | Phase::Running)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Status {
    phase: Phase,
    exit: Option<i32>,
}

struct Entry {
    host: String,
    bytes: Bytes,
    expires_at: u64,
    /// Ids of the passkeys that may answer. Public, and only to offer the right one.
    credentials: Vec<String>,
    /// For the list.
    summary: list::Summary,
    /// Pages follow it, so they see each change at once.
    status: watch::Sender<Status>,
}

impl Entry {
    fn new(host: String, bytes: Bytes, expires_at: u64, credentials: Vec<String>, summary: list::Summary) -> Self {
        let status = watch::Sender::new(Status { phase: Phase::Pending, exit: None });
        Entry { host, bytes, expires_at, credentials, summary, status }
    }
    fn phase(&self) -> Phase {
        self.status.borrow().phase
    }
}

struct Hub {
    page: page::Page,
    archive: archive::Archive,
    hosts: hosts::Hosts,
    passkeys: passkeys::Passkeys,
    removals: removals::Removals,
    held: held::Held,
    pairings: pairings::Pairings,
    history: history::History,
    policies: policies::Policies,
    asks: asks::Asks,
    requests: Mutex<BTreeMap<String, Entry>>,
    streams: Mutex<BTreeMap<String, mpsc::Sender<Bytes>>>,
    /// Changes each time that the list does.
    changes: watch::Sender<u64>,
    identity: identity::Provider,
    viewers: Vec<String>,
    push: Option<push::Push>,
    keeper: Option<Arc<github::Module>>,
}

type From = ConnectInfo<identity::Peer>;
type Shared = State<Arc<Hub>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Hub {
    /// Sends the list again to the open pages.
    fn refresh(&self) {
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
    }

    fn set(&self, id: &str, entry: &Entry, phase: Phase, exit: Option<i32>) {
        self.set_from(id, entry, phase, exit, None);
    }

    /// `from` is the push address of the page that did it, if it said so.
    fn set_from(&self, id: &str, entry: &Entry, phase: Phase, exit: Option<i32>, from: Option<String>) {
        let status = Status { phase, exit };
        let before = entry.status.send_replace(status);
        // Also while it runs: the command may be the one that updates this hub. One that waits is published again by its host.
        if phase != Phase::Pending && before != status {
            self.archive.keep(id, entry, status);
        }
        self.refresh();
        if let Some(push) = &self.push {
            match (before.phase, phase) {
                (Phase::Pending, Phase::Pending) => {}
                (Phase::Pending, _) => push.settled(from),
                // The answer was lost on its way to the host, so it waits again, and its notification is gone.
                (_, Phase::Pending) => push.wake(entry.expires_at),
                _ => {}
            }
        }
    }

    /// Hands an answer to the host. The request stays pending if the host is not connected.
    fn answer(&self, id: &str, message: &HubMessage, from: Option<String>) -> StatusCode {
        let mut requests = lock(&self.requests);
        let Some(entry) = requests.get_mut(id) else { return StatusCode::NOT_FOUND };
        if entry.phase() != Phase::Pending {
            return StatusCode::CONFLICT;
        }
        let Ok(mut line) = serde_json::to_vec(message) else { return StatusCode::BAD_REQUEST };
        line.push(b'\n');
        let sent = lock(&self.streams).get(&entry.host).is_some_and(|s| s.try_send(line.into()).is_ok());
        if !sent {
            return StatusCode::SERVICE_UNAVAILABLE;
        }
        self.set_from(id, entry, Phase::Answered, None, from);
        StatusCode::OK
    }
}

/// After its time plus this, a request without news is over: its host is gone. The host decides with its own clock.
const GRACE: u64 = 10;
/// No request lasts longer than this, whatever the host says.
const MAX_LIFE: u64 = nedry_core::MAX_REQUEST_SECONDS;
const HOUR: Duration = Duration::from_secs(3600);

impl Hub {
    fn close_in_time(self: &Arc<Self>, id: String, expires_at: u64) {
        let hub = Arc::clone(self);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let left = expires_at.saturating_sub(now).min(MAX_LIFE).saturating_add(GRACE);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(left)).await;
            // Another one may have taken its place.
            if let Some(entry) = lock(&hub.requests).get(&id).filter(|e| e.expires_at == expires_at) {
                match entry.phase() {
                    Phase::Pending => hub.set(&id, entry, Phase::Expired, None),
                    Phase::Answered => hub.set(&id, entry, Phase::Lost, None),
                    _ => {}
                }
            }
        });
    }

    /// What was running when this hub stopped. Its host says how it ended, however long it takes, unless that host is gone.
    fn close_old(self: &Arc<Self>) {
        let hub = Arc::clone(self);
        let mut old: Vec<String> =
            lock(&self.requests).iter().filter(|(_, e)| !e.phase().is_final()).map(|(id, _)| id.clone()).collect();
        tokio::spawn(async move {
            // The host says the end again until this hub has it. An older host does not, so a day is enough.
            for hour in 1..=24 {
                if old.is_empty() {
                    return;
                }
                tokio::time::sleep(HOUR).await;
                let requests = lock(&hub.requests);
                old.retain(|id| {
                    let Some(entry) = requests.get(id).filter(|e| matches!(e.phase(), Phase::Answered | Phase::Running)) else {
                        return false;
                    };
                    let connected = lock(&hub.streams).get(&entry.host).is_some_and(|s| !s.is_closed());
                    if !connected || hour == 24 {
                        hub.set(id, entry, Phase::Lost, None);
                    }
                    connected
                });
            }
        });
    }

    /// `nedryd` has just started, so what it had before is over. It publishes again what it has now.
    fn host_started(&self, host: &str) {
        for (id, entry) in lock(&self.requests).iter().filter(|(_, e)| e.host == host) {
            match entry.phase() {
                Phase::Pending => self.set(id, entry, Phase::Cancelled, None),
                Phase::Answered | Phase::Running => self.set(id, entry, Phase::Lost, None),
                _ => {}
            }
        }
    }
}

/// The passkeys that may answer, as the host says.
fn credentials(headers: &HeaderMap) -> Vec<String> {
    let list = headers.get(CREDENTIALS_HEADER).and_then(|v| v.to_str().ok()).unwrap_or_default();
    list.split(',').filter(|c| nedry_core::unb64(c).is_some_and(|b| !b.is_empty())).map(str::to_owned).collect()
}

async fn publish(State(hub): Shared, ConnectInfo(peer): From, headers: HeaderMap, bytes: Bytes) -> StatusCode {
    let host = match hub.host(&headers, peer).await {
        Ok((host, _)) => host,
        Err(status) => return status,
    };
    let Ok(request) = serde_json::from_slice::<Request>(&bytes) else { return StatusCode::BAD_REQUEST };
    if request.host != host {
        return StatusCode::FORBIDDEN;
    }
    let mut summary = list::Summary::new(&request, &bytes);
    summary.host_version = hub.version_before(&request);
    let entry = Entry::new(host, bytes, request.expires_at, credentials(&headers), summary);
    hub.keep(request.id, entry)
}

/// The same for a push.
async fn publish_push(State(hub): Shared, ConnectInfo(peer): From, headers: HeaderMap, bytes: Bytes) -> StatusCode {
    let host = match hub.host(&headers, peer).await {
        Ok((host, _)) => host,
        Err(status) => return status,
    };
    let Ok(push) = serde_json::from_slice::<Push>(&bytes) else { return StatusCode::BAD_REQUEST };
    if push.host != host {
        return StatusCode::FORBIDDEN;
    }
    let summary = list::Summary::of_push(&push, &bytes);
    let entry = Entry::new(host, bytes, push.expires_at, credentials(&headers), summary);
    hub.keep(push.id, entry)
}

/// The same for access to a repository.
async fn publish_access(State(hub): Shared, ConnectInfo(peer): From, headers: HeaderMap, bytes: Bytes) -> StatusCode {
    let host = match hub.host(&headers, peer).await {
        Ok((host, _)) => host,
        Err(status) => return status,
    };
    let Ok(access) = serde_json::from_slice::<Access>(&bytes) else { return StatusCode::BAD_REQUEST };
    if access.host != host {
        return StatusCode::FORBIDDEN;
    }
    let summary = list::Summary::of_access(&access, &bytes);
    let entry = Entry::new(host, bytes, access.expires_at, credentials(&headers), summary);
    hub.keep(access.id, entry)
}

/// The same for something written on a pull request.
async fn publish_pull(State(hub): Shared, ConnectInfo(peer): From, headers: HeaderMap, bytes: Bytes) -> StatusCode {
    let host = match hub.host(&headers, peer).await {
        Ok((host, _)) => host,
        Err(status) => return status,
    };
    let Ok(pull) = serde_json::from_slice::<PullWrite>(&bytes) else { return StatusCode::BAD_REQUEST };
    if pull.host != host {
        return StatusCode::FORBIDDEN;
    }
    let summary = list::Summary::of_pull(&pull, &bytes);
    let entry = Entry::new(host, bytes, pull.expires_at, credentials(&headers), summary);
    hub.keep(pull.id, entry)
}

/// Keeps an entry. A host only publishes again what it still has pending, so that makes it pending again.
impl Hub {
    fn keep(self: &Arc<Self>, id: String, entry: Entry) -> StatusCode {
        let expires_at = entry.expires_at;
        let status = self.store(id.clone(), entry);
        if status == StatusCode::OK {
            self.close_in_time(id, expires_at);
        }
        status
    }

    fn store(&self, id: String, new: Entry) -> StatusCode {
        let mut requests = lock(&self.requests);
        if let Some(old) = requests.get_mut(&id) {
            if old.host != new.host || old.bytes != new.bytes {
                return StatusCode::CONFLICT;
            }
            // One that comes from the disk does not have them.
            old.credentials = new.credentials;
            // Keeps the pages that are following it.
            self.set(&id, old, Phase::Pending, None);
            return StatusCode::OK;
        }
        if requests.len() >= MAX_REQUESTS {
            let oldest = requests.iter().min_by_key(|(_, e)| (!e.phase().is_final(), e.expires_at)).map(|(id, _)| id.clone());
            oldest.and_then(|id| requests.remove(&id));
        }
        let expires_at = new.expires_at;
        requests.insert(id, new);
        self.refresh();
        if let Some(push) = &self.push {
            push.wake(expires_at);
        }
        StatusCode::OK
    }
}

async fn ping(State(hub): Shared, ConnectInfo(peer): From, headers: HeaderMap) -> StatusCode {
    hub.host(&headers, peer).await.err().unwrap_or(StatusCode::OK)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Outcome {
    state: Phase,
    exit: Option<i32>,
}

async fn result(
    State(hub): Shared,
    ConnectInfo(peer): From,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(outcome): Json<Outcome>,
) -> StatusCode {
    let host = match hub.host(&headers, peer).await {
        Ok((host, _)) => host,
        Err(status) => return status,
    };
    match lock(&hub.requests).get_mut(&id) {
        Some(entry) if entry.host == host => {
            hub.set(&id, entry, outcome.state, outcome.exit);
            StatusCode::OK
        }
        _ => StatusCode::NOT_FOUND,
    }
}

/// One JSON line per answer, and an empty line as heartbeat.
async fn stream(
    State(hub): Shared,
    ConnectInfo(peer): From,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let (host, known) = hub.host(&headers, peer).await?;
    if uri.query() == Some("started=true") {
        hub.host_started(&host);
        hub.asks_without(&host);
    }
    let (tx, rx) = mpsc::channel::<Bytes>(16);
    lock(&hub.streams).insert(host.clone(), tx.clone());
    tokio::spawn(async move {
        // A host that was removed loses its stream too.
        while hub.hosts.is(&host, &known) && tx.send(Bytes::from_static(b"\n")).await.is_ok() {
            // Again until the host says that it is done, so none is lost if there are many.
            for line in hub.removals.lines(&host) {
                if tx.send(line).await.is_err() {
                    return;
                }
            }
            tokio::select! {
                () = tokio::time::sleep(HEARTBEAT) => {}
                () = hub.hosts.removed.notified() => {}
            }
        }
    });
    Ok(Body::from_stream(ReceiverStream::new(rx).map(Ok::<_, Infallible>)).into_response())
}

#[derive(Serialize)]
struct View {
    #[serde(flatten)]
    status: Status,
    /// The exact bytes to show and sign, in base64url.
    request: String,
    credentials: Vec<String>,
    /// It is a new policy, not a command.
    policy: bool,
    /// It is a push.
    push: bool,
    access: bool,
    /// It is something for a pull request.
    pull: bool,
    host_version: Option<String>,
}

/// The id has 256 random bits, so whoever has it received the link.
async fn show(State(hub): Shared, Path(id): Path<String>) -> Result<Json<View>, StatusCode> {
    hub.view(&id).map(Json).ok_or(StatusCode::NOT_FOUND)
}

impl Hub {
    fn view(&self, id: &str) -> Option<View> {
        let requests = lock(&self.requests);
        let entry = requests.get(id)?;
        let status = *entry.status.borrow();
        Some(View {
            status,
            request: b64(&entry.bytes),
            credentials: entry.credentials.clone(),
            policy: entry.summary.policy,
            push: entry.summary.push.is_some(),
            access: entry.summary.access.is_some(),
            pull: entry.summary.pull.is_some(),
            host_version: entry.summary.host_version.clone(),
        })
    }
}

/// The page of a request: one response with everything it needs.
async fn request_page(State(hub): Shared, Path(id): Path<String>) -> Response {
    hub.page.render(hub.view(&id).as_ref())
}

/// Pushes each change of state to the page.
async fn follow(State(hub): Shared, Path(id): Path<String>) -> Result<impl IntoResponse, StatusCode> {
    let changes = lock(&hub.requests).get(&id).ok_or(StatusCode::NOT_FOUND)?.status.subscribe();
    let events = WatchStream::new(changes).map(|status| Event::default().json_data(status));
    Ok(Sse::new(events).keep_alive(KeepAlive::new().interval(HEARTBEAT)))
}

/// The page that answers says its push address, to not get a push about it. Only a hint: with a false one, one device keeps
/// an old notification.
fn push_address(headers: &HeaderMap) -> Option<String> {
    headers.get("nedry-push").and_then(|v| v.to_str().ok()).map(str::to_owned)
}

async fn assertion(
    State(hub): Shared,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(assertion): Json<Assertion>,
) -> StatusCode {
    hub.answer(&id, &HubMessage::Assertion { id: id.clone(), assertion }, push_address(&headers))
}

async fn deny(State(hub): Shared, Path(id): Path<String>, headers: HeaderMap) -> StatusCode {
    hub.answer(&id, &HubMessage::Denied { id: id.clone() }, push_address(&headers))
}

/// Accepts TLS connections. Each handshake has its own task, so a slow client does not stop the others.
struct Tls {
    ready: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    address: SocketAddr,
}

impl Tls {
    fn new(listener: TcpListener, acceptor: watch::Receiver<TlsAcceptor>, address: SocketAddr) -> Self {
        let (tx, ready) = mpsc::channel(64);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, from)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let (acceptor, tx) = (acceptor.borrow().clone(), tx.clone());
                tokio::spawn(async move {
                    let _ = tcp.set_nodelay(true);
                    if let Ok(Ok(tls)) = tokio::time::timeout(HEARTBEAT, acceptor.accept(tcp)).await {
                        let _ = tx.send((tls, from)).await;
                    }
                });
            }
        });
        Tls { ready, address }
    }
}

impl axum::serve::Listener for Tls {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.ready.recv().await {
            Some(connection) => connection,
            None => std::future::pending().await,
        }
    }
    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.address)
    }
}

/// What the module of GitHub adds. Without it, the hub answers that none of this exists.
fn github_routes() -> Router<Arc<Hub>> {
    Router::new()
        .route("/api/v1/keeper", get(github::state).post(github::order))
        .route("/api/v1/keeper/see", post(github::see))
        .route("/api/v1/pushes", post(publish_push))
        .route("/api/v1/accesses", post(publish_access))
        .route("/api/v1/pulls", post(publish_pull))
        .route("/github", get(github::page))
        .route("/api/v1/github/app", post(github::make))
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Before the configuration: it also has to work when that one is wrong.
    if args.first().is_some_and(|a| matches!(a.as_str(), "version" | "--version" | "-V")) {
        println!("{}", nedry_core::about("nedry-hub"));
        return Ok(());
    }
    if args.first().is_some_and(|a| matches!(a.as_str(), "help" | "--help" | "-h")) {
        println!("{}", hosts::USAGE);
        return Ok(());
    }
    let usual = || std::env::var("NEDRY_HUB_CONFIG").unwrap_or_else(|_| "/etc/nedry-hub/hub.yaml".into());
    let order = args.first().is_some_and(|a| a == "host" || a == "passkey" || a == "keeper");
    let path = if order { usual() } else { args.first().cloned().unwrap_or_else(usual) };
    let config: Config = serde_saphyr::from_str(&std::fs::read_to_string(path)?)?;
    if order {
        let data = config.data.ok_or("hub.yaml has no `data` folder")?;
        if args.first().is_some_and(|a| a == "keeper") {
            return match config.keeper {
                Some(github::Config::Inside { .. }) => {
                    Ok(nedry_keeper::command(&github::inside(&data), args.get(1..).unwrap_or_default())?)
                }
                Some(github::Config::Apart { .. }) => Err("the keeper is apart: run `nedry-keeper` in its container".into()),
                None => Err("hub.yaml has no `keeper`: the GitHub module is off".into()),
            };
        }
        std::process::exit(hosts::command(
            &data,
            args.get(usize::from(args.first().is_some_and(|a| a == "host"))..).unwrap_or_default(),
        ));
    }
    let certificate = certificate::Certificate::load(config.certificate).await?;
    let push = config
        .push
        .map(|c| push::Push::start(c, config.data.as_deref().ok_or("push needs a `data` folder")?, &config.viewers))
        .transpose()?;
    let (archive, old) = archive::Archive::load(config.data.as_deref())?;
    let hub = Arc::new(Hub {
        page: page::Page::new(),
        archive,
        hosts: hosts::Hosts::load(config.data.as_deref(), config.hosts)?,
        passkeys: passkeys::Passkeys::load(config.data.as_deref())?,
        removals: removals::Removals::load(config.data.as_deref())?,
        held: held::Held::load(config.data.as_deref()),
        pairings: pairings::Pairings::default(),
        history: history::History::load(config.data.as_deref()),
        policies: policies::Policies::load(config.data.as_deref()),
        asks: asks::Asks::default(),
        requests: Mutex::new(old.into_iter().collect()),
        streams: Mutex::default(),
        changes: watch::Sender::new(0),
        identity: config.identity,
        viewers: config.viewers,
        push,
        keeper: github::Module::load(config.keeper, config.data.as_deref())?,
    });
    hub.close_old();
    if let Some(data) = &config.data {
        hosts::admin(hub.clone(), data)?;
    }
    tokio::spawn(asks::keep_tidy(hub.clone()));
    let app = Router::new()
        .route("/api/v1/hosts", get(hosts::all))
        .route("/api/v1/hosts/join", post(hosts::join))
        .route("/api/v1/requests", post(publish))
        .route("/api/v1/requests/{id}", get(show))
        .route("/api/v1/requests/{id}/result", post(result))
        .route("/api/v1/requests/{id}/assertion", post(assertion))
        .route("/api/v1/requests/{id}/deny", post(deny))
        .route("/api/v1/stream", get(stream))
        .route("/api/v1/asks", post(asks::ask))
        .route("/api/v1/asks/{id}", get(asks::asked))
        .route("/api/v1/asks/{id}/events", post(asks::tell))
        .route("/api/v1/asks/{id}/events/{after}", get(asks::follow))
        .route("/api/v1/asks/{id}/close", post(asks::close))
        .route("/api/v1/ping", post(ping))
        .route("/api/v1/passkeys", post(passkeys::add))
        .route("/api/v1/passkeys/remove", post(passkeys::remove))
        .route("/api/v1/passkeys/forgotten", post(removals::report))
        .route("/api/v1/passkeys/held", post(held::report))
        .route("/api/v1/passkeys/trust", post(held::endorse))
        .route("/api/v1/hosts/remove", post(hosts::remove))
        .route("/api/v1/policies", post(policies::publish))
        .route("/api/v1/policies/active", post(policies::active))
        .route("/api/v1/policies/refused", post(policies::refused))
        .route("/api/v1/policies/propose", post(policies::propose))
        .route("/policy/{host}", get(policies::page))
        .route("/r/{id}", get(request_page))
        .route("/r/{id}/stream", get(follow))
        .route("/passkey", get(list::passkey))
        .route("/pair", get(list::pair))
        .route("/api/v1/pairings", post(pairings::start))
        .route("/api/v1/pairings/{id}", get(pairings::show).post(pairings::answer))
        .route("/api/v1/pairings/{id}/answer", get(pairings::result))
        .route("/api/v1/pairings/{id}/outcome", post(pairings::outcome))
        .route("/", get(list::home))
        .route("/api/v1/list/stream", get(list::follow))
        .route("/api/v1/push/{action}", post(list::push))
        .route("/api/v1/waiting", get(list::waiting))
        .route("/api/v1/news", get(list::news))
        .route("/api/v1/joining", get(list::joining))
        .route("/settings", get(list::settings))
        .route("/icon.svg", get(page::icon))
        .route("/icon.png", get(page::icon_png))
        .route("/sw.js", get(page::worker))
        .route("/manifest.webmanifest", get(page::manifest))
        .merge(if hub.keeper.is_some() { github_routes() } else { Router::new() })
        .layer(DefaultBodyLimit::max(MAX_MESSAGE_BYTES))
        .layer(axum::middleware::map_response(page::secure))
        .layer(axum::middleware::from_fn_with_state(hub.clone(), hosts::versions))
        .with_state(hub);
    let listener = TcpListener::bind(config.listen).await?;
    eprintln!("nedry-hub ready");
    let app = app.into_make_service_with_connect_info::<identity::Peer>();
    let acceptor = certificate.acceptor.subscribe();
    tokio::spawn(certificate.keep_fresh(Duration::from_secs(config.certificate_check_seconds.max(1))));
    axum::serve(Tls::new(listener, acceptor, config.listen), app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    /// `examples/hub` is what people copy.
    #[test]
    fn the_example_is_a_valid_configuration() {
        let config: super::Config = serde_saphyr::from_str(include_str!("../../../examples/hub/hub.yaml")).unwrap();
        assert!(config.push.is_some() && config.data.is_some() && config.viewers.len() == 1);
    }
}
