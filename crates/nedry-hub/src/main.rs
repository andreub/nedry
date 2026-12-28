//! The hub: shows requests and relays answers. It holds no key that can approve anything.

mod identity;
mod list;
mod page;
mod push;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nedry_core::{
    Assertion, CREDENTIALS_HEADER, Enrollment, EnrollmentAnswer, HubMessage, MAX_MESSAGE_BYTES, Request, b64, hex, sha256,
};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::{ReceiverStream, WatchStream};

const MAX_REQUESTS: usize = 1000;
const HEARTBEAT: Duration = Duration::from_secs(10);
const LONG_WAIT: Duration = Duration::from_secs(25);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    certificate: String,
    private_key: String,
    /// Name of each host and the SHA-256 (hex) of its token.
    hosts: BTreeMap<String, String>,
    /// Who connects. Without it nobody can see the list, and request links work as always.
    #[serde(default)]
    identity: identity::Provider,
    /// Devices that may see the list and get push notifications.
    #[serde(default)]
    viewers: Vec<String>,
    #[serde(default)]
    push: Option<push::Config>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Pending,
    /// An answer was sent to the host, which decides.
    Answered,
    Running,
    Denied,
    Expired,
    Rejected,
    Succeeded,
    Failed,
}

impl Phase {
    fn is_final(self) -> bool {
        !matches!(self, Phase::Pending | Phase::Answered | Phase::Running)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Request,
    Enrollment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct Status {
    phase: Phase,
    exit: Option<i32>,
}

struct Entry {
    host: String,
    kind: Kind,
    bytes: Bytes,
    expires_at: u64,
    /// Ids of the passkeys that may answer. Public, and only to offer the right one.
    credentials: Vec<String>,
    /// For the list. Only requests have one.
    summary: Option<list::Summary>,
    /// Pages follow it, so they see each change at once.
    status: watch::Sender<Status>,
    /// Only for enrollments: what the phone sent.
    answer: watch::Sender<Option<Bytes>>,
}

impl Entry {
    fn new(
        host: String,
        kind: Kind,
        bytes: Bytes,
        expires_at: u64,
        credentials: Vec<String>,
        summary: Option<list::Summary>,
    ) -> Self {
        let status = watch::Sender::new(Status { phase: Phase::Pending, exit: None });
        Entry { host, kind, bytes, expires_at, credentials, summary, status, answer: watch::Sender::new(None) }
    }
    fn phase(&self) -> Phase {
        self.status.borrow().phase
    }
}

struct Hub {
    page: page::Page,
    hosts: BTreeMap<String, String>,
    requests: Mutex<BTreeMap<String, Entry>>,
    streams: Mutex<BTreeMap<String, mpsc::Sender<Bytes>>>,
    /// Changes each time that the list does.
    changes: watch::Sender<u64>,
    identity: identity::Provider,
    viewers: Vec<String>,
    push: Option<push::Push>,
}

type Shared = State<Arc<Hub>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Hub {
    fn set(&self, entry: &Entry, phase: Phase, exit: Option<i32>) {
        entry.status.send_replace(Status { phase, exit });
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// The host that owns the token.
    fn host(&self, headers: &HeaderMap) -> Result<String, StatusCode> {
        let token = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
        let hash = hex(&sha256(&[token.ok_or(StatusCode::UNAUTHORIZED)?.as_bytes()]));
        self.hosts.iter().find(|(_, h)| **h == hash).map(|(name, _)| name.clone()).ok_or(StatusCode::UNAUTHORIZED)
    }

    /// Hands an answer to the host. The request stays pending if the host is not connected.
    fn answer(&self, id: &str, message: &HubMessage) -> StatusCode {
        let mut requests = lock(&self.requests);
        let Some(entry) = requests.get_mut(id) else { return StatusCode::NOT_FOUND };
        if entry.kind != Kind::Request {
            return StatusCode::NOT_FOUND;
        }
        if entry.phase() != Phase::Pending {
            return StatusCode::CONFLICT;
        }
        let Ok(mut line) = serde_json::to_vec(message) else { return StatusCode::BAD_REQUEST };
        line.push(b'\n');
        let sent = lock(&self.streams).get(&entry.host).is_some_and(|s| s.try_send(line.into()).is_ok());
        if !sent {
            return StatusCode::SERVICE_UNAVAILABLE;
        }
        self.set(entry, Phase::Answered, None);
        StatusCode::OK
    }
}

async fn publish(State(hub): Shared, headers: HeaderMap, bytes: Bytes) -> StatusCode {
    let host = match hub.host(&headers) {
        Ok(host) => host,
        Err(status) => return status,
    };
    let Ok(request) = serde_json::from_slice::<Request>(&bytes) else { return StatusCode::BAD_REQUEST };
    if request.host != host {
        return StatusCode::FORBIDDEN;
    }
    let credentials = headers.get(CREDENTIALS_HEADER).and_then(|v| v.to_str().ok()).unwrap_or_default();
    let credentials: Vec<String> =
        credentials.split(',').filter(|c| nedry_core::unb64(c).is_some_and(|b| !b.is_empty())).map(str::to_owned).collect();
    let summary = list::Summary::new(&request, &bytes);
    hub.store(request.id, Entry::new(host, Kind::Request, bytes, request.expires_at, credentials, Some(summary)))
}

/// Keeps an entry. A host only publishes again what it still has pending, so that makes it pending again.
impl Hub {
    fn store(&self, id: String, new: Entry) -> StatusCode {
        let mut requests = lock(&self.requests);
        if let Some(old) = requests.get(&id) {
            if old.host != new.host || old.bytes != new.bytes || old.kind != new.kind {
                return StatusCode::CONFLICT;
            }
            // Keeps the pages that are following it.
            self.set(old, Phase::Pending, None);
            return StatusCode::OK;
        }
        if requests.len() >= MAX_REQUESTS {
            let oldest = requests.iter().min_by_key(|(_, e)| (!e.phase().is_final(), e.expires_at)).map(|(id, _)| id.clone());
            oldest.and_then(|id| requests.remove(&id));
        }
        let is_request = new.kind == Kind::Request;
        requests.insert(id, new);
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
        if let (true, Some(push)) = (is_request, &self.push) {
            push.wake();
        }
        StatusCode::OK
    }
}

/// Invites a phone to create a passkey for that host.
async fn invite(State(hub): Shared, headers: HeaderMap, bytes: Bytes) -> StatusCode {
    let host = match hub.host(&headers) {
        Ok(host) => host,
        Err(status) => return status,
    };
    let Ok(invitation) = serde_json::from_slice::<Enrollment>(&bytes) else { return StatusCode::BAD_REQUEST };
    if invitation.host != host {
        return StatusCode::FORBIDDEN;
    }
    hub.store(invitation.id, Entry::new(host, Kind::Enrollment, bytes, invitation.expires_at, Vec::new(), None))
}

/// The phone's new keys. The first answer counts; the host verifies them and its admin compares the fingerprint.
async fn enroll(State(hub): Shared, Path(id): Path<String>, Json(answer): Json<EnrollmentAnswer>) -> StatusCode {
    let requests = lock(&hub.requests);
    let Some(entry) = requests.get(&id).filter(|e| e.kind == Kind::Enrollment) else { return StatusCode::NOT_FOUND };
    if entry.phase() != Phase::Pending {
        return StatusCode::CONFLICT;
    }
    let Ok(bytes) = serde_json::to_vec(&answer) else { return StatusCode::BAD_REQUEST };
    hub.set(entry, Phase::Answered, None);
    entry.answer.send_replace(Some(bytes.into()));
    StatusCode::OK
}

/// Waits for the phone's answer for a while. 204 means "not yet, ask again".
async fn enrolled(State(hub): Shared, Path(id): Path<String>, headers: HeaderMap) -> Result<Response, StatusCode> {
    let host = hub.host(&headers)?;
    let mut answer = {
        let requests = lock(&hub.requests);
        let entry = requests.get(&id).filter(|e| e.host == host && e.kind == Kind::Enrollment);
        entry.ok_or(StatusCode::NOT_FOUND)?.answer.subscribe()
    };
    let bytes = match tokio::time::timeout(LONG_WAIT, answer.wait_for(Option::is_some)).await {
        Ok(Ok(bytes)) => bytes.clone(),
        _ => None,
    };
    // An explicit length, because our own client needs it.
    Ok(match bytes {
        Some(bytes) => (StatusCode::OK, bytes).into_response(),
        None => (StatusCode::NO_CONTENT, [(header::CONTENT_LENGTH, "0")]).into_response(),
    })
}

async fn ping(State(hub): Shared, headers: HeaderMap) -> StatusCode {
    hub.host(&headers).err().unwrap_or(StatusCode::OK)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Outcome {
    state: Phase,
    exit: Option<i32>,
}

async fn result(State(hub): Shared, Path(id): Path<String>, headers: HeaderMap, Json(outcome): Json<Outcome>) -> StatusCode {
    let host = match hub.host(&headers) {
        Ok(host) => host,
        Err(status) => return status,
    };
    match lock(&hub.requests).get_mut(&id) {
        Some(entry) if entry.host == host => {
            hub.set(entry, outcome.state, outcome.exit);
            StatusCode::OK
        }
        _ => StatusCode::NOT_FOUND,
    }
}

/// One JSON line per answer, and an empty line as heartbeat.
async fn stream(State(hub): Shared, headers: HeaderMap) -> Result<Response, StatusCode> {
    let host = hub.host(&headers)?;
    let (tx, rx) = mpsc::channel::<Bytes>(16);
    lock(&hub.streams).insert(host, tx.clone());
    tokio::spawn(async move {
        while tx.send(Bytes::from_static(b"\n")).await.is_ok() {
            tokio::time::sleep(HEARTBEAT).await;
        }
    });
    Ok(Body::from_stream(ReceiverStream::new(rx).map(Ok::<_, Infallible>)).into_response())
}

#[derive(Serialize)]
struct View {
    #[serde(flatten)]
    status: Status,
    kind: Kind,
    /// The exact bytes to show and sign, in base64url.
    request: String,
    credentials: Vec<String>,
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
        Some(View { status, kind: entry.kind, request: b64(&entry.bytes), credentials: entry.credentials.clone() })
    }
}

/// The page of a request: one response with everything it needs.
async fn request_page(State(hub): Shared, Path(id): Path<String>) -> Response {
    hub.page.render(hub.view(&id).filter(|v| v.kind == Kind::Request).as_ref())
}

async fn enroll_page(State(hub): Shared, Path(id): Path<String>) -> Response {
    hub.page.render(hub.view(&id).filter(|v| v.kind == Kind::Enrollment && v.status.phase == Phase::Pending).as_ref())
}

/// Pushes each change of state to the page.
async fn follow(State(hub): Shared, Path(id): Path<String>) -> Result<impl IntoResponse, StatusCode> {
    let changes = lock(&hub.requests).get(&id).ok_or(StatusCode::NOT_FOUND)?.status.subscribe();
    let events = WatchStream::new(changes).map(|status| Event::default().json_data(status));
    Ok(Sse::new(events).keep_alive(KeepAlive::new().interval(HEARTBEAT)))
}

async fn assertion(State(hub): Shared, Path(id): Path<String>, Json(assertion): Json<Assertion>) -> StatusCode {
    hub.answer(&id, &HubMessage::Assertion { id: id.clone(), assertion })
}

async fn deny(State(hub): Shared, Path(id): Path<String>) -> StatusCode {
    hub.answer(&id, &HubMessage::Denied { id: id.clone() })
}

/// Accepts TLS connections. Each handshake has its own task, so a slow client does not stop the others.
struct Tls {
    ready: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    address: SocketAddr,
}

impl Tls {
    fn new(listener: TcpListener, acceptor: TlsAcceptor, address: SocketAddr) -> Self {
        let (tx, ready) = mpsc::channel(64);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, from)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let (acceptor, tx) = (acceptor.clone(), tx.clone());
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

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).unwrap_or_else(|| "/etc/nedry-hub/hub.yaml".into());
    let config: Config = serde_saphyr::from_str(&std::fs::read_to_string(path)?)?;
    let tls = nedry_http::server_config(&std::fs::read(&config.certificate)?, &std::fs::read(&config.private_key)?)?;
    let push = config.push.map(|c| push::Push::start(c, config.viewers.clone())).transpose()?;
    let hub = Arc::new(Hub {
        page: page::Page::new(),
        hosts: config.hosts,
        requests: Mutex::default(),
        streams: Mutex::default(),
        changes: watch::Sender::new(0),
        identity: config.identity,
        viewers: config.viewers,
        push,
    });
    let app = Router::new()
        .route("/api/v1/requests", post(publish))
        .route("/api/v1/requests/{id}", get(show))
        .route("/api/v1/requests/{id}/result", post(result))
        .route("/api/v1/requests/{id}/assertion", post(assertion))
        .route("/api/v1/requests/{id}/deny", post(deny))
        .route("/api/v1/stream", get(stream))
        .route("/api/v1/ping", post(ping))
        .route("/api/v1/enrollments", post(invite))
        .route("/api/v1/enrollments/{id}/answer", post(enroll).get(enrolled))
        .route("/r/{id}", get(request_page))
        .route("/r/{id}/stream", get(follow))
        .route("/enroll/{id}", get(enroll_page))
        .route("/", get(list::home))
        .route("/api/v1/list/stream", get(list::follow))
        .route("/api/v1/push/{action}", post(list::push))
        .route("/api/v1/pending", get(list::pending))
        .route("/settings", get(list::settings))
        .route("/icon.svg", get(page::icon))
        .route("/icon.png", get(page::icon_png))
        .route("/sw.js", get(page::worker))
        .route("/manifest.webmanifest", get(page::manifest))
        .layer(DefaultBodyLimit::max(MAX_MESSAGE_BYTES))
        .layer(axum::middleware::map_response(page::secure))
        .with_state(hub);
    let listener = TcpListener::bind(config.listen).await?;
    eprintln!("nedry-hub ready");
    let app = app.into_make_service_with_connect_info::<identity::Peer>();
    axum::serve(Tls::new(listener, TlsAcceptor::from(tls), config.listen), app).await?;
    Ok(())
}
