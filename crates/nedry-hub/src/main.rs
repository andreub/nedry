//! The hub: shows requests and relays answers. It holds no key that can approve anything.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nedry_core::{Assertion, HubMessage, MAX_MESSAGE_BYTES, Request, b64, hex, sha256};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_stream::{StreamExt, wrappers::ReceiverStream};

const MAX_REQUESTS: usize = 1000;
const HEARTBEAT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    certificate: String,
    private_key: String,
    /// Name of each host and the SHA-256 (hex) of its token.
    hosts: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Pending,
    /// An answer was sent to the host, which decides.
    Answered,
    Denied,
    Expired,
    Rejected,
    Succeeded,
    Failed,
}

struct Entry {
    host: String,
    bytes: Bytes,
    expires_at: u64,
    phase: Phase,
    exit: Option<i32>,
}

struct Hub {
    hosts: BTreeMap<String, String>,
    requests: Mutex<BTreeMap<String, Entry>>,
    streams: Mutex<BTreeMap<String, mpsc::Sender<Bytes>>>,
}

type Shared = State<Arc<Hub>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Hub {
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
        if entry.phase != Phase::Pending {
            return StatusCode::CONFLICT;
        }
        let Ok(mut line) = serde_json::to_vec(message) else { return StatusCode::BAD_REQUEST };
        line.push(b'\n');
        let sent = lock(&self.streams).get(&entry.host).is_some_and(|s| s.try_send(line.into()).is_ok());
        if !sent {
            return StatusCode::SERVICE_UNAVAILABLE;
        }
        entry.phase = Phase::Answered;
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
    let mut requests = lock(&hub.requests);
    if requests.get(&request.id).is_some_and(|e| e.host != host || e.bytes != bytes) {
        return StatusCode::CONFLICT;
    }
    if requests.len() >= MAX_REQUESTS {
        let oldest = requests.iter().min_by_key(|(_, e)| (e.phase == Phase::Pending, e.expires_at)).map(|(id, _)| id.clone());
        oldest.and_then(|id| requests.remove(&id));
    }
    // A host only publishes again what it still has pending.
    requests.insert(request.id, Entry { host, bytes, expires_at: request.expires_at, phase: Phase::Pending, exit: None });
    StatusCode::OK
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
            entry.phase = outcome.state;
            entry.exit = outcome.exit;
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
    phase: Phase,
    exit: Option<i32>,
    /// The exact bytes to show and sign, in base64url.
    request: String,
}

/// The id has 256 random bits, so whoever has it received the link.
async fn show(State(hub): Shared, Path(id): Path<String>) -> Result<Json<View>, StatusCode> {
    let requests = lock(&hub.requests);
    let entry = requests.get(&id).ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(View { phase: entry.phase, exit: entry.exit, request: b64(&entry.bytes) }))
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
    let hub = Arc::new(Hub { hosts: config.hosts, requests: Mutex::default(), streams: Mutex::default() });
    let app = Router::new()
        .route("/api/v1/requests", post(publish))
        .route("/api/v1/requests/{id}", get(show))
        .route("/api/v1/requests/{id}/result", post(result))
        .route("/api/v1/requests/{id}/assertion", post(assertion))
        .route("/api/v1/requests/{id}/deny", post(deny))
        .route("/api/v1/stream", get(stream))
        .layer(DefaultBodyLimit::max(MAX_MESSAGE_BYTES))
        .with_state(hub);
    let listener = TcpListener::bind(config.listen).await?;
    eprintln!("nedry-hub ready");
    axum::serve(Tls::new(listener, TlsAcceptor::from(tls), config.listen), app).await?;
    Ok(())
}
