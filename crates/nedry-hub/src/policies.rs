//! The policy of each host: the ones it has had, to show them and to start the next one from them, and the way of a new
//! one to the host. It decides nothing: the host compares, asks for a signature and checks it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path as FromPath, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use nedry_core::{ActivePolicy, FolderPolicy, HubMessage, MAX_POLICY_BYTES, PolicyChange, PolicyRefused, random_id};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::history::What;
use crate::identity::Peer;
use crate::list::{Screen, Summary, from_our_page};
use crate::push::write_private;
use crate::{Entry, Shared, lock};

/// Of each host.
const MAX_VERSIONS: usize = 10;
/// The host reads lines of 64 KB.
const MAX_MESSAGE: usize = 60 * 1024;
/// How long the phone waits for the host to make its request.
const PATIENCE: Duration = Duration::from_secs(10);

#[derive(Clone, Serialize, Deserialize)]
struct Version {
    /// When the hub saw it.
    at: u64,
    policy: String,
    requesters: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Known {
    signed: bool,
    #[serde(default)]
    differs: bool,
    /// The one of its folder, if it differs and is a policy.
    #[serde(default)]
    folder: Option<FolderPolicy>,
    /// The newest is the first, and the one that the host has now.
    versions: Vec<Version>,
}

type Answer = Result<String, String>;

#[derive(Default)]
pub struct Policies {
    file: Option<PathBuf>,
    all: Mutex<BTreeMap<String, Known>>,
    /// Phones that wait for a host: the host, and the way to answer them.
    proposals: Mutex<BTreeMap<String, (String, oneshot::Sender<Answer>)>>,
}

impl Policies {
    /// The hosts say theirs again when they connect, so a broken file does not stop the hub.
    pub fn load(data: Option<&Path>) -> Self {
        let file = data.map(|d| d.join("policies.json"));
        let read = file.as_ref().and_then(|f| std::fs::read(f).ok());
        let all = read.and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default();
        Policies { file, all: Mutex::new(all), proposals: Mutex::default() }
    }

    fn change(&self, change: impl FnOnce(&mut BTreeMap<String, Known>)) {
        let mut all = lock(&self.all);
        change(&mut all);
        let Some(file) = &self.file else { return };
        let saved = serde_json::to_vec(&*all).map_err(std::io::Error::other).and_then(|bytes| write_private(file, &bytes));
        if let Err(e) = saved {
            eprintln!("nedry-hub: {}: {e}", file.display());
        }
    }

    /// True if it has just started to be different from the one of its folder.
    fn set(&self, host: &str, now: ActivePolicy) -> bool {
        let mut news = false;
        self.change(|all| {
            let known = all.entry(host.to_owned()).or_default();
            known.signed = now.signed;
            let before = std::mem::replace(&mut known.differs, now.differs);
            news = now.differs && !before;
            known.folder = now.folder;
            if known.versions.first().is_some_and(|v| (&v.policy, &v.requesters) == (&now.policy, &now.requesters)) {
                return;
            }
            let at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
            known.versions.insert(0, Version { at, policy: now.policy, requesters: now.requesters });
            known.versions.truncate(MAX_VERSIONS);
        });
        news
    }

    pub fn without(&self, host: &str) {
        self.change(|all| drop(all.remove(host)));
    }

    pub fn differs(&self, host: &str) -> bool {
        lock(&self.all).get(host).is_some_and(|k| k.differs)
    }

    /// True if the hub knows the policy of that host.
    pub fn has(&self, host: &str) -> bool {
        lock(&self.all).contains_key(host)
    }

    /// Only the host that got the proposal answers it.
    fn answer(&self, id: &str, host: &str, answer: Answer) {
        let mut waiting = lock(&self.proposals);
        if waiting.get(id).is_some_and(|(to, _)| to == host)
            && let Some((_, phone)) = waiting.remove(id)
        {
            let _ = phone.send(answer);
        }
    }
}

/// The host says which policy it has.
pub async fn active(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    Json(now): Json<ActivePolicy>,
) -> StatusCode {
    match hub.host(&headers, peer).await {
        Ok((host, _)) => {
            if hub.policies.set(&host, now) {
                hub.note(What::PolicyDiffers, &host, "");
            }
        }
        Err(status) => return status,
    }
    StatusCode::OK
}

pub async fn refused(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    Json(no): Json<PolicyRefused>,
) -> StatusCode {
    match hub.host(&headers, peer).await {
        Ok((host, _)) => hub.policies.answer(&no.id, &host, Err(no.why)),
        Err(status) => return status,
    }
    StatusCode::OK
}

/// The request that the host made from a proposal.
pub async fn publish(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    uri: Uri,
    headers: HeaderMap,
    bytes: Bytes,
) -> StatusCode {
    let host = match hub.host(&headers, peer).await {
        Ok((host, _)) => host,
        Err(status) => return status,
    };
    let Ok(change) = serde_json::from_slice::<PolicyChange>(&bytes) else { return StatusCode::BAD_REQUEST };
    if change.host != host {
        return StatusCode::FORBIDDEN;
    }
    let proposal = uri.query().and_then(|q| q.strip_prefix("proposal=")).unwrap_or_default();
    let summary = Summary::of_policy(&change, &bytes);
    let entry = Entry::new(host.clone(), bytes, change.expires_at, crate::credentials(&headers), summary);
    let status = hub.store(change.id.clone(), entry);
    if status == StatusCode::OK {
        hub.close_in_time(change.id.clone(), change.expires_at);
        hub.policies.answer(proposal, &host, Ok(change.id));
    }
    status
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wanted {
    host: String,
    policy: String,
    requesters: String,
}

/// Somebody proposes a policy on the phone. It answers with the id of the request of the host, or with why there is none.
pub async fn propose(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    Json(wanted): Json<Wanted>,
) -> Response {
    if !from_our_page(&headers) || hub.viewer(peer).await.is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let no = |why: &str| (StatusCode::UNPROCESSABLE_ENTITY, Json(why.to_owned())).into_response();
    if wanted.policy.len().max(wanted.requesters.len()) > MAX_POLICY_BYTES {
        return no("it is too long");
    }
    let Some(id) = random_id() else { return StatusCode::INTERNAL_SERVER_ERROR.into_response() };
    let message = HubMessage::Propose { id: id.clone(), policy: wanted.policy, requesters: wanted.requesters };
    let Ok(mut line) = serde_json::to_vec(&message) else { return StatusCode::BAD_REQUEST.into_response() };
    if line.len() > MAX_MESSAGE {
        return no("it is too long");
    }
    line.push(b'\n');
    let (tx, rx) = oneshot::channel();
    lock(&hub.policies.proposals).insert(id.clone(), (wanted.host.clone(), tx));
    let sent = lock(&hub.streams).get(&wanted.host).is_some_and(|s| s.try_send(line.into()).is_ok());
    let answer = if sent { tokio::time::timeout(PATIENCE, rx).await.ok().and_then(Result::ok) } else { None };
    lock(&hub.policies.proposals).remove(&id);
    match answer {
        Some(Ok(request)) => Json(request).into_response(),
        Some(Err(why)) => no(&why),
        None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

/// Where the policy of a host is seen and changed.
pub async fn page(State(hub): Shared, ConnectInfo(peer): ConnectInfo<Peer>, FromPath(host): FromPath<String>) -> Response {
    let Known { signed, differs, folder, versions } = lock(&hub.policies.all).get(&host).cloned().unwrap_or_default();
    let screen = Screen::Policy { host, signed, differs, folder, versions: serde_json::json!(versions) };
    hub.for_viewers(peer, screen).await
}
