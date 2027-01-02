//! The home page: every request, live. Only for the devices in `viewers`.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use nedry_core::{Access, PolicyChange, PullAct, PullWrite, Push, Request, access_code, code, policy_code, pull_code, push_code};
use serde::{Deserialize, Serialize};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::WatchStream;

use crate::identity::{Device, Peer};
use crate::{HEARTBEAT, Hub, Phase, Shared, Status, history, hosts, lock, pairings, passkeys, push, removals};

const MAX_FINISHED: usize = 50;
const MAX_TEXT: usize = 200;

/// What the list shows of a request. The page of the request has everything.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Summary {
    host: String,
    requester: String,
    run_as: String,
    code: String,
    /// The first command, cut if it is long.
    command: Vec<String>,
    more_steps: usize,
    /// Why, in words of the requester, cut if it is long.
    reason: String,
    expires_at: u64,
    created_at: u64,
    /// It is a new policy, and has no command.
    pub policy: bool,
    /// It is a push, and has no command: the repository and the branch.
    #[serde(default)]
    pub push: Option<(String, String, bool)>,
    /// It is access to a repository: which one.
    #[serde(default)]
    pub access: Option<String>,
    /// It is something for a pull request: the repository, the number and what.
    #[serde(default)]
    pub pull: Option<(String, u64, String)>,
    /// What the thing that it updates had when it was asked: the hub, or that host.
    pub host_version: Option<String>,
}

/// The first letters of a long text.
fn cut(text: &str) -> String {
    let mut short: String = text.chars().take(MAX_TEXT).collect();
    if short.len() < text.len() {
        short.push('…');
    }
    short
}

impl Summary {
    pub fn new(request: &Request, bytes: &[u8]) -> Self {
        let mut left = MAX_TEXT;
        let mut command = Vec::new();
        for arg in request.steps.first().map(|s| s.argv.as_slice()).unwrap_or_default() {
            let cut: String = arg.chars().take(left).collect();
            left = left.saturating_sub(cut.chars().count());
            let whole = cut.len() == arg.len();
            command.push(if whole { cut } else { cut + "…" });
            if left == 0 {
                break;
            }
        }
        Summary {
            host: request.host.clone(),
            requester: request.requester.label(),
            run_as: request.run_as.clone(),
            code: code(bytes),
            command,
            more_steps: request.steps.len().saturating_sub(1),
            reason: cut(&request.reason),
            expires_at: request.expires_at,
            created_at: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            policy: false,
            push: None,
            access: None,
            pull: None,
            host_version: None,
        }
    }

    pub fn of_policy(change: &PolicyChange, bytes: &[u8]) -> Self {
        Summary {
            host: change.host.clone(),
            requester: String::new(),
            run_as: String::new(),
            code: policy_code(bytes),
            command: Vec::new(),
            more_steps: 0,
            reason: String::new(),
            expires_at: change.expires_at,
            created_at: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            policy: true,
            push: None,
            access: None,
            pull: None,
            host_version: None,
        }
    }

    pub fn of_push(push: &Push, bytes: &[u8]) -> Self {
        Summary {
            host: push.host.clone(),
            requester: push.requester.label(),
            run_as: String::new(),
            code: push_code(bytes),
            command: Vec::new(),
            more_steps: 0,
            reason: cut(&push.reason),
            expires_at: push.expires_at,
            created_at: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            policy: false,
            push: Some((cut(&push.repo.to_string()), cut(push.branch.as_str()), push.new.is_none())),
            access: None,
            pull: None,
            host_version: None,
        }
    }
}

impl Summary {
    pub fn of_pull(pull: &PullWrite, bytes: &[u8]) -> Self {
        let what = match &pull.act {
            PullAct::Comment { .. } => "comment",
            PullAct::Review { changes: false, .. } => "review",
            PullAct::Review { changes: true, .. } => "changes",
            PullAct::Edit { .. } => "edit",
            PullAct::Close => "close",
            PullAct::Reopen => "reopen",
        };
        Summary {
            host: pull.host.clone(),
            requester: pull.requester.label(),
            run_as: String::new(),
            code: pull_code(bytes),
            command: Vec::new(),
            more_steps: 0,
            reason: cut(&pull.reason),
            expires_at: pull.expires_at,
            created_at: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            policy: false,
            push: None,
            access: None,
            pull: Some((cut(&pull.repo.to_string()), pull.number, what.into())),
            host_version: None,
        }
    }

    pub fn of_access(access: &Access, bytes: &[u8]) -> Self {
        Summary {
            host: access.host.clone(),
            requester: access.requester.label(),
            run_as: String::new(),
            code: access_code(bytes),
            command: Vec::new(),
            more_steps: 0,
            reason: cut(&access.reason),
            expires_at: access.expires_at,
            created_at: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            policy: false,
            push: None,
            access: Some(cut(&access.repo.to_string())),
            pull: None,
            host_version: None,
        }
    }
}

#[derive(Serialize)]
pub struct Item {
    id: String,
    #[serde(flatten)]
    status: Status,
    #[serde(flatten)]
    summary: Summary,
}

/// What changes while the page is open.
#[derive(Serialize)]
pub struct Live {
    /// Which page this hub has. An open one of another version loads itself again.
    page: String,
    items: Vec<Item>,
    /// Hosts that show their QR code now.
    joining: Vec<pairings::Joining>,
    /// Hosts and passkeys that came in or left.
    history: Vec<history::Event>,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Screen {
    Home {
        #[serde(flatten)]
        live: Live,
        push_key: Option<String>,
        passkeys: Vec<passkeys::Shown>,
    },
    Settings {
        device: Device,
        push_key: Option<String>,
        /// Of this hub.
        keeper: Option<crate::github::Shown>,
        version: &'static str,
        hosts: Vec<hosts::Shown>,
        passkeys: Vec<passkeys::Shown>,
        /// Passkeys that some host has not forgotten yet.
        removals: Vec<removals::Shown>,
    },
    /// Where this person creates a passkey.
    Passkey { passkeys: Vec<passkeys::Shown> },
    /// Where this person adds a host. The secret of its link never gets here.
    Pair { passkeys: Vec<passkeys::Shown> },
    /// Where the owner makes the GitHub App of the keeper, or chooses its repositories if it is there.
    /// `hosts` are the ones that the keeper believes.
    Github { app: Option<String>, hosts: Vec<String> },
    /// The policy of a host, and the ones that it had.
    Policy { host: String, signed: bool, differs: bool, folder: Option<nedry_core::FolderPolicy>, versions: serde_json::Value },
    /// The device is not in `viewers`, or nobody knows who it is.
    Stranger { device: Option<Device> },
}

impl Hub {
    fn live(&self) -> Live {
        Live {
            page: self.page.id().to_owned(),
            items: self.items(),
            joining: self.pairings.joining(),
            history: self.history.shown(),
        }
    }

    /// Waiting ones first, and then the last ones that ended. Newest first in both.
    fn items(&self) -> Vec<Item> {
        let requests = lock(&self.requests);
        let mut items: Vec<Item> = requests
            .iter()
            .map(|(id, e)| Item { id: id.clone(), status: *e.status.borrow(), summary: e.summary.clone() })
            .collect();
        items.sort_by_key(|i| (i.status.phase.is_final(), std::cmp::Reverse(i.summary.created_at)));
        let waiting = items.iter().filter(|i| !i.status.phase.is_final()).count();
        items.truncate(waiting.saturating_add(MAX_FINISHED));
        items
    }

    pub async fn for_viewers(&self, peer: Peer, page: Screen) -> Response {
        match self.viewer(peer).await {
            Ok(_) => self.page.render(Some(&page)),
            Err(device) => (StatusCode::FORBIDDEN, self.page.render(Some(&Screen::Stranger { device }))).into_response(),
        }
    }

    pub async fn viewer(&self, peer: Peer) -> Result<Device, Option<Device>> {
        match self.identity.identify(peer).await {
            Some(device) if self.viewers.contains(&device.id) => Ok(device),
            other => Err(other),
        }
    }
}

pub async fn home(State(hub): Shared, ConnectInfo(peer): ConnectInfo<Peer>) -> Response {
    let push_key = hub.push.as_ref().map(|p| p.public_key().to_owned());
    hub.for_viewers(peer, Screen::Home { live: hub.live(), push_key, passkeys: hub.passkeys.shown() }).await
}

/// Sends the whole list each time that something changes.
pub async fn follow(State(hub): Shared, ConnectInfo(peer): ConnectInfo<Peer>) -> Result<impl IntoResponse, StatusCode> {
    hub.viewer(peer).await.map_err(|_| StatusCode::FORBIDDEN)?;
    let changes = WatchStream::new(hub.changes.subscribe());
    let hub = Arc::clone(&hub);
    let events = changes.map(move |_| Event::default().json_data(hub.live()));
    Ok(Sse::new(events).keep_alive(KeepAlive::new().interval(HEARTBEAT)))
}

/// The settings of this device.
pub async fn settings(State(hub): Shared, ConnectInfo(peer): ConnectInfo<Peer>) -> Response {
    match hub.viewer(peer).await {
        Ok(device) => {
            let push_key = hub.push.as_ref().map(|p| p.public_key().to_owned());
            let keeper = match &hub.keeper {
                Some(module) => Some(module.shown().await),
                None => None,
            };
            hub.page.render(Some(&Screen::Settings {
                device,
                push_key,
                version: env!("CARGO_PKG_VERSION"),
                keeper,
                hosts: hub.known_hosts(),
                passkeys: hub.passkeys.shown(),
                removals: hub.removals.shown(),
            }))
        }
        Err(device) => (StatusCode::FORBIDDEN, hub.page.render(Some(&Screen::Stranger { device }))).into_response(),
    }
}

pub async fn passkey(State(hub): Shared, ConnectInfo(peer): ConnectInfo<Peer>) -> Response {
    hub.for_viewers(peer, Screen::Passkey { passkeys: hub.passkeys.shown() }).await
}

pub async fn pair(State(hub): Shared, ConnectInfo(peer): ConnectInfo<Peer>) -> Response {
    hub.for_viewers(peer, Screen::Pair { passkeys: hub.passkeys.shown() }).await
}

/// The device is known by its address, so another web page open on it must not be able to ask in its name.
pub fn from_our_page(headers: &HeaderMap) -> bool {
    let text = |name| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default();
    text(header::ORIGIN) == format!("https://{}", text(header::HOST))
}

/// A request that waits for an answer. With its id, the phone knows which ones it already told.
#[derive(Serialize)]
pub struct Waiting {
    id: String,
    host: String,
}

/// The phone asks when a push arrives, because the push itself says nothing.
pub async fn waiting(State(hub): Shared, ConnectInfo(peer): ConnectInfo<Peer>) -> Result<Json<Vec<Waiting>>, StatusCode> {
    hub.viewer(peer).await.map_err(|_| StatusCode::FORBIDDEN)?;
    let pending = hub.items().into_iter().filter(|i| i.status.phase == Phase::Pending);
    Ok(Json(pending.map(|i| Waiting { id: i.id, host: i.summary.host }).collect()))
}

/// Hosts and passkeys that came in or left lately, for the same moment.
pub async fn news(State(hub): Shared, ConnectInfo(peer): ConnectInfo<Peer>) -> Result<Json<Vec<history::Event>>, StatusCode> {
    hub.viewer(peer).await.map_err(|_| StatusCode::FORBIDDEN)?;
    Ok(Json(hub.history.news()))
}

/// Hosts that show their QR code, for the same moment.
pub async fn joining(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
) -> Result<Json<Vec<pairings::Joining>>, StatusCode> {
    hub.viewer(peer).await.map_err(|_| StatusCode::FORBIDDEN)?;
    Ok(Json(hub.pairings.joining()))
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    On,
    Off,
    Test,
}

/// Turns push on or off for this device, or sends it a test.
pub async fn push(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(action): Path<Action>,
    headers: HeaderMap,
    Json(wanted): Json<push::Wanted>,
) -> StatusCode {
    if !from_our_page(&headers) {
        return StatusCode::FORBIDDEN;
    }
    let Ok(device) = hub.viewer(peer).await else { return StatusCode::FORBIDDEN };
    let Some(push) = &hub.push else { return StatusCode::NOT_FOUND };
    match action {
        Action::On => push.subscribe(device.id, wanted),
        Action::Off => push.unsubscribe(&device.id, &wanted),
        Action::Test => push.test(&device.id, wanted),
    }
}
