//! The module of GitHub, which is off unless `keeper` is in `hub.yaml`. The hub only takes the orders of the hosts to the keeper,
//! which believes nothing that the hub says. See `docs/design.md`.

use std::fs::File;
use std::io::{Seek, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use nedry_core::{KeeperState, MAX_MESSAGE_BYTES, MAX_PACK, Order, OrderKind, SealedQuestion};
use nedry_keeper::serve::{Answer, Ask, Place, Service, Settings};
use nedry_keeper::ssh::Server;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Semaphore;
use tokio_stream::StreamExt;

use crate::{From, Shared};

/// An order has the signed bytes in base64, and two signatures.
const MAX_ORDER: usize = MAX_MESSAGE_BYTES * 2;
const AT_ONCE: usize = 2;
/// How long a question waits for its turn.
const TURN: Duration = Duration::from_secs(20);
/// The next bytes of a host.
const PATIENCE: Duration = Duration::from_secs(30);
/// All of them: a slow host does not keep the place of another one for long.
const WHOLE: Duration = Duration::from_secs(150);
/// For GitHub to say the name of the App. Without it, the page has the last one.
const NAME: Duration = Duration::from_secs(3);

/// Where the keeper runs. Whoever installs the hub chooses it: there is no usual value.
#[derive(Deserialize)]
#[serde(tag = "level", rename_all = "snake_case", deny_unknown_fields)]
pub enum Config {
    /// Inside of the hub: whoever breaks into the hub can write to the repositories.
    Inside {
        #[serde(default)]
        accept_risk: bool,
        #[serde(default)]
        api: Option<String>,
        #[serde(default)]
        ca: Option<PathBuf>,
        #[serde(default)]
        ssh: Server,
    },
    /// A container of its own.
    Apart {
        #[serde(default = "socket")]
        socket: PathBuf,
    },
}

fn socket() -> PathBuf {
    Settings::default().socket
}

pub struct Module {
    place: Place,
    level: u8,
    /// Where a pack waits, in a file without a name.
    data: PathBuf,
    room: Semaphore,
    /// Of the questions, which never take the place of an order.
    questions: Semaphore,
}

/// For the page of the settings.
#[derive(Serialize)]
pub struct Shown {
    level: u8,
    /// The name of its App at GitHub.
    app: Option<String>,
    hosts: Vec<String>,
    #[serde(skip)]
    given: Vec<String>,
    /// Why it does not work, if it does not.
    error: Option<String>,
}

/// Its folder when it is inside.
pub fn inside(data: &Path) -> PathBuf {
    data.join("keeper")
}

impl Module {
    pub fn load(config: Option<Config>, data: Option<&Path>) -> Result<Option<Arc<Module>>, String> {
        let Some(config) = config else { return Ok(None) };
        let data = data.ok_or("`keeper` needs a `data` folder")?;
        let (place, level) = match config {
            Config::Apart { socket } => (Place::Apart(socket), 2),
            Config::Inside { accept_risk: false, .. } => {
                return Err("hub.yaml: with `level: inside`, whoever breaks into this hub can write to your repositories without an approval. \
                            To run it like that, add `accept_risk: true`. Or use `level: apart`"
                    .into());
            }
            Config::Inside { api, ca, ssh, .. } => {
                let usual = Settings::default();
                let folder = inside(data);
                std::fs::create_dir_all(&folder).map_err(|e| format!("{}: {e}", folder.display()))?;
                let settings = Settings {
                    data: folder,
                    api: api.unwrap_or(usual.api),
                    ca: ca.unwrap_or(usual.ca),
                    ssh,
                    socket: usual.socket,
                };
                (Place::Inside(Box::new(Service::load(&settings)?)), 1)
            }
        };
        Ok(Some(Arc::new(Module {
            place,
            level,
            data: data.to_owned(),
            room: Semaphore::new(AT_ONCE),
            questions: Semaphore::new(AT_ONCE),
        })))
    }

    async fn ask(self: &Arc<Self>, ask: Ask, pack: Option<File>) -> Result<Answer, String> {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.place.ask(ask, pack)).await.unwrap_or_else(|_| Err("the keeper failed".into()))
    }

    /// An older keeper does not know this question: then it is the name that it remembers.
    async fn name(self: &Arc<Self>, last: String) -> String {
        match tokio::time::timeout(NAME, self.ask(Ask::Name, None)).await {
            Ok(Ok(Answer::Done(now))) => now,
            _ => last,
        }
    }

    pub async fn shown(self: &Arc<Self>) -> Shown {
        let (app, hosts, given, error) = match self.ask(Ask::State, None).await {
            Ok(Answer::State { app, hosts, given, .. }) => (app, hosts, given, None),
            Ok(Answer::Failed(why)) | Err(why) => (None, Vec::new(), Vec::new(), Some(why)),
            Ok(Answer::Done(_)) => (None, Vec::new(), Vec::new(), Some("the keeper answered something else".into())),
        };
        Shown { level: self.level, app, hosts, given, error }
    }
}

/// Whether this host can use it, so that nobody is asked to approve what cannot be done.
pub async fn state(State(hub): Shared, ConnectInfo(peer): From, headers: HeaderMap) -> Response {
    let host = match hub.host(&headers, peer).await {
        Ok((host, _)) => host,
        Err(status) => return status.into_response(),
    };
    let Some(module) = &hub.keeper else { return StatusCode::NOT_FOUND.into_response() };
    let Shown { app, hosts, given, error, .. } = module.shown().await;
    // Only what is of that host.
    let mine = |line: &String| line.split_once(' ').filter(|(of, _)| *of == host).map(|(_, repo)| repo.to_owned());
    let repos = given.iter().filter_map(mine).collect();
    Json(KeeperState { app: app.is_some(), host: hosts.contains(&host), repos, error }).into_response()
}

/// Takes an order to the keeper: the length of it, the order, and the pack.
pub async fn order(State(hub): Shared, ConnectInfo(peer): From, headers: HeaderMap, body: Body) -> Response {
    let host = match hub.host(&headers, peer).await {
        Ok((host, _)) => host,
        Err(status) => return status.into_response(),
    };
    let Some(module) = &hub.keeper else { return StatusCode::NOT_FOUND.into_response() };
    let no = |status: StatusCode, why: String| (status, Json(json!({ "why": why }))).into_response();
    let Ok(_room) = module.room.try_acquire() else {
        return no(StatusCode::TOO_MANY_REQUESTS, "the hub has too many pushes now: try again in a minute".into());
    };
    let got = tokio::time::timeout(WHOLE, receive(body, &module.data)).await;
    let (order, pack) = match got.unwrap_or_else(|_| Err("the push took too long to arrive".into())) {
        Ok(got) => got,
        Err(why) => return no(StatusCode::BAD_REQUEST, why),
    };
    let pack = match order.kind {
        OrderKind::Push => Some(pack),
        OrderKind::Access | OrderKind::Pull => None,
    };
    let (size, pack) = pack.map_or((None, None), |(file, size)| (Some(size), Some(file)));
    match module.ask(Ask::Order { order, pack: size }, pack).await {
        Ok(Answer::Done(said)) => Json(json!({ "said": said })).into_response(),
        Ok(Answer::Failed(why)) => no(StatusCode::UNPROCESSABLE_ENTITY, why),
        Ok(Answer::State { .. }) => no(StatusCode::BAD_GATEWAY, "the keeper answered something else".into()),
        Err(why) => {
            eprintln!("nedry-hub: an order of {host}: {why}");
            no(StatusCode::BAD_GATEWAY, why)
        }
    }
}

/// Takes a question about pull requests to the keeper, and its answer back. Nobody is asked: the keeper looks at who signed it.
pub async fn see(
    State(hub): Shared,
    ConnectInfo(peer): From,
    headers: HeaderMap,
    Json(question): Json<SealedQuestion>,
) -> Response {
    let host = match hub.host(&headers, peer).await {
        Ok((host, _)) => host,
        Err(status) => return status.into_response(),
    };
    let Some(module) = &hub.keeper else { return StatusCode::NOT_FOUND.into_response() };
    let no = |status: StatusCode, why: String| (status, Json(json!({ "why": why }))).into_response();
    let Ok(Ok(_room)) = tokio::time::timeout(TURN, module.questions.acquire()).await else {
        return no(StatusCode::TOO_MANY_REQUESTS, "the hub has too many questions now: try again in a minute".into());
    };
    match module.ask(Ask::See { question }, None).await {
        Ok(Answer::Done(said)) => ([(axum::http::header::CONTENT_TYPE, "application/json")], said).into_response(),
        Ok(Answer::Failed(why)) => no(StatusCode::UNPROCESSABLE_ENTITY, why),
        Ok(Answer::State { .. }) => no(StatusCode::BAD_GATEWAY, "the keeper answered something else".into()),
        Err(why) => {
            eprintln!("nedry-hub: a question of {host}: {why}");
            no(StatusCode::BAD_GATEWAY, why)
        }
    }
}

/// The pack goes to the disk as it comes: this program has little memory.
async fn receive(body: Body, folder: &Path) -> Result<(Order, (File, u64)), String> {
    let disk = |e: std::io::Error| format!("the push could not be kept: {e}");
    let name = folder.join(format!("pack-{}", nedry_core::random_id().ok_or("no randomness available")?));
    let mut file = File::options().read(true).write(true).create_new(true).mode(0o600).open(&name).map_err(disk)?;
    std::fs::remove_file(&name).map_err(disk)?;
    let (mut start, mut order, mut size) = (Vec::new(), None, 0u64);
    let mut parts = body.into_data_stream();
    while let Some(part) = tokio::time::timeout(PATIENCE, parts.next()).await.map_err(|_| "the push took too long to arrive")? {
        let part = part.map_err(|_| "the push did not arrive whole")?;
        let mut rest: &[u8] = &part;
        if order.is_none() {
            start.extend_from_slice(rest);
            let Some((length, after)) = start.split_first_chunk::<4>() else { continue };
            let length =
                usize::try_from(u32::from_be_bytes(*length)).ok().filter(|l| *l <= MAX_ORDER).ok_or("the order is too long")?;
            let Some((text, more)) = after.split_at_checked(length) else { continue };
            order = Some(serde_json::from_slice::<Order>(text).map_err(|_| "the order is not valid")?);
            rest = more;
        }
        size = size.saturating_add(u64::try_from(rest.len()).unwrap_or(u64::MAX));
        if size > MAX_PACK {
            return Err("the push is too big".into());
        }
        file.write_all(rest).map_err(disk)?;
        if order.is_some() {
            start.clear();
        }
    }
    file.rewind().map_err(disk)?;
    Ok((order.ok_or("the order did not arrive whole")?, (file, size)))
}

/// Where the owner makes the App. Only this page may send a form, and only to GitHub.
pub async fn page(State(hub): Shared, ConnectInfo(peer): From) -> Response {
    let Some(module) = &hub.keeper else { return StatusCode::NOT_FOUND.into_response() };
    if hub.viewer(peer).await.is_err() {
        return hub.for_viewers(peer, crate::list::Screen::Github { app: None, hosts: Vec::new() }).await;
    }
    let Shown { app, hosts, .. } = module.shown().await;
    let app = match app {
        Some(last) => Some(module.name(last).await),
        None => None,
    };
    hub.page.render_form(&crate::list::Screen::Github { app, hosts })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Code {
    code: String,
}

pub async fn make(State(hub): Shared, ConnectInfo(peer): From, headers: HeaderMap, Json(Code { code }): Json<Code>) -> Response {
    if !crate::list::from_our_page(&headers) || hub.viewer(peer).await.is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(module) = &hub.keeper else { return StatusCode::NOT_FOUND.into_response() };
    match module.ask(Ask::App { code }, None).await {
        Ok(Answer::Done(slug)) => Json(json!({ "slug": slug })).into_response(),
        Ok(Answer::Failed(why)) | Err(why) => {
            eprintln!("nedry-hub: no GitHub App: {why}");
            (StatusCode::BAD_GATEWAY, Json(json!({ "why": why }))).into_response()
        }
        Ok(Answer::State { .. }) => StatusCode::BAD_GATEWAY.into_response(),
    }
}
