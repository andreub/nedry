//! Which hosts may talk to this hub. A new one waits until the admin, on the hub's machine, accepts its code.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use nedry_approval::{Site, check_host_removal};
use nedry_core::{Fit, HostRemoval, HostReport, PROTOCOL_HEADER, Request, Speaks, hex, host_code, sha256, valid_name};
use serde::{Deserialize, Serialize};

use crate::history::What;
use crate::identity::Peer;
use crate::list::from_our_page;
use crate::passkeys::seen_by_the_browser;
use crate::push::write_private;
use crate::{Hub, Shared, lock};

const MAX_WAITING: usize = 20;
/// A host that is still there asks again every few seconds.
const FORGET: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Known {
    /// SHA-256 (hex) of its token.
    token: String,
    /// The only device that may use that token, if the identity provider knew it.
    node: Option<String>,
}

impl Known {
    pub fn token(&self) -> &str {
        &self.token
    }
}

struct Waiting {
    name: String,
    known: Known,
    device: String,
    seen: Instant,
}

#[derive(Default)]
pub struct Hosts {
    /// `None` without a data folder: then only the hosts of the configuration exist.
    file: Option<PathBuf>,
    known: Mutex<BTreeMap<String, Known>>,
    waiting: Mutex<Vec<Waiting>>,
    /// What each one says that it speaks. Only to show it and to refuse what would not work.
    speaks: Mutex<BTreeMap<String, Speaks>>,
    /// Wakes the open streams, so that the one of a removed host ends at once.
    pub removed: tokio::sync::Notify,
}

/// SHA-256 of the token of the call.
pub fn token(headers: &HeaderMap) -> Option<String> {
    let token = headers.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ")?;
    Some(hex(&sha256(&[token.as_bytes()])))
}

impl Hosts {
    pub fn load(data: Option<&Path>, fixed: BTreeMap<String, String>) -> Result<Self, String> {
        let file = data.map(|d| d.join("hosts.json"));
        let mut known: BTreeMap<String, Known> = match file.as_ref().map(std::fs::read) {
            Some(Ok(bytes)) => serde_json::from_slice(&bytes).map_err(|e| format!("hosts.json: {e}"))?,
            Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("hosts.json: {e}")),
            _ => BTreeMap::new(),
        };
        known.extend(fixed.into_iter().map(|(name, token)| (name, Known { token, node: None })));
        Ok(Hosts { file, known: Mutex::new(known), ..Hosts::default() })
    }

    fn save(&self, known: &BTreeMap<String, Known>) -> Result<(), String> {
        let file = self.file.as_ref().ok_or("this hub has no `data` folder")?;
        let text = serde_json::to_vec_pretty(known).map_err(|e| e.to_string())?;
        write_private(file, &text).map_err(|e| format!("hosts.json: {e}"))
    }

    pub fn is(&self, name: &str, wanted: &Known) -> bool {
        lock(&self.known).get(name) == Some(wanted)
    }

    pub fn knows(&self, name: &str) -> bool {
        lock(&self.known).contains_key(name)
    }

    /// What that host speaks, if it has called since the hub started.
    pub fn protocol(&self, name: &str) -> Option<u32> {
        lock(&self.speaks).get(name).map(|s| s.protocol)
    }

    fn accept(&self, name: &str, code: &str) -> Result<String, String> {
        let plain = |s: &str| s.chars().filter(char::is_ascii_hexdigit).collect::<String>().to_lowercase();
        let mut waiting = lock(&self.waiting);
        waiting.retain(|w| w.seen.elapsed() < FORGET);
        if !waiting.iter().any(|w| w.name == name) {
            return Err(format!("no host called {name} is waiting"));
        }
        let found = waiting.iter().position(|w| w.name == name && plain(&host_code(name, &w.known.token)) == plain(code));
        let Some(found) = found else {
            return Err(format!(
                "that is not the code of the {name} that is waiting. Do not accept it: read the code again on the host"
            ));
        };
        let mut known = lock(&self.known);
        if known.contains_key(name) {
            return Err(format!("there is already a host called {name}: remove it first"));
        }
        let mut next = known.clone();
        let new = waiting.swap_remove(found);
        next.insert(name.to_owned(), new.known.clone());
        self.save(&next)?;
        *known = next;
        waiting.retain(|w| w.name != name);
        Ok(match new.known.node {
            Some(_) => format!("{name} accepted. Its token only works from the device {}.", new.device),
            None => format!("{name} accepted. The hub does not know its device, so its token works from any."),
        })
    }

    /// Another host has that name.
    pub fn taken(&self, name: &str, new: &Known) -> bool {
        lock(&self.known).get(name).is_some_and(|old| old != new)
    }

    /// Somebody added it from the phone. False if it was in already, which is fine.
    pub fn welcome(&self, name: &str, new: &Known) -> Result<bool, String> {
        let mut known = lock(&self.known);
        match known.get(name) {
            Some(old) if old == new => return Ok(false),
            Some(_) => return Err(format!("there is already a host called {name}: remove it first")),
            None => {}
        }
        let mut next = known.clone();
        next.insert(name.to_owned(), new.clone());
        self.save(&next)?;
        *known = next;
        // `accept` takes them in the other order, so never both at once here.
        drop(known);
        lock(&self.waiting).retain(|w| w.name != name);
        Ok(true)
    }

    fn remove(&self, name: &str) -> Result<String, String> {
        let mut known = lock(&self.known);
        let mut next = known.clone();
        next.remove(name).ok_or(format!("no host called {name}"))?;
        self.save(&next)?;
        *known = next;
        Ok(format!("{name} removed. It cannot ask for anything any more."))
    }

    fn list(&self) -> String {
        let mut text = String::new();
        let speaks = lock(&self.speaks).clone();
        for (name, k) in lock(&self.known).iter() {
            let nedry = speaks.get(name).map_or(String::new(), |s| {
                let note = if s.fit() == Fit::Good { String::new() } else { format!(" ({})", hint(s.fit())) };
                format!("  Nedry {}{note}", s.version())
            });
            text += &format!("accepted  {name}  {}{nedry}\n", k.node.as_deref().unwrap_or("any device"));
        }
        for w in lock(&self.waiting).iter().filter(|w| w.seen.elapsed() < FORGET) {
            text += &format!("waiting   {}  {}  code {}\n", w.name, w.device, host_code(&w.name, &w.known.token));
        }
        if text.is_empty() { "no hosts yet".into() } else { text.trim_end().into() }
    }
}

/// Says in this answer what the hub speaks, and stops a host that would not understand it, or the other way round.
/// It proves nothing: whoever calls still needs its token, and every signature is checked as always.
pub async fn versions(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    // Only hosts have a token.
    if !request.headers().contains_key(header::AUTHORIZATION) {
        return next.run(request).await;
    }
    let mut answer = if spoken(request.headers()).fit().works() {
        next.run(request).await
    } else {
        // So that the settings say what happens to it.
        let _ = hub.host(request.headers(), peer).await;
        axum::response::IntoResponse::into_response(StatusCode::UPGRADE_REQUIRED)
    };
    if let Ok(says) = Speaks::this().to_string().parse() {
        answer.headers_mut().insert(PROTOCOL_HEADER, says);
    }
    answer
}

fn spoken(headers: &HeaderMap) -> Speaks {
    Speaks::read(headers.get(PROTOCOL_HEADER).and_then(|v| v.to_str().ok()))
}

fn hint(fit: Fit) -> &'static str {
    match fit {
        Fit::Good => "",
        Fit::Older => "old, but it works",
        Fit::TooOld => "too old for this hub: update it",
        Fit::TooNew => "too new for this hub: update the hub",
    }
}

/// What the settings show.
#[derive(Serialize)]
pub struct Shown {
    pub name: String,
    connected: bool,
    /// The IDs of the passkeys that it trusts, if it has said so.
    passkeys: Option<Vec<String>>,
    /// Its policy can be seen.
    policy: bool,
    /// Its policy is not the one of its folder.
    differs: bool,
    /// Its version, if it has called since the hub started.
    version: Option<String>,
    fit: Option<Fit>,
}

/// For a host: which ones there are and which version they have.
pub async fn all(State(hub): Shared, ConnectInfo(peer): ConnectInfo<Peer>, headers: HeaderMap) -> Result<Response, StatusCode> {
    hub.host(&headers, peer).await?;
    let hosts = hub.known_hosts().into_iter();
    let hosts = hosts.map(|h| HostReport { name: h.name, connected: h.connected, version: h.version });
    Ok(Json(hosts.collect::<Vec<_>>()).into_response())
}

impl Hub {
    pub fn known_hosts(&self) -> Vec<Shown> {
        let names: Vec<String> = lock(&self.hosts.known).keys().cloned().collect();
        let streams = lock(&self.streams);
        let speaks = lock(&self.hosts.speaks).clone();
        names
            .into_iter()
            .map(|name| Shown {
                connected: streams.get(&name).is_some_and(|s| !s.is_closed()),
                passkeys: self.held.of(&name),
                policy: self.policies.has(&name),
                differs: self.policies.differs(&name),
                version: speaks.get(&name).map(|s| s.version().to_owned()),
                fit: speaks.get(&name).map(Speaks::fit),
                name,
            })
            .collect()
    }

    /// For a request that updates Nedry: the version that is there now. Only for the page, which says from which one it goes.
    pub fn version_before(&self, request: &Request) -> Option<String> {
        match request.steps.first()?.argv.first()?.as_str() {
            "/usr/local/sbin/nedry-hub-update" => Some(env!("CARGO_PKG_VERSION").to_owned()),
            "/usr/local/sbin/nedry-update" => lock(&self.hosts.speaks).get(&request.host).map(|s| s.version().to_owned()),
            _ => None,
        }
    }

    /// `from` is the device where somebody did it, if it was not here.
    fn remove_host(&self, name: &str, from: &str) -> Result<String, String> {
        let done = self.hosts.remove(name)?;
        lock(&self.streams).remove(name);
        lock(&self.hosts.speaks).remove(name);
        self.removals.without(name);
        self.held.without(name);
        self.policies.without(name);
        self.asks_without(name);
        self.hosts.removed.notify_waiters();
        self.note(What::HostRemoved, name, from);
        Ok(done)
    }

    /// The host that owns the token, if it calls from its own device.
    pub async fn host(&self, headers: &HeaderMap, peer: Peer) -> Result<(String, Known), StatusCode> {
        let token = token(headers).ok_or(StatusCode::UNAUTHORIZED)?;
        let found = lock(&self.hosts.known).iter().find(|(_, k)| k.token == token).map(|(n, k)| (n.clone(), k.clone()));
        let (name, known) = found.ok_or(StatusCode::UNAUTHORIZED)?;
        if let Some(node) = &known.node
            && self.identity.identify(peer).await.is_none_or(|d| d.id != *node)
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        lock(&self.hosts.speaks).insert(name.clone(), spoken(headers));
        Ok((name, known))
    }

    /// A host with that token, and a name of its device that is safe in a terminal. If the token is of a host that is
    /// already in, it stays as it was accepted.
    pub async fn newcomer(&self, token: String, peer: Peer) -> (Known, String) {
        let device = self.identity.identify(peer).await;
        let (node, device) = device.map_or((None, "unknown device".to_owned()), |d| (Some(d.id), d.name));
        let device = device.chars().filter(|c| c.is_ascii_alphanumeric() || "-_. ".contains(*c)).take(64).collect();
        let old = lock(&self.hosts.known).values().find(|k| k.token == token).cloned();
        // A token that was accepted without a device keeps working without it, and with one only from that one.
        let same = old.filter(|k| k.node.is_none() || k.node == node);
        (same.unwrap_or(Known { token, node }), device)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Join {
    host: String,
}

/// Somebody removes a host from the settings. It needs a passkey that the host trusts. If it trusts none of the ones that
/// are here, any of them is good: nobody can approve anything there, and this is how it gets in again.
pub async fn remove(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    Json(removal): Json<HostRemoval>,
) -> StatusCode {
    if !from_our_page(&headers) {
        return StatusCode::FORBIDDEN;
    }
    let Ok(here) = hub.viewer(peer).await else { return StatusCode::FORBIDDEN };
    let (origin, rp_id) = seen_by_the_browser(&headers);
    let by = &removal.by;
    let Some((_, signer)) = hub.passkeys.find(&by.assertion.credential_id) else { return StatusCode::FORBIDDEN };
    let same_keys = (&signer.es256, &signer.mldsa65) == (&by.es256, &by.mldsa65);
    if !same_keys || check_host_removal(&removal, &Site { origin: &origin, rp_id: &rp_id }).is_err() {
        return StatusCode::FORBIDDEN;
    }
    let held = hub.held.of(&removal.host).unwrap_or_default();
    if held.iter().any(|id| hub.passkeys.find(id).is_some()) && !held.contains(&by.assertion.credential_id) {
        return StatusCode::FORBIDDEN;
    }
    match hub.remove_host(&removal.host, &here.name) {
        Ok(_) => StatusCode::OK,
        Err(_) => StatusCode::NOT_FOUND,
    }
}

/// A host that is not known asks to be accepted. It gets nothing until then.
pub async fn join(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    Json(Join { host: name }): Json<Join>,
) -> StatusCode {
    let Some(token) = token(&headers) else { return StatusCode::UNAUTHORIZED };
    if hub.hosts.file.is_none() || !valid_name(&name) {
        return StatusCode::BAD_REQUEST;
    }
    let (new, device) = hub.newcomer(token, peer).await;
    let mut waiting = lock(&hub.hosts.waiting);
    waiting.retain(|w| w.seen.elapsed() < FORGET && w.known.token != new.token);
    if waiting.len() >= MAX_WAITING {
        waiting.remove(0);
    }
    waiting.push(Waiting { name, known: new, device, seen: Instant::now() });
    StatusCode::ACCEPTED
}

/// Orders of the admin, through a socket that only the hub's user and root can open. One line in, the answer out.
pub fn admin(hub: Arc<Hub>, data: &Path) -> std::io::Result<()> {
    let path = data.join("admin.sock");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600))?;
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let Ok(line) = nedry_http::read_line(&mut BufReader::new(&stream), 4096) else { continue };
            let words: Vec<&str> = line.split(' ').collect();
            let answer = match words.as_slice() {
                ["list"] => Ok(hub.hosts.list()),
                ["accept", name, code @ ..] => {
                    hub.hosts.accept(name, &code.concat()).inspect(|_| hub.note(What::HostAdded, name, ""))
                }
                ["remove", name] => hub.remove_host(name, ""),
                ["passkey", "list"] => Ok(hub.list_passkeys()),
                ["passkey", "remove", id] => hub.drop_passkey(id),
                _ => Err(USAGE.into()),
            };
            let text = match answer {
                Ok(text) => format!("ok\n{text}\n"),
                Err(text) => format!("error\n{text}\n"),
            };
            let _ = stream.write_all(text.as_bytes());
        }
    });
    Ok(())
}

pub const USAGE: &str = "\
nedry-hub host list
nedry-hub host accept NAME CODE      CODE as `nedry host` shows it on that host
nedry-hub host remove NAME
nedry-hub passkey list
nedry-hub passkey remove ID          for a lost one; otherwise use the settings page
nedry-hub access-page                print the page that gives access to repositories, to serve it on its own address
nedry-hub version | help
The configuration is NEDRY_HUB_CONFIG, or /etc/nedry-hub/hub.yaml";

/// `nedry-hub host …` and `nedry-hub passkey …`, next to the running hub.
pub fn command(data: &Path, words: &[String]) -> i32 {
    if words.is_empty() {
        eprintln!("{USAGE}");
        return 2;
    }
    let ask = || -> std::io::Result<(bool, String)> {
        let mut stream = UnixStream::connect(data.join("admin.sock"))?;
        stream.write_all(format!("{}\n", words.join(" ").replace('\n', " ")).as_bytes())?;
        let mut lines = BufReader::new(stream).lines();
        let good = lines.next().transpose()?.as_deref() == Some("ok");
        Ok((good, lines.collect::<Result<Vec<_>, _>>()?.join("\n")))
    };
    match ask() {
        Ok((true, text)) => {
            println!("{text}");
            0
        }
        Ok((false, text)) => {
            eprintln!("{text}");
            1
        }
        Err(e) => {
            eprintln!("cannot talk to the hub: {e}. Is it running, and are you its user or root?");
            1
        }
    }
}
