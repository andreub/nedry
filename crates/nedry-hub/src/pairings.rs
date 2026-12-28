//! A person with a passkey adds a host from the phone. The host shows a link with a secret, and the phone uses it to prove
//! to the host where the keys come from, so this hub cannot put others in their place without changing the page itself.

use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use nedry_approval::{Site, check_pairing};
use nedry_core::{Paired, Pairing, unb64, valid_name};
use serde::Serialize;

use crate::history::What;
use crate::hosts::{Known, token};
use crate::identity::Peer;
use crate::list::from_our_page;
use crate::passkeys::seen_by_the_browser;
use crate::{Shared, lock};

const MAX_OPEN: usize = 20;
const LASTS: Duration = Duration::from_secs(900);
/// The terminal asks for the answer all the time. After this silence, somebody closed it.
const GONE: Duration = Duration::from_secs(20);
/// Anybody who reaches the hub can start one, so they do not ring more often than this.
const QUIET: Duration = Duration::from_secs(5);

struct Open {
    pairing: Pairing,
    known: Known,
    device: String,
    since: Instant,
    /// Last time that the terminal asked.
    seen: Instant,
    answer: Option<Paired>,
}

#[derive(Default)]
pub struct Pairings {
    open: Mutex<Vec<Open>>,
    rang: Mutex<Option<Instant>>,
}

/// A host that shows its QR code now. The link itself has a secret that this hub does not know.
#[derive(Serialize)]
pub struct Joining {
    id: String,
    host: String,
    device: String,
    expires_at: u64,
}

impl Pairings {
    pub fn joining(&self) -> Vec<Joining> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let left = |o: &Open| LASTS.saturating_sub(o.since.elapsed()).as_secs();
        lock(&self.open)
            .iter()
            .filter(|o| o.answer.is_none() && left(o) > 0 && o.seen.elapsed() < GONE)
            .map(|o| Joining {
                id: o.pairing.id.clone(),
                host: o.pairing.host.clone(),
                device: o.device.clone(),
                expires_at: now.saturating_add(left(o)),
            })
            .collect()
    }
}

/// The host starts it, also before this hub has accepted it.
pub async fn start(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    headers: HeaderMap,
    Json(pairing): Json<Pairing>,
) -> StatusCode {
    let Some(token) = token(&headers) else { return StatusCode::UNAUTHORIZED };
    let id_ok = unb64(&pairing.id).is_some_and(|id| id.len() == 32);
    if !id_ok || !valid_name(&pairing.host) || !valid_name(&pairing.approver) {
        return StatusCode::BAD_REQUEST;
    }
    let (known, device) = hub.newcomer(token, peer).await;
    let mut open = lock(&hub.pairings.open);
    open.retain(|o| o.since.elapsed() < LASTS && o.known.token() != known.token());
    if open.iter().any(|o| o.pairing.id == pairing.id) {
        return StatusCode::CONFLICT;
    }
    if open.len() >= MAX_OPEN {
        open.remove(0);
    }
    open.push(Open { pairing, known, device, since: Instant::now(), seen: Instant::now(), answer: None });
    drop(open);
    hub.refresh();
    let mut rang = lock(&hub.pairings.rang);
    if let Some(push) = &hub.push
        && rang.is_none_or(|t| t.elapsed() > QUIET)
    {
        *rang = Some(Instant::now());
        push.joining();
    }
    StatusCode::ACCEPTED
}

/// What the phone shows and signs.
#[derive(Serialize)]
pub struct Asked {
    #[serde(flatten)]
    pairing: Pairing,
    token: String,
    device: String,
    /// This hub has accepted the host already: only the passkey is new.
    member: bool,
}

pub async fn show(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(id): Path<String>,
) -> Result<Json<Asked>, StatusCode> {
    hub.viewer(peer).await.map_err(|_| StatusCode::FORBIDDEN)?;
    let open = lock(&hub.pairings.open);
    let found = open.iter().find(|o| o.pairing.id == id && o.since.elapsed() < LASTS && o.answer.is_none());
    let o = found.ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(Asked {
        pairing: o.pairing.clone(),
        token: o.known.token().to_owned(),
        device: o.device.clone(),
        member: hub.hosts.is(&o.pairing.host, &o.known),
    }))
}

/// The person said yes, with a passkey of this hub. The host checks everything again, and the secret of the link.
pub async fn answer(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(mut paired): Json<Paired>,
) -> StatusCode {
    if !from_our_page(&headers) {
        return StatusCode::FORBIDDEN;
    }
    let Ok(here) = hub.viewer(peer).await else { return StatusCode::FORBIDDEN };
    let Some((device, registered)) = hub.passkeys.find(&paired.passkey.assertion.credential_id) else {
        return StatusCode::FORBIDDEN;
    };
    let (origin, rp_id) = seen_by_the_browser(&headers);
    let site = Site { origin: &origin, rp_id: &rp_id };
    let mut open = lock(&hub.pairings.open);
    let found = open.iter_mut().find(|o| o.pairing.id == id && o.since.elapsed() < LASTS && o.answer.is_none());
    let Some(o) = found else { return StatusCode::NOT_FOUND };
    let same_keys = (&registered.es256, &registered.mldsa65) == (&paired.passkey.es256, &paired.passkey.mldsa65);
    let text = o.pairing.text(&rp_id, o.known.token());
    if !same_keys || check_pairing(&text, &paired.passkey, &o.pairing.approver, &site).is_err() {
        return StatusCode::FORBIDDEN;
    }
    let what = match hub.hosts.welcome(&o.pairing.host, &o.known) {
        Ok(true) => What::HostAdded,
        Ok(false) => What::HostTrusts,
        Err(e) => {
            eprintln!("nedry-hub: {e}");
            return StatusCode::CONFLICT;
        }
    };
    paired.device = device;
    o.answer = Some(paired);
    let host = o.pairing.host.clone();
    drop(open);
    hub.note(what, &host, &here.name);
    StatusCode::OK
}

/// 202 means "not yet, ask again". Only for the host that started it.
pub async fn result(
    State(hub): Shared,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Option<Paired>>), StatusCode> {
    let token = token(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let mut open = lock(&hub.pairings.open);
    let found = open.iter_mut().find(|o| o.pairing.id == id && o.known.token() == token && o.since.elapsed() < LASTS);
    let found = found.ok_or(StatusCode::NOT_FOUND)?;
    found.seen = Instant::now();
    let answer = found.answer.clone();
    Ok((if answer.is_some() { StatusCode::OK } else { StatusCode::ACCEPTED }, Json(answer)))
}
