//! A person with a passkey adds a host from the phone. The host shows a link with a secret, and the phone uses it to prove
//! to the host where the keys come from, so this hub cannot put others in their place without changing the page itself.

use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use nedry_approval::{Site, check_pairing};
use nedry_core::{Paired, Pairing, unb64, valid_name};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::history::What;
use crate::hosts::{Known, token};
use crate::identity::Peer;
use crate::list::from_our_page;
use crate::passkeys::seen_by_the_browser;
use crate::{Shared, lock};

const MAX_OPEN: usize = 20;
const LASTS: Duration = Duration::from_secs(900);
/// The terminal asks for the answer all the time. After this silence, somebody closed it.
const GONE: Duration = Duration::from_secs(10);
/// How long the phone waits for the terminal to take the answer and say what it did.
const DECIDE: Duration = Duration::from_secs(5);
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
    /// The terminal has the answer, so from now on only the host knows how it ends.
    taken: bool,
    /// What the host did with the answer, for the phone that waits.
    decided: Option<oneshot::Sender<Outcome>>,
    /// The device where somebody said yes.
    from: String,
}

impl Open {
    /// It can still be answered, and somebody waits for it.
    fn waits(&self) -> bool {
        self.answer.is_none() && self.since.elapsed() < LASTS && self.seen.elapsed() < GONE
    }
}

/// Only the host knows this, because it checks everything again.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Outcome {
    Added,
    /// It trusted that passkey already.
    Known,
    Refused,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    outcome: Outcome,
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
            .filter(|o| o.waits() && !o.pairing.page)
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
    // This hub cannot check the passkey of another page, so it only takes one for a host that is in already.
    let page = pairing.page;
    if page && !hub.hosts.is(&pairing.host, &known) {
        return StatusCode::FORBIDDEN;
    }
    let mut open = lock(&hub.pairings.open);
    open.retain(|o| o.since.elapsed() < LASTS && o.known.token() != known.token());
    if open.iter().any(|o| o.pairing.id == pairing.id) {
        return StatusCode::CONFLICT;
    }
    if open.len() >= MAX_OPEN {
        open.remove(0);
    }
    open.push(Open {
        pairing,
        known,
        device,
        since: Instant::now(),
        seen: Instant::now(),
        answer: None,
        taken: false,
        decided: None,
        from: String::new(),
    });
    drop(open);
    hub.refresh();
    let mut rang = lock(&hub.pairings.rang);
    if let Some(push) = &hub.push
        && !page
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
    let found = open.iter().find(|o| o.pairing.id == id && o.waits());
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
    let registered = hub.passkeys.find(&paired.passkey.assertion.credential_id);
    let (origin, rp_id) = seen_by_the_browser(&headers);
    let site = Site { origin: &origin, rp_id: &rp_id };
    // A block, so that nothing is locked while it waits.
    let outcome = {
        let mut open = lock(&hub.pairings.open);
        let found = open.iter_mut().find(|o| o.pairing.id == id && o.waits());
        let Some(o) = found else { return StatusCode::NOT_FOUND };
        let device = if o.pairing.page {
            here.name.clone()
        } else {
            let Some((device, registered)) = registered else { return StatusCode::FORBIDDEN };
            let same_keys = (&registered.es256, &registered.mldsa65) == (&paired.passkey.es256, &paired.passkey.mldsa65);
            let text = o.pairing.text(&rp_id, o.known.token());
            if !same_keys || check_pairing(&text, &paired.passkey, &o.pairing.approver, &site).is_err() {
                return StatusCode::FORBIDDEN;
            }
            device
        };
        if hub.hosts.taken(&o.pairing.host, &o.known) {
            return StatusCode::CONFLICT;
        }
        paired.device = device;
        o.answer = Some(paired);
        let (tell, outcome) = oneshot::channel();
        o.decided = Some(tell);
        o.from.clone_from(&here.name);
        outcome
    };
    match tokio::time::timeout(DECIDE, outcome).await {
        Ok(Ok(Outcome::Added)) => StatusCode::OK,
        Ok(Ok(Outcome::Known)) => StatusCode::ALREADY_REPORTED,
        Ok(Ok(Outcome::Refused)) => StatusCode::UNPROCESSABLE_ENTITY,
        // Nobody at the terminal any more: nothing was added anywhere.
        _ => {
            let mut open = lock(&hub.pairings.open);
            if open.iter().any(|o| o.pairing.id == id && o.taken) {
                // The host may say it later, and then it still counts.
                return StatusCode::ACCEPTED;
            }
            open.retain(|o| o.pairing.id != id);
            drop(open);
            hub.refresh();
            StatusCode::GATEWAY_TIMEOUT
        }
    }
}

/// The host has checked the answer and says what it did. Only then is it in: the phone may have left, and it does not matter.
pub async fn outcome(
    State(hub): Shared,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(Report { outcome }): Json<Report>,
) -> StatusCode {
    let Some(token) = token(&headers) else { return StatusCode::UNAUTHORIZED };
    let (now, _) = hub.newcomer(token, peer).await;
    let (host, known, device, tell, page) = {
        let mut open = lock(&hub.pairings.open);
        let found = open.iter_mut().find(|o| o.pairing.id == id && o.known == now && o.answer.is_some());
        let Some(o) = found else { return StatusCode::NOT_FOUND };
        let Some(tell) = o.decided.take() else { return StatusCode::CONFLICT };
        (o.pairing.host.clone(), o.known.clone(), o.from.clone(), tell, o.pairing.page)
    };
    if outcome != Outcome::Refused && !page {
        let what = match hub.hosts.welcome(&host, &known) {
            Ok(true) => Some(What::HostAdded),
            Ok(false) => (outcome == Outcome::Added).then_some(What::HostTrusts),
            Err(e) => {
                eprintln!("nedry-hub: {e}");
                let _ = tell.send(Outcome::Refused);
                return StatusCode::CONFLICT;
            }
        };
        if let Some(what) = what {
            hub.note(what, &host, &device);
        }
    }
    let _ = tell.send(outcome);
    StatusCode::OK
}

/// 202 means "not yet, ask again"; 410, that a newer link of the same host took its place; 404, that this hub does not
/// know it, for example because it has just started. Only for the host that started it.
pub async fn result(
    State(hub): Shared,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Option<Paired>>), StatusCode> {
    let token = token(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let mut open = lock(&hub.pairings.open);
    // Each host has one at most.
    let found = open.iter_mut().find(|o| o.known.token() == token && o.since.elapsed() < LASTS);
    let found = found.ok_or(StatusCode::NOT_FOUND)?;
    if found.pairing.id != id {
        return Err(StatusCode::GONE);
    }
    found.seen = Instant::now();
    let answer = found.answer.clone();
    found.taken = answer.is_some();
    Ok((if answer.is_some() { StatusCode::OK } else { StatusCode::ACCEPTED }, Json(answer)))
}
