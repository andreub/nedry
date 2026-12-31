//! The weak GitHub App, that the owner makes from the page of this hub. A host gets a token of it for one repository, only for a push that was approved here, and once.
//!
//! The token cannot write code: it starts the gate of the repository, which checks the approval again. See `docs/design.md`.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use axum::Json;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use nedry_core::{Push, b64};
use nedry_http::{Client, ClientTls};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::push::write_private;
use crate::{From, Phase, Shared, lock};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ANSWER: usize = 256 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// With these two, the app is one that somebody made by hand. Without them, the one that was made from the page.
    app_id: Option<u64>,
    /// The private key that GitHub gives for the app, a PEM file.
    key: Option<PathBuf>,
    #[serde(default = "api")]
    api: String,
    #[serde(default = "crate::push::system_ca")]
    ca: String,
}

fn api() -> String {
    "https://api.github.com".into()
}

impl Default for Config {
    fn default() -> Self {
        Config { app_id: None, key: None, api: api(), ca: crate::push::system_ca() }
    }
}

/// How to reach GitHub.
#[derive(Clone)]
struct Api {
    tls: Arc<ClientTls>,
    name: String,
    address: String,
    base: String,
}

pub struct App {
    id: u64,
    key: RsaKeyPair,
    api: Api,
}

/// What GitHub gives for a new app. It is kept in the data of this hub.
#[derive(Serialize, Deserialize)]
struct Made {
    id: u64,
    slug: String,
    pem: String,
}

/// The app, if there is one, and where to make it.
pub struct GitHub {
    api: Option<Api>,
    file: Option<PathBuf>,
    now: Mutex<Option<Arc<App>>>,
}

fn read(path: &std::path::Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

type Result<T> = std::result::Result<T, String>;

impl GitHub {
    pub fn load(config: Option<Config>, data: Option<&std::path::Path>) -> Result<GitHub> {
        // A hub that never made an app starts all the same if the certificates of the system are not there.
        let given = config.is_some();
        let config = config.unwrap_or_default();
        let api = match Api::load(&config) {
            Ok(api) => Some(api),
            Err(e) if given => return Err(e),
            Err(_) => None,
        };
        let file = data.map(|d| d.join("github-app.json"));
        let by_hand = match (config.app_id, &config.key) {
            (Some(id), Some(key)) => Some((id, read(key)?)),
            (None, None) => None,
            _ => return Err("hub.yaml: `github` needs both `app_id` and `key`, or none of them".into()),
        };
        let made = || match file.as_deref().map(std::fs::read) {
            Some(Ok(bytes)) => {
                let made: Made = serde_json::from_slice(&bytes).map_err(|e| format!("github-app.json: {e}"))?;
                Ok(Some((made.id, made.pem.into_bytes())))
            }
            Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("github-app.json: {e}")),
            _ => Ok(None),
        };
        let found = if by_hand.is_some() { by_hand } else { made()? };
        let now = match (found, &api) {
            (Some((id, pem)), Some(api)) => Some(Arc::new(App::new(id, pem, api.clone())?)),
            (Some(_), None) => return Err("there is a GitHub App, but no certificates to talk to GitHub".into()),
            (None, _) => None,
        };
        Ok(GitHub { api, file, now: Mutex::new(now) })
    }

    pub fn app(&self) -> Option<Arc<App>> {
        lock(&self.now).clone()
    }

    /// `code` comes from GitHub, through the phone, and is good once. The key goes from GitHub to this hub and nowhere else.
    fn make(&self, code: &str) -> Result<String> {
        let api = self.api.as_ref().ok_or("this hub has no certificates to talk to GitHub")?;
        let file = self.file.as_ref().ok_or("this hub has no `data` folder")?;
        let made = api.call(None, "POST", &format!("/app-manifests/{code}/conversions"), b"")?;
        let made: Made = serde_json::from_value(made).map_err(|_| "GitHub answered something else")?;
        let app = App::new(made.id, made.pem.clone().into_bytes(), api.clone())?;
        let mut now = lock(&self.now);
        if now.is_some() {
            return Err("there is an app already".into());
        }
        let bytes = serde_json::to_vec(&made).map_err(|e| e.to_string())?;
        write_private(file, &bytes).map_err(|e| format!("{}: {e}", file.display()))?;
        *now = Some(Arc::new(app));
        Ok(made.slug)
    }
}

impl App {
    fn new(id: u64, pem: Vec<u8>, api: Api) -> Result<App> {
        let text = String::from_utf8(pem).map_err(|_| "the key of the GitHub App is not a PEM file")?;
        let inside: String = text.lines().map(str::trim).filter(|l| !l.starts_with("-----")).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(inside)
            .map_err(|_| "the key of the GitHub App is not a PEM file")?;
        // GitHub gives the older form.
        let key = RsaKeyPair::from_der(&der).or_else(|_| RsaKeyPair::from_pkcs8(&der));
        let key = key.map_err(|_| "the key of the GitHub App is not an RSA key")?;
        Ok(App { id, key, api })
    }

    /// What proves to GitHub that this is the app, for a few minutes.
    fn proof(&self, now: u64) -> Result<String> {
        let part = |v: Value| b64(v.to_string().as_bytes());
        // A minute back, for a clock that is ahead of the one of GitHub.
        let claims = json!({ "iat": now.saturating_sub(60), "exp": now.saturating_add(300), "iss": self.id.to_string() });
        let text = format!("{}.{}", part(json!({ "alg": "RS256", "typ": "JWT" })), part(claims));
        let mut signature = vec![0; self.key.public_modulus_len()];
        let signed = self.key.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), text.as_bytes(), &mut signature);
        signed.map_err(|_| "the key of the GitHub App does not sign")?;
        Ok(format!("{text}.{}", b64(&signature)))
    }

    /// For that repository only, and only for what a push needs.
    fn token(&self, push: &Push) -> Result<String> {
        let (owner, name) = (push.repo.owner(), push.repo.name());
        let proof = self.proof(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()))?;
        let found = self.api.call(Some(&proof), "GET", &format!("/repos/{owner}/{name}/installation"), b"")?;
        let id = found.get("id").and_then(Value::as_u64).ok_or("GitHub answered something else")?;
        let mut permissions = json!({ "actions": "write", "deployments": "write" });
        if let (true, Some(all)) = (push.pull_request, permissions.as_object_mut()) {
            all.insert("pull_requests".into(), "write".into());
        }
        let wanted = json!({ "repositories": [name], "permissions": permissions });
        let path = format!("/app/installations/{id}/access_tokens");
        let made = self.api.call(Some(&proof), "POST", &path, wanted.to_string().as_bytes())?;
        made.get("token").and_then(Value::as_str).map(str::to_owned).ok_or_else(|| "GitHub answered something else".into())
    }
}

impl Api {
    fn load(config: &Config) -> Result<Api> {
        let (name, address, base) = nedry_http::parse_url(&config.api)?;
        let tls = nedry_http::github_config(&read(config.ca.as_ref())?).map_err(|e| e.to_string())?;
        Ok(Api { tls, name, address, base: base.trim_end_matches('/').into() })
    }

    fn call(&self, proof: Option<&str>, method: &str, path: &str, body: &[u8]) -> Result<Value> {
        let client = Client {
            tls: self.tls.clone(),
            name: self.name.clone(),
            address: self.address.clone(),
            token: proof.map(Into::into),
            says: Some(("User-Agent", "nedry".into())),
        };
        let path = format!("{}{path}", self.base);
        let extra = [("Accept", "application/vnd.github+json"), ("X-GitHub-Api-Version", "2022-11-28")];
        let answer = client.send_reusing(&mut None, TIMEOUT, method, &path, &extra, body, MAX_ANSWER);
        let answer = answer.map_err(|e| format!("GitHub cannot be reached: {e}"))?;
        match answer.status {
            200..=299 => serde_json::from_slice(&answer.body).map_err(|_| "GitHub answered something else".into()),
            404 => Err("the GitHub App of Nedry has no access to that repository".into()),
            status => Err(format!("GitHub answered {status}")),
        }
    }
}

/// Whether there is an app, so that nobody is asked to approve what cannot be done.
pub async fn ready(State(hub): Shared, ConnectInfo(peer): From, headers: HeaderMap) -> StatusCode {
    match hub.host(&headers, peer).await {
        Ok(_) if hub.github.app().is_some() => StatusCode::NO_CONTENT,
        Ok(_) => StatusCode::NOT_FOUND,
        Err(status) => status,
    }
}

/// Where the owner makes the app. Only this page may send a form, and only to GitHub.
pub async fn page(State(hub): Shared, ConnectInfo(peer): From) -> Response {
    let ready = hub.github.app().is_some();
    match hub.viewer(peer).await {
        Ok(_) => hub.page.render_form(&crate::list::Screen::Github { ready }),
        Err(_) => hub.for_viewers(peer, crate::list::Screen::Github { ready }).await,
    }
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
    // It goes in an address.
    if code.is_empty() || code.len() > 200 || !code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if hub.github.app().is_some() {
        return StatusCode::CONFLICT.into_response();
    }
    let made = tokio::task::spawn_blocking(move || hub.github.make(&code)).await;
    match made.unwrap_or_else(|_| Err("it failed".into())) {
        Ok(slug) => Json(json!({ "slug": slug })).into_response(),
        Err(why) => {
            eprintln!("nedry-hub: no GitHub App: {why}");
            (StatusCode::BAD_GATEWAY, Json(json!({ "why": why }))).into_response()
        }
    }
}

/// The token for a push of that host. A second time there is none.
pub async fn token(State(hub): Shared, ConnectInfo(peer): From, Path(id): Path<String>, headers: HeaderMap) -> Response {
    let host = match hub.host(&headers, peer).await {
        Ok((host, _)) => host,
        Err(status) => return status.into_response(),
    };
    let Some(app) = hub.github.app() else { return StatusCode::NOT_FOUND.into_response() };
    let push: Option<Push> = lock(&hub.requests).get_mut(&id).filter(|e| e.host == host).and_then(|e| {
        let open = matches!(e.phase(), Phase::Answered | Phase::Running);
        // Only what a push has. The mark goes with it, also if GitHub fails.
        let push = serde_json::from_slice(&e.bytes).ok()?;
        (std::mem::take(&mut e.approved) && open).then_some(push)
    });
    let Some(push) = push else { return StatusCode::FORBIDDEN.into_response() };
    let made = tokio::task::spawn_blocking(move || app.token(&push)).await;
    match made.unwrap_or_else(|_| Err("it failed".into())) {
        Ok(token) => Json(json!({ "token": token })).into_response(),
        Err(why) => {
            eprintln!("nedry-hub: no token for a push: {why}");
            (StatusCode::BAD_GATEWAY, Json(json!({ "why": why }))).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};

    #[test]
    fn github_can_check_who_asks() {
        let key = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let public = key.public_key().as_ref().to_vec();
        let der = AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&key).unwrap();
        let dir = std::env::temp_dir().join(format!("nedry-app-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pem = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
        std::fs::write(dir.join("key"), format!("-----BEGIN PRIVATE KEY-----\n{pem}\n-----END PRIVATE KEY-----\n")).unwrap();
        std::fs::write(dir.join("ca"), "").unwrap();
        let config = |key: &str| Config {
            app_id: Some(7),
            key: Some(dir.join(key)),
            api: "https://api.example/v3/".into(),
            ca: dir.join("ca").display().to_string(),
        };
        let load = |config| GitHub::load(Some(config), None);
        assert!(
            load(config("ca")).is_err()
                && load(config("nothing")).is_err()
                && load(Config { key: None, ..config("key") }).is_err()
        );
        let app = load(config("key")).ok().unwrap().app().unwrap();
        assert_eq!((app.api.base.as_str(), app.api.address.as_str()), ("/v3", "api.example:443"));
        std::fs::remove_dir_all(&dir).unwrap();

        let proof = app.proof(1000).unwrap();
        let (text, signature) = proof.rsplit_once('.').unwrap();
        let signature = nedry_core::unb64(signature).unwrap();
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &public).verify(text.as_bytes(), &signature).unwrap();
        let claims: Value = serde_json::from_slice(&nedry_core::unb64(text.split_once('.').unwrap().1).unwrap()).unwrap();
        assert_eq!(claims, json!({ "iat": 940, "exp": 1300, "iss": "7" }));
    }
}
