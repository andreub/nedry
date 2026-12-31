//! The weak GitHub App. A host gets a token of it for one repository, only for a push that was approved here, and once.
//!
//! The token cannot write code: it starts the gate of the repository, which checks the approval again. See `docs/design.md`.

use std::path::PathBuf;
use std::sync::Arc;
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
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{From, Phase, Shared, lock};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ANSWER: usize = 256 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    app_id: u64,
    /// The private key that GitHub gives for the app, a PEM file.
    key: PathBuf,
    #[serde(default = "api")]
    api: String,
    #[serde(default = "crate::push::system_ca")]
    ca: String,
}

fn api() -> String {
    "https://api.github.com".into()
}

pub struct App {
    id: u64,
    key: RsaKeyPair,
    tls: Arc<ClientTls>,
    name: String,
    address: String,
    base: String,
}

type Result<T> = std::result::Result<T, String>;

impl App {
    pub fn load(config: Config) -> Result<App> {
        let file = |path: &std::path::Path| std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
        let text = String::from_utf8(file(&config.key)?).map_err(|_| "the key of the GitHub App is not a PEM file")?;
        let inside: String = text.lines().map(str::trim).filter(|l| !l.starts_with("-----")).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(inside)
            .map_err(|_| "the key of the GitHub App is not a PEM file")?;
        // GitHub gives the older form.
        let key = RsaKeyPair::from_der(&der).or_else(|_| RsaKeyPair::from_pkcs8(&der));
        let key = key.map_err(|_| "the key of the GitHub App is not an RSA key")?;
        let (name, address, base) = nedry_http::parse_url(&config.api)?;
        let tls = nedry_http::github_config(&file(config.ca.as_ref())?).map_err(|e| e.to_string())?;
        Ok(App { id: config.app_id, key, tls, name, address, base: base.trim_end_matches('/').into() })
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

    fn call(&self, proof: &str, method: &str, path: &str, body: &[u8]) -> Result<Value> {
        let client = Client {
            tls: self.tls.clone(),
            name: self.name.clone(),
            address: self.address.clone(),
            token: Some(proof.into()),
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

    /// For that repository only, and only for what a push needs.
    fn token(&self, push: &Push) -> Result<String> {
        let (owner, name) = (push.repo.owner(), push.repo.name());
        let proof = self.proof(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()))?;
        let found = self.call(&proof, "GET", &format!("/repos/{owner}/{name}/installation"), b"")?;
        let id = found.get("id").and_then(Value::as_u64).ok_or("GitHub answered something else")?;
        let mut permissions = json!({ "actions": "write", "deployments": "write" });
        if let (true, Some(all)) = (push.pull_request, permissions.as_object_mut()) {
            all.insert("pull_requests".into(), "write".into());
        }
        let wanted = json!({ "repositories": [name], "permissions": permissions });
        let path = format!("/app/installations/{id}/access_tokens");
        let made = self.call(&proof, "POST", &path, wanted.to_string().as_bytes())?;
        made.get("token").and_then(Value::as_str).map(str::to_owned).ok_or_else(|| "GitHub answered something else".into())
    }
}

/// Whether there is an app, so that nobody is asked to approve what cannot be done.
pub async fn ready(State(hub): Shared, ConnectInfo(peer): From, headers: HeaderMap) -> StatusCode {
    match hub.host(&headers, peer).await {
        Ok(_) if hub.github.is_some() => StatusCode::NO_CONTENT,
        Ok(_) => StatusCode::NOT_FOUND,
        Err(status) => status,
    }
}

/// The token for a push of that host. A second time there is none.
pub async fn token(State(hub): Shared, ConnectInfo(peer): From, Path(id): Path<String>, headers: HeaderMap) -> Response {
    let host = match hub.host(&headers, peer).await {
        Ok((host, _)) => host,
        Err(status) => return status.into_response(),
    };
    let Some(app) = hub.github.clone() else { return StatusCode::NOT_FOUND.into_response() };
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
            app_id: 7,
            key: dir.join(key),
            api: "https://api.example/v3/".into(),
            ca: dir.join("ca").display().to_string(),
        };
        assert!(App::load(config("ca")).is_err() && App::load(config("nothing")).is_err());
        let app = App::load(config("key")).unwrap();
        assert_eq!((app.base.as_str(), app.address.as_str()), ("/v3", "api.example:443"));
        std::fs::remove_dir_all(&dir).unwrap();

        let proof = app.proof(1000).unwrap();
        let (text, signature) = proof.rsplit_once('.').unwrap();
        let signature = nedry_core::unb64(signature).unwrap();
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &public).verify(text.as_bytes(), &signature).unwrap();
        let claims: Value = serde_json::from_slice(&nedry_core::unb64(text.split_once('.').unwrap().1).unwrap()).unwrap();
        assert_eq!(claims, json!({ "iat": 940, "exp": 1300, "iss": "7" }));
    }
}
