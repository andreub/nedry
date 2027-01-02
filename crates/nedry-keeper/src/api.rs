//! The API of GitHub over HTTPS, as the App of the keeper.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use base64::Engine;
use nedry_core::b64;
use nedry_http::{Client, ClientTls, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::github::{As, Calls, plain};

type Result<T> = std::result::Result<T, String>;
const TIMEOUT: Duration = Duration::from_secs(20);
/// The longest that one answer takes, whole.
const WHOLE: Duration = Duration::from_secs(40);
/// A page of 100 long comments fits. What is kept of it is much less.
const MAX_ANSWER: usize = 8 * 1024 * 1024;

/// What GitHub gives for a new app. It is kept in the folder of the keeper, and nowhere else.
#[derive(Serialize, Deserialize)]
struct Made {
    id: u64,
    slug: String,
    pem: String,
}

struct App {
    id: u64,
    slug: String,
    key: RsaKeyPair,
}

pub struct Api {
    tls: Arc<ClientTls>,
    name: String,
    address: String,
    base: String,
    file: PathBuf,
    app: Mutex<Option<Arc<App>>>,
}

impl Api {
    /// `ca` has the certificates that are good for `url`.
    pub fn load(data: &Path, url: &str, ca: &Path) -> Result<Api> {
        let (name, address, base) = nedry_http::parse_url(url)?;
        let ca = std::fs::read(ca).map_err(|e| format!("{}: {e}", ca.display()))?;
        let tls = nedry_http::github_config(&ca).map_err(|e| e.to_string())?;
        let file = data.join("github-app.json");
        let app = match std::fs::read(&file) {
            Ok(bytes) => {
                let made: Made = serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", file.display()))?;
                Some(Arc::new(App::new(made)?))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("{}: {e}", file.display())),
        };
        Ok(Api { tls, name, address, base: base.trim_end_matches('/').into(), file, app: Mutex::new(app) })
    }

    fn app(&self) -> Option<Arc<App>> {
        self.app.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// The name of the App at GitHub, if there is one.
    pub fn slug(&self) -> Option<String> {
        self.app().map(|a| a.slug.clone())
    }

    /// The name that the App has now: its owner can change it at GitHub, which tells nobody. The new one is kept.
    pub fn name(&self) -> Result<String> {
        let app = self.app().ok_or("there is no App")?;
        let (status, said) = self.call(As::App, "GET", "/app", &Value::Null)?;
        if status != 200 {
            return Err(format!("GitHub answered {status}"));
        }
        let now = named(&said, app.id).ok_or("GitHub answered something else")?;
        if now == app.slug {
            return Ok(now);
        }
        let mut kept = self.app.lock().unwrap_or_else(PoisonError::into_inner);
        let bytes = std::fs::read(&self.file).map_err(|e| format!("{}: {e}", self.file.display()))?;
        let mut made: Made = serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", self.file.display()))?;
        if made.id != app.id {
            return Err("the App is another one now".into());
        }
        made.slug = now.clone();
        let bytes = serde_json::to_vec(&made).map_err(|e| e.to_string())?;
        let new = App::new(made)?;
        crate::write_private(&self.file, &bytes)?;
        *kept = Some(Arc::new(new));
        Ok(now)
    }

    /// `code` comes from GitHub, through the phone, and is good once. There is only one App: to make another, the owner removes
    /// the file of this one.
    pub fn make(&self, code: &str) -> Result<String> {
        if code.is_empty() || code.len() > 200 || !code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err("that is not a code of GitHub".into());
        }
        let mut app = self.app.lock().unwrap_or_else(PoisonError::into_inner);
        if app.is_some() {
            return Err("there is an App already".into());
        }
        let (status, said) = self.send(None, "POST", &format!("/app-manifests/{code}/conversions"), &Value::Null)?;
        if status != 201 {
            return Err(format!("GitHub answered {status}"));
        }
        let made: Made = serde_json::from_value(said).map_err(|_| "GitHub answered something else")?;
        let bytes = serde_json::to_vec(&made).map_err(|e| e.to_string())?;
        let new = App::new(made)?;
        crate::write_private(&self.file, &bytes)?;
        let slug = new.slug.clone();
        *app = Some(Arc::new(new));
        Ok(slug)
    }

    fn ask(&self, token: Option<String>, method: &str, path: &str, body: &Value) -> Result<Response> {
        let client = Client {
            tls: self.tls.clone(),
            name: self.name.clone(),
            address: self.address.clone(),
            token,
            says: Some(("User-Agent", "nedry".into())),
        };
        let path = format!("{}{path}", self.base);
        let extra = [("Accept", "application/vnd.github+json"), ("X-GitHub-Api-Version", "2022-11-28")];
        let body = if body.is_null() { Vec::new() } else { body.to_string().into_bytes() };
        let answer = fetch(&client, WHOLE, method, &path, &extra, &body, MAX_ANSWER);
        answer.map_err(|e| format!("GitHub did not answer: {e}"))
    }

    fn send(&self, token: Option<String>, method: &str, path: &str, body: &Value) -> Result<(u16, Value)> {
        let answer = self.ask(token, method, path, body)?;
        let wait = match answer.status {
            403 | 429 => {
                let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
                let header = |name: &str| answer.head.header(name);
                let all = ["retry-after", "x-ratelimit-resource", "x-ratelimit-remaining", "x-ratelimit-reset"];
                let all: Vec<String> = all.iter().filter_map(|n| header(n).map(|v| format!("{n}: {}", plain(v)))).collect();
                // Without this nobody can tell a limit from a permission that is missing.
                println!("nedry-keeper: GitHub refused {method}: {} {}", answer.status, all.join(", "));
                wait(header, now)
            }
            _ => None,
        };
        read(answer.status, &answer.body, wait)
    }
}

/// One request, which ends in `time` also if the answer comes little by little.
fn fetch(
    client: &Client,
    time: Duration,
    method: &str,
    path: &str,
    extra: &[(&str, &str)],
    body: &[u8],
    max: usize,
) -> std::io::Result<Response> {
    let mut open = client.connect(TIMEOUT)?;
    let now = Instant::now();
    open.ends(now.checked_add(time).unwrap_or(now));
    client.send_with(&mut open, method, path, extra, body, max)
}

/// Where GitHub keeps its logs. The address has its own permission for some minutes, so the token does not go there.
fn of_logs(name: &str) -> bool {
    [".blob.core.windows.net", ".actions.githubusercontent.com"].iter().any(|end| name.ends_with(end))
}

/// The size of the whole, in `bytes 0-0/1234`.
fn whole(range: Option<&str>) -> Option<u64> {
    range?.rsplit_once('/')?.1.parse().ok()
}

/// The name in what GitHub says of the App `id`. It goes in an address.
fn named(said: &Value, id: u64) -> Option<String> {
    let name = said.get("slug")?.as_str()?;
    let good = (1..=100).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    (good && said.get("id")?.as_u64()? == id).then(|| name.to_owned())
}

/// What GitHub said. An error may come as a page, or without words. A good answer may be empty, and not a page.
fn read(status: u16, body: &[u8], wait: Option<u64>) -> Result<(u16, Value)> {
    let good = (200..=299).contains(&status);
    let mut said = match serde_json::from_slice::<Value>(body) {
        Ok(said) => said,
        Err(_) if good && !body.is_empty() => return Err("GitHub answered something else".into()),
        Err(_) => Value::Null,
    };
    if let Some(wait) = wait {
        if !said.is_object() {
            said = json!({});
        }
        if let Some(said) = said.as_object_mut() {
            said.insert("wait".into(), wait.into());
        }
    }
    Ok((status, said))
}

/// How many seconds GitHub wants to wait, if that is why it said no.
fn wait<'a>(header: impl Fn(&str) -> Option<&'a str>, now: u64) -> Option<u64> {
    let number = |name: &str| header(name).and_then(|v| v.parse::<u64>().ok());
    number("retry-after").or_else(|| {
        let reset = number("x-ratelimit-reset")?;
        (number("x-ratelimit-remaining") == Some(0)).then(|| reset.saturating_sub(now))
    })
}

impl Calls for Api {
    fn call(&self, who: As, method: &str, path: &str, body: &Value) -> Result<(u16, Value)> {
        let token = match who {
            As::Token(token) => token.to_owned(),
            As::App => {
                let app = self.app().ok_or("the keeper has no GitHub App yet: make it in the settings of the hub")?;
                app.proof(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()))?
            }
        };
        self.send(Some(token), method, path, body)
    }

    fn log(&self, token: &str, path: &str, keep: u64) -> Result<(Vec<u8>, bool)> {
        let first = self.ask(Some(token.to_owned()), "GET", path, &Value::Null)?;
        match first.status {
            302 => {}
            404 | 410 => return Err("GitHub has no log of that job: it did not end yet, or it is too old".into()),
            status => return Err(format!("the log: GitHub answered {status}")),
        }
        let to = first.head.header("location").ok_or("GitHub answered something else")?;
        let (name, address, path) = nedry_http::parse_url(to).map_err(|_| "GitHub answered something else")?;
        if !of_logs(&name) && (&name, &address) != (&self.name, &self.address) {
            return Err(format!("the log is at a server that is not known: {name}"));
        }
        let client = Client { tls: self.tls.clone(), name, address, token: None, says: None };
        let max = usize::try_from(keep).map_err(|_| "too long")?;
        let part = |range: String| {
            let extra = [("Range", range.as_str())];
            let answer = fetch(&client, WHOLE, "GET", &path, &extra, b"", max);
            answer.map_err(|e| format!("the log did not arrive: {e}"))
        };
        // First its size, so that a long one is never whole in memory.
        let size = part("bytes=0-0".into())?;
        let size = match size.status {
            206 => whole(size.head.header("content-range")).ok_or("the log did not say its size")?,
            // It is empty.
            416 => return Ok((Vec::new(), false)),
            status => return Err(format!("the log: its server answered {status}")),
        };
        let start = size.saturating_sub(keep);
        let end = part(format!("bytes={start}-{}", size.saturating_sub(1)))?;
        if end.status != 206 {
            return Err(format!("the log: its server answered {}", end.status));
        }
        Ok((end.body, start > 0))
    }
}

impl App {
    fn new(made: Made) -> Result<App> {
        let inside: String = made.pem.lines().map(str::trim).filter(|l| !l.starts_with("-----")).collect();
        let bad = "the key of the GitHub App is not valid";
        let der = base64::engine::general_purpose::STANDARD.decode(inside).map_err(|_| bad)?;
        // GitHub gives the older form.
        let key = RsaKeyPair::from_der(&der).or_else(|_| RsaKeyPair::from_pkcs8(&der)).map_err(|_| bad)?;
        Ok(App { id: made.id, slug: made.slug, key })
    }

    /// What proves to GitHub that this is the App, for a few minutes.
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
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};

    #[test]
    fn a_limit_says_how_long() {
        let after = |headers: &[(&str, &'static str)]| {
            let headers = headers.to_vec();
            wait(|name| headers.iter().find(|(n, _)| *n == name).map(|(_, v)| *v), 1000)
        };
        assert_eq!(after(&[("retry-after", "60")]), Some(60));
        assert_eq!(after(&[("x-ratelimit-remaining", "0"), ("x-ratelimit-reset", "1300")]), Some(300));
        // There is room left: it is something else.
        assert_eq!(after(&[("x-ratelimit-remaining", "4990"), ("x-ratelimit-reset", "1300")]), None);
        assert_eq!(after(&[("retry-after", "soon")]), None);
        for body in ["", "<html>", "[]", "{}"] {
            assert_eq!(read(429, body.as_bytes(), Some(60)).unwrap(), (429, json!({ "wait": 60 })), "{body}");
        }
        let said = read(403, br#"{"message":"no"}"#, Some(60)).unwrap().1;
        assert_eq!(said, json!({ "message": "no", "wait": 60 }));
        assert_eq!(read(500, b"<html>", None).unwrap(), (500, Value::Null));
        assert_eq!(read(204, b"", None).unwrap(), (204, Value::Null));
        assert!(read(200, b"<html>", None).is_err());
    }

    /// Each byte comes before the timeout of a read, so only the time for the whole stops it.
    #[test]
    fn an_answer_that_never_ends_is_left() {
        use std::io::Write;
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap().to_string();
        let sent = std::thread::spawn(move || {
            let (mut to, _) = server.accept().unwrap();
            // The start of a long message of TLS.
            to.write_all(&[0x16, 3, 3, 0x40, 0]).unwrap();
            let mut sent = 0u32;
            while sent < 400 && to.write_all(&[2]).is_ok() {
                sent += 1;
                std::thread::sleep(Duration::from_millis(25));
            }
            sent
        });
        let tls = nedry_http::github_config(b"").unwrap();
        let client = Client { tls, name: "localhost".into(), address, token: None, says: None };
        let start = Instant::now();
        assert!(fetch(&client, Duration::from_millis(300), "GET", "/", &[], b"", 10).is_err());
        assert!(start.elapsed() >= Duration::from_millis(300) && start.elapsed() < Duration::from_secs(5));
        // The other side sees that nobody is there, long before it ends.
        assert!((2..400).contains(&sent.join().unwrap()));
    }

    #[test]
    fn a_log_comes_only_from_the_servers_of_github() {
        assert!(of_logs("productionresultssa5.blob.core.windows.net") && of_logs("x.actions.githubusercontent.com"));
        for name in ["blob.core.windows.net.example.com", "example.com", "localhost", "evilblob.core.windows.net"] {
            assert!(!of_logs(name), "{name}");
        }
        assert_eq!(whole(Some("bytes 0-0/27929")), Some(27929));
        assert!([None, Some("bytes 0-0/*"), Some("")].iter().all(|r| whole(*r).is_none()));
    }

    #[test]
    fn only_a_name_of_this_app_is_kept() {
        assert_eq!(named(&json!({ "id": 7, "slug": "nedry-web-1-agents" }), 7).unwrap(), "nedry-web-1-agents");
        for said in [
            json!({ "id": 8, "slug": "other" }),
            json!({ "id": 7, "slug": "" }),
            json!({ "id": 7, "slug": "a/../b" }),
            json!({ "id": 7, "slug": "x".repeat(101) }),
            json!({ "id": 7 }),
            json!({ "slug": "x" }),
            Value::Null,
        ] {
            assert_eq!(named(&said, 7), None, "{said}");
        }
    }

    #[test]
    fn github_can_check_who_asks() {
        let key = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let public = key.public_key().as_ref().to_vec();
        let der = AsDer::<Pkcs8V1Der>::as_der(&key).unwrap();
        let pem = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{pem}\n-----END PRIVATE KEY-----\n");
        assert!(App::new(Made { id: 7, slug: "x".into(), pem: "nothing".into() }).is_err());
        let proof = App::new(Made { id: 7, slug: "x".into(), pem }).unwrap().proof(1000).unwrap();
        let (text, signature) = proof.rsplit_once('.').unwrap();
        let signature = nedry_core::unb64(signature).unwrap();
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &public).verify(text.as_bytes(), &signature).unwrap();
        let claims: Value = serde_json::from_slice(&nedry_core::unb64(text.split_once('.').unwrap().1).unwrap()).unwrap();
        assert_eq!(claims, json!({ "iat": 940, "exp": 1300, "iss": "7" }));
    }
}
