//! A pretend GitHub for the tests and the demo: as much of its API as the keeper uses. The pushes go to a real SSH server, which
//! reads the same file of keys.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::{Value, json};

fn sh(line: &str) {
    let out = Command::new("sh").args(["-c", line]).output().unwrap();
    assert!(out.status.success(), "{line}: {}", String::from_utf8_lossy(&out.stderr));
}

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What it remembers.
#[derive(Default)]
struct Account {
    /// The next number for a key.
    last: u64,
    /// The repository, the number, the title, the key, and if it only reads.
    keys: Vec<(String, u64, String, String, bool)>,
    /// The repository, `head`, `base`, and what GitHub says of it.
    pulls: Vec<(String, String, String, Value)>,
    rules: BTreeSet<String>,
}

struct Places {
    at: PathBuf,
    /// The folder with the repositories, and the file `keys` of its SSH server.
    git: PathBuf,
    /// Its own address.
    url: String,
}

pub struct Api {
    pub port: u16,
    /// The file with its certificate.
    pub ca: String,
    /// Each call, with its body.
    pub seen: Arc<Mutex<Vec<(String, Value)>>>,
}

impl Api {
    /// `at` is its folder. Port 0 is any that is free. A file `fails` in it has the start of a call that GitHub refuses, and
    /// `public` the names of the repositories that are public.
    pub fn start(at: &Path, git: &Path, name: &str, port: u16) -> Api {
        let at = at.to_owned();
        sh(&format!("mkdir -p {0}; openssl genrsa -traditional -out {0}/app.pem 2048 2>/dev/null", at.display()));
        let cert = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
        let (ca, key) = (cert.cert.pem(), cert.signing_key.serialize_pem());
        std::fs::write(at.join("ca.pem"), &ca).unwrap();
        let tls = nedry_http::server_config(ca.as_bytes(), key.as_bytes()).unwrap();
        let listener = std::net::TcpListener::bind((if port == 0 { "127.0.0.1" } else { "0.0.0.0" }, port)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let places = Arc::new(Places { at: at.clone(), git: git.into(), url: format!("https://{name}:{port}") });
        let api = Api { port, ca: at.join("ca.pem").display().to_string(), seen: Arc::default() };
        let (seen, account) = (api.seen.clone(), Arc::new(Mutex::new(Account::default())));
        std::thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let (tls, seen, account, places) = (tls.clone(), seen.clone(), account.clone(), places.clone());
                std::thread::spawn(move || {
                    let mut io = BufReader::new(rustls::StreamOwned::new(rustls::ServerConnection::new(tls).unwrap(), tcp));
                    while let Some((head, body)) = request(&mut io) {
                        let what = head.lines().next().unwrap().trim_end_matches(" HTTP/1.1").to_owned();
                        lock(&seen).push((what.clone(), body.clone()));
                        if let Some(answer) = places.log(&head, &what) {
                            if io.get_mut().write_all(answer.as_bytes()).and_then(|()| io.get_mut().flush()).is_err() {
                                return;
                            }
                            continue;
                        }
                        let (status, said) = places.answer(&head, &what, &body, &mut lock(&account));
                        let text = if said.is_null() { String::new() } else { said.to_string() };
                        // In pieces, as GitHub sends the long ones.
                        let answer = if status == 200 {
                            let size = text.len();
                            format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{size:x}\r\n{text}\r\n0\r\n\r\n")
                        } else {
                            format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{text}", text.len())
                        };
                        if io.get_mut().write_all(answer.as_bytes()).and_then(|()| io.get_mut().flush()).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        api
    }
}

fn request(io: &mut impl BufRead) -> Option<(String, Value)> {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if !matches!(io.read_line(&mut head), Ok(1..)) {
            return None;
        }
    }
    let length = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).map_or(0, |l| l.parse().unwrap());
    let mut body = vec![0; length];
    io.read_exact(&mut body).ok()?;
    Some((head, serde_json::from_slice(&body).unwrap_or_default()))
}

/// `%41` is `A`.
fn decoded(text: &str) -> String {
    let mut bytes = text.bytes();
    let mut out = Vec::new();
    while let Some(b) = bytes.next() {
        let hex = |b: Option<u8>| b.and_then(|b| (b as char).to_digit(16)).unwrap() as u8;
        out.push(if b == b'%' { hex(bytes.next()) * 16 + hex(bytes.next()) } else { b });
    }
    String::from_utf8(out).unwrap()
}

impl Places {
    fn repo(&self, name: &str) -> PathBuf {
        self.git.join("example").join(format!("{name}.git"))
    }

    /// Who may come in over SSH: one line for each key, which opens one repository, and only to read if the key says so.
    fn write_keys(&self, account: &Account) {
        let git = self.git.display();
        let lines = account.keys.iter().map(|(repo, _, _, key, only_read)| {
            let may = if *only_read { "git-upload-pack" } else { "git-receive-pack" };
            format!(
                "command=\"case $SSH_ORIGINAL_COMMAND in \\\"{may} 'example/{repo}.git'\\\") cd {git} && exec git-shell -c \\\"$SSH_ORIGINAL_COMMAND\\\";; esac; exit 9\",restrict {key}\n"
            )
        });
        let new = self.git.join("keys.new");
        std::fs::write(&new, lines.collect::<String>()).unwrap();
        sh(&format!("chmod 644 {0}/keys.new; mv {0}/keys.new {0}/keys", git));
    }

    /// The log of a job is the file `log`. It is at another address, which gives parts of it and must not get the token.
    fn log(&self, head: &str, what: &str) -> Option<String> {
        let log = std::fs::read_to_string(self.at.join("log")).unwrap_or_default();
        if what.starts_with("GET /repos/example/") && what.ends_with("/logs") && head.contains("Bearer ghs_reads\r\n") {
            return Some(format!("HTTP/1.1 302 X\r\nLocation: {}/kept/log?sig=x\r\nContent-Length: 0\r\n\r\n", self.url));
        }
        if what != "GET /kept/log?sig=x" {
            return None;
        }
        assert!(!head.contains("Authorization"), "the token went to the server of the logs");
        let range = head.lines().find_map(|l| l.strip_prefix("Range: bytes=")).unwrap().split_once('-').unwrap();
        let (start, end) = (range.0.parse::<usize>().unwrap(), range.1.parse::<usize>().unwrap().saturating_add(1));
        let part = &log[start..end];
        Some(format!(
            "HTTP/1.1 206 X\r\nContent-Range: bytes {start}-{}/{}\r\nContent-Length: {}\r\n\r\n{part}",
            end - 1,
            log.len(),
            part.len()
        ))
    }

    fn answer(&self, head: &str, what: &str, body: &Value, account: &mut Account) -> (u16, Value) {
        let no = |status: u16, why: &str| (status, json!({ "message": why }));
        // The app proves who it is, and everything else goes with the token that it got.
        let app = what == "GET /app" || what.starts_with("POST /app/") || what.ends_with("/installation");
        let allowed = if what.starts_with("POST /app-manifests/") {
            !head.contains("Authorization")
        } else if app {
            head.contains("Bearer eyJ")
        } else {
            // The one that reads is good for nothing else.
            head.contains("Bearer ghs_pretend\r\n") || (head.contains("Bearer ghs_reads\r\n") && what.starts_with("GET "))
        };
        if !allowed || !head.contains("User-Agent: nedry") {
            return no(401, "Bad credentials");
        }
        if std::fs::read_to_string(self.at.join("fails")).is_ok_and(|start| what.starts_with(start.trim())) {
            return no(422, "Validation Failed");
        }
        let (method, path) = what.split_once(' ').unwrap();
        match (method, path) {
            // A code is good for one app, and says nothing about anybody.
            ("POST", "/app-manifests/the-code/conversions") => {
                let pem = std::fs::read_to_string(self.at.join("app.pem")).unwrap();
                return (201, json!({ "id": 7, "slug": "nedry-x", "pem": pem, "client_secret": "no" }));
            }
            // Its owner can change the name: then it is in the file `slug`.
            ("GET", "/app") => {
                let slug = std::fs::read_to_string(self.at.join("slug")).unwrap_or("nedry-x".into());
                return (200, json!({ "id": 7, "slug": slug.trim() }));
            }
            ("POST", "/app/installations/5/access_tokens") => {
                let wants = body["permissions"].as_object().unwrap();
                // The permissions that the App does not have are in the file `lacks`.
                let lacks = std::fs::read_to_string(self.at.join("lacks")).unwrap_or_default();
                if lacks.lines().any(|l| wants.contains_key(l)) {
                    return no(422, "The permissions requested are not granted to this installation.");
                }
                let reads = wants.values().all(|v| v == "read");
                return (201, json!({ "token": if reads { "ghs_reads" } else { "ghs_pretend" } }));
            }
            _ => {}
        }
        let Some(rest) = path.strip_prefix("/repos/example/") else { return no(404, "Not Found") };
        let (name, rest) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        if !self.repo(name).exists() {
            return no(404, "Not Found");
        }
        let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
        let public = std::fs::read_to_string(self.at.join("public")).is_ok_and(|all| all.lines().any(|l| l == name));
        match (method, rest) {
            ("GET", "/installation") => (200, json!({ "id": 5 })),
            ("GET", "") => (
                200,
                json!({ "full_name": format!("example/{name}"), "private": !public, "archived": false, "default_branch": "main" }),
            ),
            ("PUT", "/actions/permissions/workflow") => (204, Value::Null),
            ("GET", "/rulesets") => {
                (200, if account.rules.contains(name) { json!([{ "id": 1, "name": "nedry" }]) } else { json!([]) })
            }
            ("PUT", "/rulesets/1") => (200, json!({})),
            ("POST", "/rulesets") => {
                account.rules.insert(name.into());
                (201, json!({}))
            }
            ("GET", "/keys") => {
                let of = account.keys.iter().filter(|k| k.0 == name);
                (200, of.map(|k| json!({ "id": k.1, "title": k.2, "key": k.3, "read_only": k.4 })).collect())
            }
            ("POST", "/keys") => {
                account.last += 1;
                let text = |field: &str| body[field].as_str().unwrap().to_owned();
                account.keys.push((name.into(), account.last, text("title"), text("key"), body["read_only"] == true));
                self.write_keys(account);
                (201, json!({ "id": account.last }))
            }
            ("DELETE", key) if key.starts_with("/keys/") => {
                let before = account.keys.len();
                account.keys.retain(|k| !(k.0 == name && key == format!("/keys/{}", k.1)));
                self.write_keys(account);
                if account.keys.len() < before { (204, Value::Null) } else { no(404, "Not Found") }
            }
            ("GET", "/pulls") => {
                let asked = |field: &str| query.split('&').find_map(|p| p.strip_prefix(field)?.strip_prefix('=')).map(decoded);
                let (head, base) = (asked("head"), asked("base"));
                let same = |p: &&(String, String, String, Value)| {
                    p.0 == name && head == Some(format!("example:{}", p.1)) && base.as_ref() == Some(&p.2)
                };
                let same = |p: &&(String, String, String, Value)| if head.is_none() { p.0 == name } else { same(p) };
                (200, account.pulls.iter().filter(same).map(|p| p.3.clone()).collect())
            }
            ("POST", "/pulls") => {
                let text = |field: &str| body[field].as_str().unwrap().to_owned();
                let number = account.pulls.len() + 1;
                let out = Command::new("git")
                    .args(["-c", "safe.directory=*", "-C"])
                    .arg(self.repo(name))
                    .args(["rev-parse", &format!("refs/heads/{}", text("head"))])
                    .output()
                    .unwrap();
                let made = json!({ "html_url": format!("https://github.example/pull/{number}"), "number": number, "state": "open",
                    "title": text("title"), "body": text("body"), "user": { "login": "nedry-x[bot]" }, "base": { "ref": text("base") },
                    "head": { "ref": text("head"), "sha": String::from_utf8_lossy(&out.stdout).trim() } });
                account.pulls.push((name.into(), text("head"), text("base"), made.clone()));
                (201, made)
            }
            ("GET", "/actions/jobs/3") => {
                (200, json!({ "id": 3, "name": "tests", "status": "completed", "conclusion": "failure" }))
            }
            ("GET", commit) if commit.starts_with("/commits/") && commit.ends_with("/check-runs") => {
                let run = json!({ "id": 3, "name": "tests", "status": "completed", "conclusion": "failure", "app": { "slug": "github-actions" } });
                (200, json!({ "total_count": 1, "check_runs": [run] }))
            }
            ("GET", commit) if commit.starts_with("/commits/") && commit.ends_with("/status") => (200, json!({ "statuses": [] })),
            ("GET", comments) if comments.starts_with("/issues/") && comments.ends_with("/comments") => {
                let one = json!({ "id": 1, "user": { "login": "admin" }, "author_association": "OWNER", "created_at": "2027-01-01T00:00:00Z", "body": "Please add a test" });
                (200, json!([one]))
            }
            ("GET", none) if none.starts_with("/pulls/") && (none.ends_with("/comments") || none.ends_with("/reviews")) => {
                (200, json!([]))
            }
            ("POST", to) if (to.starts_with("/issues/") && to.ends_with("/comments")) || to.ends_with("/reviews") => {
                let number = to.split('/').nth(2).unwrap();
                if body["event"] == "APPROVE" {
                    return no(422, "the App must never approve");
                }
                (200, json!({ "html_url": format!("https://github.example/pull/{number}#1") }))
            }
            ("PATCH", one) if one.starts_with("/pulls/") => {
                let found = account.pulls.iter_mut().find(|p| p.0 == name && one == format!("/pulls/{}", p.3["number"]));
                let Some(pull) = found else { return no(404, "Not Found") };
                for (field, value) in body.as_object().unwrap() {
                    pull.3[field] = value.clone();
                }
                (200, pull.3.clone())
            }
            ("GET", one) if one.starts_with("/pulls/") => {
                let found = account.pulls.iter().find(|p| p.0 == name && one == format!("/pulls/{}", p.3["number"]));
                found.map_or_else(|| no(404, "Not Found"), |p| (200, p.3.clone()))
            }
            _ => no(404, "Not Found"),
        }
    }
}
