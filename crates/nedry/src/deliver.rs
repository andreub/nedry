//! Takes an approved push to the gate of its repository, and waits until the gate has done it. See `docs/design.md`.
//!
//! It runs in a unit of its own, with a token that lasts an hour and that cannot write code.

use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nedry_core::{Assertion, Push, Repo, unb64};
use nedry_http::{Client, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, String>;

/// One start of a workflow takes 65,535 characters in all.
const ROOM: usize = 64_000;
/// The request goes there, as base64, next to the answer of the passkey.
pub const MAX_REQUEST: usize = 45_000;
/// GitHub takes about 64 KB in each deployment, and these are 64,000 letters.
const PART: usize = 48_000;
/// As many as the gate accepts.
const PARTS: usize = 100;
pub const MAX_PACK: u64 = 4_800_000;
const AT_ONCE: usize = 4;
const MAX_ANSWER: usize = 4 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);
/// For a run that was told to stop.
const STOPS: Duration = Duration::from_secs(30);
/// The unit has 420 seconds. After this nothing more is deleted, so what was pushed is not told as something that failed.
const CLEANS: Duration = Duration::from_secs(330);
/// For the workflows of a pull request to appear. A repository may have none.
const CHECKS: Duration = Duration::from_secs(12);
const WORKFLOW: &str = "actions/workflows/nedry.yml";

/// The first line of the input. The pack comes after it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Order {
    pub id: String,
    pub repo: Repo,
    /// Here and not in the command, which every user of the host can see.
    pub token: String,
    /// Seconds for the gate.
    pub wait: u64,
    /// What was signed, in the same base64 as the answer.
    pub request: String,
    pub answer: Assertion,
}

/// `nedry gate-push API`, only for `nedryd`, which gives the certificates as a credential of the unit.
pub fn main(args: &[String]) -> i32 {
    match ordered(args) {
        Ok(address) => {
            println!("{address}");
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

/// What the requester has to know after a push that is done, or nothing.
fn ordered(args: &[String]) -> Result<String> {
    let [api] = args else { return Err("only nedryd uses this".into()) };
    let secrets = std::env::var_os("CREDENTIALS_DIRECTORY").ok_or("only nedryd uses this")?;
    let ca = std::fs::read(Path::new(&secrets).join("ca")).map_err(|e| format!("the certificates: {e}"))?;
    let (mut input, mut line, mut pack) = (BufReader::new(std::io::stdin().lock()), String::new(), Vec::new());
    input.by_ref().take(256 * 1024).read_line(&mut line).map_err(|e| e.to_string())?;
    let order: Order = serde_json::from_str(&line).map_err(|e| e.to_string())?;
    input.take(MAX_PACK.saturating_add(1)).read_to_end(&mut pack).map_err(|e| e.to_string())?;
    if u64::try_from(pack.len()).unwrap_or(u64::MAX) > MAX_PACK {
        return Err("the push is too big".into());
    }
    let push = unb64(&order.request).and_then(|b| serde_json::from_slice::<Push>(&b).ok()).ok_or("the request is not valid")?;
    let github = GitHub::new(api, &ca, &order.token, &order.repo)?;
    let (main, mut notes) = github.deliver(&order, &pack)?;
    if push.pull_request {
        // The branch is there already: an error here would make Git say that it is not.
        notes.push(match github.pull_request(&push, &main) {
            Ok(address) => format!("the pull request: {address}"),
            Err(e) => format!("it is pushed, but the pull request was not opened: {e}"),
        });
    }
    Ok(notes.join("; "))
}

struct GitHub {
    client: Client,
    /// Before each path.
    base: String,
}

impl GitHub {
    fn new(api: &str, ca: &[u8], token: &str, repo: &Repo) -> Result<GitHub> {
        let (name, address, path) = nedry_http::parse_url(api)?;
        if token.is_empty() || !token.chars().all(|c| c.is_ascii_graphic()) {
            return Err("the token of GitHub is not valid".into());
        }
        let tls = nedry_http::github_config(ca).map_err(|e| e.to_string())?;
        let client = Client { tls, name, address, token: Some(token.into()), says: Some(("User-Agent", "nedry".into())) };
        Ok(GitHub { client, base: format!("{}/repos/{}/{}", path.trim_end_matches('/'), repo.owner(), repo.name()) })
    }

    fn call(&self, slot: &mut Option<Connection>, method: &str, path: &str, body: &Value) -> Result<Value> {
        let path = format!("{}{path}", self.base);
        let body = if body.is_null() { Vec::new() } else { body.to_string().into_bytes() };
        let extra = [("Accept", "application/vnd.github+json"), ("X-GitHub-Api-Version", "2022-11-28")];
        // Not again by itself: a second start of the gate would be another push of the same thing.
        let mut open = match slot.take() {
            Some(open) => open,
            None => self.client.connect(TIMEOUT).map_err(|e| format!("GitHub cannot be reached: {e}"))?,
        };
        let answer = self.client.send_with(&mut open, method, &path, &extra, &body, MAX_ANSWER);
        let answer = answer.map_err(|e| format!("GitHub did not answer: {e}"))?;
        if answer.complete && answer.head.header("connection").is_none_or(|c| !c.eq_ignore_ascii_case("close")) {
            *slot = Some(open);
        }
        let said: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
        match answer.status {
            200..=299 => Ok(said),
            404 if path.contains("/actions/") => Err("the repository has no gate, or Nedry has no access to it".into()),
            status => Err(format!("GitHub answered {status}: {}", plain(text(&said, "message")))),
        }
    }

    /// The name of the main branch, and what is left to do.
    fn deliver(&self, order: &Order, pack: &[u8]) -> Result<(String, Vec<String>)> {
        let again = |text: &str| unb64(text).map(|b| usual(&b)).ok_or("the answer is not valid");
        let request = again(&order.request)?;
        let begin = Instant::now();
        let answer = json!({ "client": again(&order.answer.client_data)?, "auth": again(&order.answer.authenticator_data)?,
            "sig": again(&order.answer.es256)? });
        let (answer, data) = (answer.to_string(), usual(pack));
        if request.len() > MAX_REQUEST.div_ceil(3).saturating_mul(4) {
            return Err("the push has too many commits or files to send its request: do it in smaller ones".into());
        }
        let mut slot = None;
        let about = self.call(&mut slot, "GET", "", &Value::Null)?;
        let main = Some(text(&about, "default_branch")).filter(|m| !m.is_empty()).ok_or("GitHub answered something else")?;

        let fits = [&request, &answer, &data].iter().fold(0usize, |sum, s| sum.saturating_add(s.len())) <= ROOM;
        let (made, sent) = if fits { (Vec::new(), Ok(())) } else { self.upload(main, pack) };
        if !fits {
            // It was idle during the upload, so GitHub may have closed it, and the start is not sent twice.
            slot = None;
        }
        let parts = made.iter().map(u64::to_string).collect::<Vec<_>>().join(" ");
        let data = if fits { data } else { String::new() };
        let inputs = json!({ "id": order.id, "data": data, "parts": parts, "request": request, "answer": answer });
        let start = json!({ "ref": main, "inputs": inputs });
        let done = sent
            .and_then(|()| self.call(&mut slot, "POST", &format!("/{WORKFLOW}/dispatches"), &start))
            .and_then(|_| self.wait(&mut slot, &order.id, Duration::from_secs(order.wait)));
        // They have what was pushed, so they do not stay. A second try has a new connection.
        let mut delete = |id: &u64| {
            begin.elapsed() < CLEANS && self.call(&mut slot, "DELETE", &format!("/deployments/{id}"), &Value::Null).is_ok()
        };
        let left = made.iter().filter(|id| !delete(id) && !delete(id)).count();
        let note = (left > 0)
            .then(|| format!("{left} deployments of the repository still have parts of this push: delete them at GitHub"));
        match (done, note) {
            (Ok(()), note) => Ok((main.to_owned(), note.into_iter().collect())),
            (Err(e), Some(note)) => Err(format!("{e}; {note}")),
            (Err(e), None) => Err(e),
        }
    }

    /// The one of that branch, if it is open already.
    fn pull_request(&self, push: &Push, main: &str) -> Result<String> {
        let (mut slot, branch) = (None, push.branch.as_str());
        // A name of a branch may have signs that mean something in an address.
        let safe = |name: &str| name.bytes().map(|b| format!("%{b:02X}")).collect::<String>();
        let path = format!("/pulls?state=open&base={}&head={}:{}", safe(main), push.repo.owner(), safe(branch));
        let open = self.call(&mut slot, "GET", &path, &Value::Null)?;
        let open = open.as_array().and_then(|all| all.first()).map(|p| text(p, "html_url").to_owned());
        if let Some(address) = open {
            let started = push.new.as_ref().is_none_or(|new| self.start_checks(&mut slot, new.as_str()));
            let note = if started { "" } else { " (its workflows wait: press \"Approve workflows to run\" there)" };
            return Ok(format!("{}{note}", plain(&address)));
        }
        let title = push.look.commits.first().map(|c| c.subject.trim()).filter(|t| !t.is_empty()).unwrap_or(branch);
        let body = json!({ "title": title, "head": branch, "base": main, "body": push.reason });
        self.call(&mut slot, "POST", "/pulls", &body).map(|made| plain(text(&made, "html_url")))
    }

    /// GitHub makes the workflows of a pull request wait for somebody when a workflow, here the gate, brought the new commits.
    /// The person approved this push already. `false` if some may still wait: that button is there.
    fn start_checks(&self, slot: &mut Option<Connection>, new: &str) -> bool {
        let waiting = format!("/actions/runs?event=pull_request&status=action_required&per_page=100&head_sha={new}");
        let (start, mut seen, mut left) = (Instant::now(), false, true);
        while start.elapsed() < CHECKS {
            // An answer that is lost, or that is something else, says nothing about them.
            let said = self.call(slot, "GET", &waiting, &Value::Null).unwrap_or_default();
            if let Some(runs) = said.get("workflow_runs").and_then(Value::as_array) {
                for id in runs.iter().filter_map(|r| r.get("id").and_then(Value::as_u64)) {
                    let _ = self.call(slot, "POST", &format!("/actions/runs/{id}/approve"), &Value::Null);
                }
                left = !runs.is_empty();
                // They appear some seconds after the push. Once they were there, none left means that all of them started.
                if seen && !left {
                    return true;
                }
                seen |= left;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        !left
    }

    /// The parts that were made, in order, and whether they are all of them.
    fn upload(&self, main: &str, pack: &[u8]) -> (Vec<u64>, Result<()>) {
        let parts: Vec<_> = pack.chunks(PART).collect();
        if parts.len() > PARTS {
            return (Vec::new(), Err("the push is too big".into()));
        }
        let (next, made) = (AtomicUsize::new(0), Mutex::new(Vec::new()));
        let work = || {
            let mut slot = None;
            loop {
                let number = next.fetch_add(1, Ordering::Relaxed);
                let Some(part) = parts.get(number) else { return Ok(()) };
                let body = json!({ "ref": main, "task": "nedry", "auto_merge": false, "required_contexts": [], "environment": "nedry",
                    "transient_environment": true, "production_environment": false, "payload": { "data": usual(part) } });
                let said = self.call(&mut slot, "POST", "/deployments", &body)?;
                let id = said.get("id").and_then(Value::as_u64).ok_or("GitHub answered something else")?;
                made.lock().map_err(|_| "a part failed")?.push((number, id));
            }
        };
        let done: Vec<Result<()>> = std::thread::scope(|s| {
            let all: Vec<_> = (0..AT_ONCE).map(|_| s.spawn(work)).collect();
            all.into_iter().map(|t| t.join().unwrap_or_else(|_| Err("a part failed".into()))).collect()
        });
        let mut made = made.into_inner().unwrap_or_default();
        made.sort_unstable();
        (made.into_iter().map(|(_, id)| id).collect(), done.into_iter().collect())
    }

    /// GitHub does not say which run it started: it is the one with the id of the push in its name.
    fn wait(&self, slot: &mut Option<Connection>, id: &str, patience: Duration) -> Result<()> {
        let title = format!("nedry {id}");
        let mut run = Value::Null;
        let mut ends = |slot: &mut Option<Connection>, patience: Duration| {
            let start = Instant::now();
            while start.elapsed() < patience && text(&run, "status") != "completed" {
                std::thread::sleep(Duration::from_secs(1));
                // One answer that is lost changes nothing.
                let said = self.call(slot, "GET", &format!("/{WORKFLOW}/runs?event=workflow_dispatch&per_page=30"), &Value::Null);
                let said = said.unwrap_or_default();
                let all = said.get("workflow_runs").and_then(Value::as_array);
                if let Some(found) = all.and_then(|all| all.iter().find(|r| text(r, "display_title") == title)) {
                    run = found.clone();
                }
            }
            run.clone()
        };
        let mut run = ends(slot, patience);
        let late = text(&run, "status") != "completed";
        if late {
            // It could still push after this says that it did not.
            let Some(number) = run.get("id").and_then(Value::as_u64) else {
                return Err("GitHub did not start the gate in time, and it is not known if it will: look at the Actions of the repository before you push again".into());
            };
            let _ = self.call(slot, "POST", &format!("/actions/runs/{number}/cancel"), &Value::Null);
            run = ends(slot, STOPS);
        }
        let address = plain(text(&run, "html_url"));
        match text(&run, "conclusion") {
            "success" => Ok(()),
            _ if late => Err(format!("the gate took too long and was told to stop. It is not known if it pushed: {address}")),
            _ => Err(format!("the gate of the repository did not do it: {address}")),
        }
    }
}

/// A field, or nothing.
fn text<'a>(from: &'a Value, field: &str) -> &'a str {
    from.get(field).and_then(Value::as_str).unwrap_or_default()
}

/// Base64 with the usual alphabet and its end, which every program reads.
pub fn usual(bytes: &[u8]) -> String {
    let mut text = nedry_core::b64(bytes).replace('-', "+").replace('_', "/");
    while !text.len().is_multiple_of(4) {
        text.push('=');
    }
    text
}

/// The other side chose the words: they go to a terminal.
fn plain(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(300).collect()
}
