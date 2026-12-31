//! Takes an approved push to the gate of its repository, and waits until the gate has done it. See `docs/design.md`.
//!
//! It runs in a unit of its own, with a token that lasts an hour and that cannot write code.

use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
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
/// All of these count from the start, and the unit has 420 seconds. No part is sent after this.
const SENDS: Duration = Duration::from_secs(180);
/// The gate has until here, if its own time did not end before.
const GATE: Duration = Duration::from_secs(320);
/// No part is deleted after this.
const CLEANS: Duration = Duration::from_secs(375);
/// Whatever is still going on, the requester is told how far it got.
const LAST: Duration = Duration::from_secs(400);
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
    let github = Arc::new(GitHub::new(api, &ca, &order.token, &order.repo)?);
    let (tell, told) = std::sync::mpsc::channel();
    let works = github.clone();
    // A server that sends one byte from time to time keeps a connection busy for as long as it wants.
    std::thread::spawn(move || tell.send(works.whole(&order, &push, &pack)));
    told.recv_timeout(LAST).unwrap_or_else(|_| github.reached().too_late())
}

/// How far a push got.
#[derive(Default)]
struct Reached {
    /// The gate may have been told to start.
    asked: bool,
    done: bool,
    /// The parts that are at GitHub, by their number.
    parts: Vec<(usize, u64)>,
    /// Parts that GitHub may have, because its answer was lost or did not come yet.
    unsure: usize,
}

impl Reached {
    /// What stays at GitHub, if something does.
    fn note(&self) -> Option<String> {
        let ids: Vec<_> = self.parts.iter().map(|(_, id)| id.to_string()).collect();
        let known = (!ids.is_empty()).then(|| {
            format!(
                "{} deployments of the repository still have parts of this push, delete them at GitHub: {}",
                ids.len(),
                ids.join(" ")
            )
        });
        let maybe = (self.unsure > 0).then(|| {
            format!("GitHub did not say if it made {} more deployments of the repository: look for them there", self.unsure)
        });
        let all: Vec<_> = known.into_iter().chain(maybe).collect();
        (!all.is_empty()).then(|| all.join("; "))
    }

    fn too_late(&self) -> Result<String> {
        let said = match (self.done, self.asked) {
            (true, _) => "it is pushed, but GitHub was too slow for what comes after",
            (false, true) => UNKNOWN,
            (false, false) => "GitHub was too slow, and nothing was pushed",
        };
        let said = [Some(said.to_owned()), self.note()].into_iter().flatten().collect::<Vec<_>>().join("; ");
        if self.done { Ok(said) } else { Err(said) }
    }
}

const UNKNOWN: &str = "it is not known if it was pushed: look at the Actions of the repository before you push again";

struct GitHub {
    client: Client,
    /// Before each path.
    base: String,
    begin: Instant,
    reached: Mutex<Reached>,
}

impl GitHub {
    fn new(api: &str, ca: &[u8], token: &str, repo: &Repo) -> Result<GitHub> {
        let (name, address, path) = nedry_http::parse_url(api)?;
        if token.is_empty() || !token.chars().all(|c| c.is_ascii_graphic()) {
            return Err("the token of GitHub is not valid".into());
        }
        let tls = nedry_http::github_config(ca).map_err(|e| e.to_string())?;
        let client = Client { tls, name, address, token: Some(token.into()), says: Some(("User-Agent", "nedry".into())) };
        Ok(GitHub {
            client,
            base: format!("{}/repos/{}/{}", path.trim_end_matches('/'), repo.owner(), repo.name()),
            begin: Instant::now(),
            reached: Mutex::default(),
        })
    }

    fn reached(&self) -> MutexGuard<'_, Reached> {
        self.reached.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn whole(&self, order: &Order, push: &Push, pack: &[u8]) -> Result<String> {
        let (main, mut notes) = self.deliver(order, pack)?;
        if push.pull_request {
            // The branch is there already: an error here would make Git say that it is not.
            notes.push(match self.pull_request(push, &main) {
                Ok(address) => format!("the pull request: {address}"),
                Err(e) => format!("it is pushed, but the pull request was not opened: {e}"),
            });
        }
        Ok(notes.join("; "))
    }

    fn open(&self, slot: &mut Option<Connection>) -> Result<Connection> {
        // Not again by itself: a second start of the gate would be another push of the same thing.
        match slot.take() {
            Some(open) => Ok(open),
            None => self.client.connect(TIMEOUT).map_err(|e| format!("GitHub cannot be reached: {e}")),
        }
    }

    fn call(&self, slot: &mut Option<Connection>, method: &str, path: &str, body: &Value) -> Result<Value> {
        self.change(slot, method, path, body).0
    }

    /// Also whether GitHub may have done it, when this is an error.
    fn change(&self, slot: &mut Option<Connection>, method: &str, path: &str, body: &Value) -> (Result<Value>, bool) {
        // Before the names, which may have the same word.
        let gate = path.starts_with("/actions/");
        let path = format!("{}{path}", self.base);
        let body = if body.is_null() { Vec::new() } else { body.to_string().into_bytes() };
        let extra = [("Accept", "application/vnd.github+json"), ("X-GitHub-Api-Version", "2022-11-28")];
        let mut open = match self.open(slot) {
            Ok(open) => open,
            Err(e) => return (Err(e), false),
        };
        let answer = match self.client.send_with(&mut open, method, &path, &extra, &body, MAX_ANSWER) {
            Ok(answer) => answer,
            Err(e) => return (Err(format!("GitHub did not answer: {e}")), true),
        };
        if answer.complete && answer.head.header("connection").is_none_or(|c| !c.eq_ignore_ascii_case("close")) {
            *slot = Some(open);
        }
        let said: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
        let result = match answer.status {
            200..=299 => Ok(said),
            404 if gate => Err("the repository has no gate, or Nedry has no access to it".into()),
            status => Err(format!("GitHub answered {status}: {}", plain(text(&said, "message")))),
        };
        (result, answer.status >= 500)
    }

    /// The name of the main branch, and what is left to do.
    fn deliver(&self, order: &Order, pack: &[u8]) -> Result<(String, Vec<String>)> {
        let again = |text: &str| unb64(text).map(|b| usual(&b)).ok_or("the answer is not valid");
        let request = again(&order.request)?;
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
        let sent = if fits { Ok(()) } else { self.upload(main, pack) };
        if !fits {
            // It was idle during the upload, so GitHub may have closed it, and the start is not sent twice.
            slot = None;
        }
        let made: Vec<_> = self.reached().parts.iter().map(|(_, id)| *id).collect();
        let parts = made.iter().map(u64::to_string).collect::<Vec<_>>().join(" ");
        let data = if fits { data } else { String::new() };
        let inputs = json!({ "id": order.id, "data": data, "parts": parts, "request": request, "answer": answer });
        let start = json!({ "ref": main, "inputs": inputs });
        let done = sent.and_then(|()| {
            self.reached().asked = true;
            match self.change(&mut slot, "POST", &format!("/{WORKFLOW}/dispatches"), &start) {
                (Err(e), false) => {
                    self.reached().asked = false;
                    Err(e)
                }
                // If the answer was lost, the run says whether it started.
                _ => {
                    let left = GATE.saturating_sub(self.begin.elapsed());
                    self.wait(&mut slot, &order.id, Duration::from_secs(order.wait).min(left))
                }
            }
        });
        self.reached().done = done.is_ok();
        // They have what was pushed, so they do not stay. A second try has a new connection.
        for id in made {
            let mut delete = || {
                self.begin.elapsed() < CLEANS
                    && match self.call(&mut slot, "DELETE", &format!("/deployments/{id}"), &Value::Null) {
                        Ok(_) => true,
                        // The answer to the first try was lost, and it had deleted it.
                        Err(e) => e.starts_with("GitHub answered 404"),
                    }
            };
            if delete() || delete() {
                self.reached().parts.retain(|(_, part)| *part != id);
            }
        }
        match (done, self.reached().note()) {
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

    /// `reached` has the parts that were made, in order, and this whether they are all of them.
    fn upload(&self, main: &str, pack: &[u8]) -> Result<()> {
        let parts: Vec<_> = pack.chunks(PART).collect();
        if parts.len() > PARTS {
            return Err("the push is too big".into());
        }
        let next = AtomicUsize::new(0);
        let work = || {
            let mut slot = None;
            loop {
                let number = next.fetch_add(1, Ordering::Relaxed);
                let Some(part) = parts.get(number) else { return Ok(()) };
                if self.begin.elapsed() > SENDS {
                    return Err("GitHub was too slow, and nothing was pushed".into());
                }
                let body = json!({ "ref": main, "task": "nedry", "auto_merge": false, "required_contexts": [], "environment": "nedry",
                    "transient_environment": true, "production_environment": false, "payload": { "data": usual(part) } });
                let unsure = |by: fn(usize, usize) -> usize| {
                    let mut reached = self.reached();
                    reached.unsure = by(reached.unsure, 1);
                };
                unsure(usize::saturating_add);
                let (said, maybe) = self.change(&mut slot, "POST", "/deployments", &body);
                let id = said.as_ref().ok().and_then(|said| said.get("id")).and_then(Value::as_u64);
                if id.is_some() || (!maybe && said.is_err()) {
                    unsure(usize::saturating_sub);
                }
                let Some(id) = id else { return said.and(Err("GitHub answered something else".into())) };
                self.reached().parts.push((number, id));
            }
        };
        let done: Vec<Result<()>> = std::thread::scope(|s| {
            let all: Vec<_> = (0..AT_ONCE).map(|_| s.spawn(work)).collect();
            all.into_iter().map(|t| t.join().unwrap_or_else(|_| Err("a part failed".into()))).collect()
        });
        self.reached().parts.sort_unstable();
        done.into_iter().collect()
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
                return Err(format!("GitHub did not start the gate in time, and {UNKNOWN}"));
            };
            let _ = self.call(slot, "POST", &format!("/actions/runs/{number}/cancel"), &Value::Null);
            run = ends(slot, STOPS);
        }
        let address = plain(text(&run, "html_url"));
        match text(&run, "conclusion") {
            "success" => Ok(()),
            _ if late => Err(format!("the gate took too long and was told to stop. It is not known if it pushed: {address}")),
            "failure" => {
                Err(format!("the gate ended with an error. Before you push again, look at the branch and at why: {address}"))
            }
            // Somebody stopped it, maybe after it pushed.
            _ => Err(format!("the gate was stopped, and {UNKNOWN}: {address}")),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_push_that_runs_out_of_time_says_how_far_it_got() {
        let mut far = Reached::default();
        assert_eq!(far.too_late().unwrap_err(), "GitHub was too slow, and nothing was pushed");
        far.parts = (0..7).map(|n| (n, 40 + n as u64)).collect();
        far.asked = true;
        let said = far.too_late().unwrap_err();
        assert!(
            said.starts_with(UNKNOWN) && said.contains("7 deployments") && said.ends_with(": 40 41 42 43 44 45 46"),
            "{said}"
        );
        far = Reached { asked: true, done: true, parts: Vec::new(), unsure: 1 };
        let said = far.too_late().unwrap();
        assert!(said.starts_with("it is pushed") && said.contains("1 more deployments"), "{said}");
        // Each limit leaves time for what comes after it.
        assert!(SENDS < GATE && GATE + STOPS < CLEANS && CLEANS < LAST);
    }
}
