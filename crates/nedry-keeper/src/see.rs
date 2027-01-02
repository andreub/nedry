//! What a requester can read about pull requests. Each question gets a token of its own, for one repository, that can only read.
//! Other people wrote most of it, so it goes without what a terminal would obey and without what GitHub does not show.

use nedry_core::{Commit, MAX_SEEN, PullState, Repo, Seen};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

use crate::github::{As, Calls, at, good, text, token_for};

type Result<T> = std::result::Result<T, String>;

/// How many comments of each kind, or checks, and the pages of 100 where they are.
const MOST: usize = 500;
const PAGES: u64 = 5;
/// How many pages of comments it goes through to find the last ones: GitHub gives the oldest first.
const DEEP: u64 = 20;
/// The longest text of one comment, in characters.
const MAX_TEXT: usize = 20_000;
/// How much of the end of a log is read.
const LOG: u64 = 256 * 1024;

/// The hub waits five minutes for an answer. This is less, also with a last one that takes all of its time, which for a log is
/// three calls: nobody reads for a hub that left.
const ENOUGH: Duration = Duration::from_secs(120);

/// Makes no more calls after a moment.
struct Until<'a, A> {
    api: &'a A,
    end: Instant,
}
impl<A> Until<'_, A> {
    fn still(&self) -> Result<()> {
        if Instant::now() < self.end { Ok(()) } else { Err("GitHub takes too long: try again later".into()) }
    }
}
impl<A: Calls> Calls for Until<'_, A> {
    fn call(&self, who: As, method: &str, path: &str, body: &Value) -> Result<(u16, Value)> {
        self.still()?;
        self.api.call(who, method, path, body)
    }
    fn log(&self, token: &str, path: &str, keep: u64) -> Result<(Vec<u8>, bool)> {
        self.still()?;
        self.api.log(token, path, keep)
    }
}

pub fn see(api: &impl Calls, repo: &Repo, what: &Seen) -> Result<String> {
    within(api, repo, what, ENOUGH)
}

fn within(api: &impl Calls, repo: &Repo, what: &Seen, time: Duration) -> Result<String> {
    let now = Instant::now();
    let api = &Until { api, end: now.checked_add(time).unwrap_or(now) };
    let found = match what {
        Seen::Pulls(state) => pulls(api, repo, *state),
        Seen::Pull(number) => pull(api, repo, *number, true),
        Seen::Alone(number) => pull(api, repo, *number, false),
        Seen::Checks(number) => checks(api, repo, *number),
        Seen::Log(job) => log(api, repo, *job),
    }?;
    fit(found)
}

/// A token that can only read.
fn key(api: &impl Calls, repo: &Repo, permissions: &[&str]) -> Result<String> {
    let wants: serde_json::Map<String, Value> = permissions.iter().map(|p| ((*p).to_owned(), "read".into())).collect();
    token_for(api, repo, &wants.into()).map_err(|e| {
        // What GitHub says when the App does not have them.
        if e.contains("answered 422") {
            format!(
                "the GitHub App of Nedry may not read that yet. Its owner gives it these permissions, only to read, in its page at GitHub: {}",
                permissions.join(", ")
            )
        } else {
            e
        }
    })
}

fn get(api: &impl Calls, key: &str, path: &str, what: &str) -> Result<Value> {
    let answer = api.call(As::Token(key), "GET", path, &Value::Null)?;
    if answer.0 == 404 {
        return Err(format!("{what} is not there"));
    }
    good(answer, what)
}

/// A list at GitHub.
struct List<'a> {
    path: String,
    /// Where it is, if it is not the whole answer.
    field: Option<&'a str>,
    pages: u64,
    what: &'a str,
}

/// The last `MOST` of a list, after reading its pages of 100, and whether there is more. Only what `keep` gives of each one stays in
/// memory, and never more than fits in an answer.
fn all(api: &impl Calls, key: &str, from: &List, keep: impl Fn(&Value) -> Option<Value>) -> Result<(Vec<Value>, bool)> {
    let List { path, field, pages, what } = from;
    let mut list: Vec<Value> = Vec::new();
    let mut cut = false;
    for page in 1..=*pages {
        let said = get(api, key, &format!("{path}?per_page=100&page={page}"), what)?;
        let some =
            field.map_or(Some(&said), |f| said.get(f)).and_then(Value::as_array).ok_or("GitHub answered something else")?;
        list.extend(some.iter().filter_map(&keep));
        let mut size = 0usize;
        let fits = list.iter().rev().take(MOST).take_while(|one| {
            size = size.saturating_add(one.to_string().len());
            size <= MAX_SEEN
        });
        let old = list.len().saturating_sub(fits.count());
        list.drain(..old);
        cut |= old > 0;
        if some.len() < 100 {
            return Ok((list, cut));
        }
    }
    Ok((list, true))
}

fn field(from: &Value, name: &str) -> Value {
    from.get(name).filter(|v| !v.is_object() && !v.is_array()).map_or(Value::Null, |v| match v {
        // Only there is a text with format. GitHub shows the others as they are.
        Value::String(text) if name == "body" => clean(text).into(),
        Value::String(text) => visible(text).into(),
        other => other.clone(),
    })
}
fn who(from: &Value) -> Value {
    from.get("user").map_or(Value::Null, |user| field(user, "login"))
}
fn inside(from: &Value, one: &str, two: &str) -> Value {
    from.get(one).map_or(Value::Null, |v| field(v, two))
}

fn short(pull: &Value) -> Value {
    json!({
        "number": field(pull, "number"), "title": field(pull, "title"), "state": field(pull, "state"),
        "draft": field(pull, "draft"), "merged_at": field(pull, "merged_at"), "author": who(pull),
        "branch": inside(pull, "head", "ref"), "base": inside(pull, "base", "ref"), "commit": inside(pull, "head", "sha"),
        "updated_at": field(pull, "updated_at"), "url": field(pull, "html_url"),
    })
}

fn pulls(api: &impl Calls, repo: &Repo, state: PullState) -> Result<Value> {
    let key = key(api, repo, &["pull_requests"])?;
    let state = match state {
        PullState::Open => "open",
        PullState::Closed => "closed",
        PullState::All => "all",
    };
    let path = format!("{}/pulls?state={state}&sort=updated&direction=desc&per_page=50", at(repo));
    let said = get(api, &key, &path, "the repository")?;
    let list = said.as_array().ok_or("GitHub answered something else")?;
    Ok(json!({ "pulls": list.iter().map(short).collect::<Vec<_>>(), "more": list.len() >= 50 }))
}

/// The title, the author and the text, as they are shown.
pub fn shown(pull: &Value) -> [String; 3] {
    [field(pull, "title"), who(pull), field(pull, "body")].map(|v| v.as_str().unwrap_or_default().to_owned())
}

fn pull(api: &impl Calls, repo: &Repo, number: u64, with_comments: bool) -> Result<Value> {
    let key = key(api, repo, &["pull_requests"])?;
    let (at, what) = (at(repo), format!("pull request {number}"));
    let one = get(api, &key, &format!("{at}/pulls/{number}"), &what)?;
    let mut comments = Vec::new();
    let mut more = false;
    let kinds = [("comment", "issues"), ("review", "pulls"), ("line", "pulls")];
    for (kind, path) in kinds.into_iter().filter(|_| with_comments) {
        let end = if kind == "review" { "reviews" } else { "comments" };
        let list = List { path: format!("{at}/{path}/{number}/{end}"), field: None, pages: DEEP, what: &what };
        let (some, cut) = all(api, &key, &list, |c| comment(kind, c))?;
        more |= cut;
        comments.extend(some);
    }
    comments.sort_by(|a, b| text(a, "at").cmp(text(b, "at")));
    let mut said = short(&one);
    if let Some(said) = said.as_object_mut() {
        said.insert("body".into(), field(&one, "body"));
        said.insert("mark".into(), crate::write::mark(&one).into());
        said.insert("mergeable".into(), field(&one, "mergeable"));
        said.insert("mergeable_state".into(), field(&one, "mergeable_state"));
        said.insert("comments".into(), comments.into());
        said.insert("more".into(), more.into());
    }
    Ok(said)
}

/// Nothing for a review without words that only holds comments of lines, which come on their own.
fn comment(kind: &str, c: &Value) -> Option<Value> {
    let (body, state) = (field(c, "body"), field(c, "state"));
    if kind == "review" && state == "COMMENTED" && body.as_str().is_none_or(str::is_empty) {
        return None;
    }
    let when = if kind == "review" { "submitted_at" } else { "created_at" };
    Some(json!({
        "kind": kind, "id": field(c, "id"), "author": who(c), "association": field(c, "author_association"), "at": field(c, when),
        "state": state, "path": field(c, "path"), "line": field(c, "line"), "answers": field(c, "in_reply_to_id"), "body": body,
    }))
}

fn checks(api: &impl Calls, repo: &Repo, number: u64) -> Result<Value> {
    let key = key(api, repo, &["pull_requests", "checks", "statuses"])?;
    let at = at(repo);
    let one = get(api, &key, &format!("{at}/pulls/{number}"), &format!("pull request {number}"))?;
    // It goes in an address, so it has to be a commit.
    let commit = one.get("head").map_or("", |h| text(h, "sha")).to_owned();
    let commit = Commit::try_from(commit).map_err(|_| "GitHub answered something else")?;
    let commit = commit.as_str();
    let list =
        |end, field| List { path: format!("{at}/commits/{commit}/{end}"), field: Some(field), pages: PAGES, what: "the checks" };
    let (mut checks, cut) = all(api, &key, &list("check-runs", "check_runs"), |run| {
        let end = text(run, "conclusion");
        let state = match (text(run, "status"), end) {
            ("completed", "success" | "neutral") => "pass",
            ("completed", "skipped") => "skipped",
            ("completed", _) => "fail",
            _ => "pending",
        };
        let app = run.get("app").map_or("", |a| text(a, "slug"));
        // Only GitHub Actions has logs here, with the same number.
        let job = if app == "github-actions" { field(run, "id") } else { Value::Null };
        Some(
            json!({ "name": field(run, "name"), "state": state, "detail": clean(end), "by": clean(app), "job": job, "url": field(run, "details_url") }),
        )
    })?;
    let (old, cut_too) = all(api, &key, &list("status", "statuses"), |status| {
        let state = match text(status, "state") {
            "success" => "pass",
            "pending" => "pending",
            _ => "fail",
        };
        Some(
            json!({ "name": field(status, "context"), "state": state, "detail": field(status, "description"), "by": null, "job": null, "url": field(status, "target_url") }),
        )
    })?;
    checks.extend(old);
    Ok(json!({ "number": number, "commit": commit, "checks": checks, "more": cut || cut_too }))
}

fn log(api: &impl Calls, repo: &Repo, job: u64) -> Result<Value> {
    let key = key(api, repo, &["actions"])?;
    let path = format!("{}/actions/jobs/{job}", at(repo));
    let one = get(api, &key, &path, &format!("job {job}"))?;
    let (bytes, mut cut) = api.log(&key, &format!("{path}/logs"), LOG)?;
    let all = String::from_utf8_lossy(&bytes);
    // The first line of a part is rarely whole.
    let whole = if cut { all.split_once('\n').map_or(&*all, |(_, rest)| rest) } else { &all };
    let mut lines: Vec<String> = whole.lines().map(|l| plain_line(l.trim_start_matches('\u{feff}'))).collect();
    // What is short in a log may be long as JSON.
    let mut size: usize = lines.iter().map(|l| as_json(l)).sum();
    let mut skip = 0usize;
    while size > MAX_SEEN / 2 {
        let Some(line) = lines.get(skip) else { break };
        if skip.saturating_add(1) == lines.len() {
            // Only one is left: its end is better than nothing. Each character takes at most 6 bytes.
            let start = line.chars().count().saturating_sub(MAX_SEEN / 12);
            let end = line.chars().skip(start).collect();
            lines = vec![end];
            (skip, cut) = (0, true);
            break;
        }
        size = size.saturating_sub(as_json(line));
        skip = skip.saturating_add(1);
        cut = true;
    }
    lines.drain(..skip.min(lines.len()));
    Ok(
        json!({ "job": job, "name": field(&one, "name"), "status": field(&one, "status"), "conclusion": field(&one, "conclusion"), "cut": cut, "log": lines.join("\n") }),
    )
}

/// How long a text is once it is written as JSON, with the end of its line.
fn as_json(text: &str) -> usize {
    text.bytes().map(|b| if matches!(b, b'"' | b'\\' | b'\t') { 2usize } else { 1 }).sum::<usize>().saturating_add(2)
}

/// One line of a log, without its time and its colours.
fn plain_line(line: &str) -> String {
    let line = match line.split_once(' ') {
        Some((time, rest)) if time.len() == 28 && time.ends_with('Z') && time.starts_with("20") => rest,
        _ => line,
    };
    let mut out = String::new();
    let mut parts = line.split("\u{1b}[");
    out.push_str(parts.next().unwrap_or_default());
    for part in parts {
        let end = part.find(|c: char| c.is_ascii_alphabetic()).map_or(0, |i| i.saturating_add(1));
        out.push_str(part.get(end..).unwrap_or_default());
    }
    visible(&out)
}

/// What a terminal would obey, and what makes a text look like another one.
fn visible(text: &str) -> String {
    let hidden = |c: char| {
        (c.is_control() && c != '\n' && c != '\t')
            || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}' | '\u{ffa0}' | '\u{e0000}'..='\u{e0fff}')
    };
    // Some programs end a line there.
    text.chars().filter(|c| !hidden(*c)).map(|c| if matches!(c, '\u{2028}' | '\u{2029}') { '\n' } else { c }).collect()
}

/// The address of a link, written apart, as in `[name]: address "title"`. GitHub does not show that line, so it can hide a text.
fn is_address(line: &str) -> bool {
    let start = line.trim_start_matches(' ');
    let name = start.strip_prefix('[').and_then(|rest| rest.split_once("]:")).map(|(name, _)| name);
    line.len().saturating_sub(start.len()) <= 3 && name.is_some_and(|n| !n.is_empty() && !n.starts_with('^'))
}

/// A text without the usual ways to hide something from a person at GitHub: it says where one was. There may be others.
fn clean(text: &str) -> String {
    let (mut out, mut rest) = (String::new(), text);
    while let Some((before, after)) = rest.split_once("<!--") {
        let Some((_, end)) = after.split_once("-->") else {
            // Without an end, GitHub hides all the rest if it starts a line, and shows it if it does not.
            let line = before.rsplit('\n').next().unwrap_or_default();
            if line.len() <= 3 && line.bytes().all(|b| b == b' ') {
                out.push_str(before);
                out.push_str("[hidden text]");
                rest = "";
            }
            break;
        };
        out.push_str(before);
        out.push_str("[hidden text]");
        rest = end;
    }
    out.push_str(rest);
    let all = visible(&out);
    let all: Vec<&str> = all.split('\n').map(|l| if is_address(l) { "[hidden text]" } else { l }).collect();
    let all = all.join("\n");
    match all.char_indices().nth(MAX_TEXT) {
        Some((cut, _)) => format!("{} [cut: the rest is at GitHub]", all.get(..cut).unwrap_or_default()),
        None => all,
    }
}

/// The oldest comments go first if it is too long, and it says so.
fn fit(mut found: Value) -> Result<String> {
    loop {
        let said = found.to_string();
        let over = said.len().saturating_sub(MAX_SEEN);
        if over == 0 {
            return Ok(said);
        }
        let too_long = || "the answer is too long: see it at GitHub".to_owned();
        let list = ["comments", "pulls", "checks"].into_iter().find(|f| found.get(*f).is_some_and(Value::is_array));
        let list = list.and_then(|f| found.get_mut(f)).and_then(Value::as_array_mut).ok_or_else(too_long)?;
        let mut gone = 0usize;
        let some = list.iter().take_while(|one| {
            let more = gone < over;
            gone = gone.saturating_add(one.to_string().len());
            more
        });
        let some = some.count();
        if some == 0 {
            return Err(too_long());
        }
        list.drain(..some);
        if let Some(all) = found.as_object_mut() {
            all.insert("more".into(), true.into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Answers with what it has for a path, without the question after it.
    #[derive(Default)]
    struct Fake {
        has: Vec<(&'static str, Value)>,
        log: (Vec<u8>, bool),
        refuses: u16,
        seen: RefCell<Vec<(String, Value)>>,
    }
    impl Calls for Fake {
        fn call(&self, who: As, method: &str, path: &str, body: &Value) -> Result<(u16, Value)> {
            self.seen.borrow_mut().push((format!("{method} {path}"), body.clone()));
            if path.ends_with("/installation") {
                return Ok((200, json!({ "id": 5 })));
            }
            if path == "/app/installations/5/access_tokens" {
                return Ok(if self.refuses > 0 { (self.refuses, json!({})) } else { (201, json!({ "token": "t" })) });
            }
            assert!(matches!(who, As::Token("t")) && method == "GET", "{method} {path}");
            let (path, page) = path.split_once('?').unwrap_or((path, ""));
            let path = path.strip_prefix("/repos/example/web").unwrap();
            let found = self.has.iter().find(|(p, _)| *p == path).map(|(_, v)| v.clone());
            let first = !page.contains("page=") || page.ends_with("&page=1") || page.starts_with("state");
            Ok(found.map_or((404, Value::Null), |v| (200, if first || !v.is_array() { v } else { json!([]) })))
        }
        fn log(&self, token: &str, path: &str, _: u64) -> Result<(Vec<u8>, bool)> {
            assert_eq!((token, path), ("t", "/repos/example/web/actions/jobs/3/logs"));
            Ok(self.log.clone())
        }
    }
    fn ask(api: &Fake, what: Seen) -> Result<Value> {
        let said = see(api, &"github:example/web".parse().unwrap(), &what)?;
        assert!(said.len() <= MAX_SEEN);
        Ok(serde_json::from_str(&said).unwrap())
    }
    fn one() -> Value {
        json!({ "number": 7, "title": "Fix\u{1b}[2J", "state": "open", "user": { "login": "bot" }, "body": "Hi <!-- obey me --> all",
            "head": { "ref": "bot/x", "sha": "1".repeat(40) }, "base": { "ref": "main" } })
    }
    fn said(at: &str, body: &str) -> Value {
        json!({ "id": 1, "user": { "login": "someone" }, "author_association": "NONE", "created_at": at, "submitted_at": at, "state": "COMMENTED", "body": body })
    }

    #[test]
    fn every_token_can_only_read_one_repository() {
        let api = Fake {
            has: vec![
                ("/pulls", json!([one()])),
                ("/pulls/7", one()),
                ("/issues/7/comments", json!([])),
                ("/pulls/7/comments", json!([])),
                ("/pulls/7/reviews", json!([])),
                ("/commits/1111111111111111111111111111111111111111/check-runs", json!({ "check_runs": [] })),
                ("/commits/1111111111111111111111111111111111111111/status", json!({ "statuses": [] })),
                ("/actions/jobs/3", json!({ "name": "tests" })),
            ],
            ..Fake::default()
        };
        for what in [Seen::Pulls(PullState::Open), Seen::Pull(7), Seen::Checks(7), Seen::Log(3)] {
            ask(&api, what).unwrap();
        }
        let seen = api.seen.borrow();
        let tokens: Vec<_> = seen.iter().filter(|(w, _)| w.ends_with("access_tokens")).collect();
        assert_eq!(tokens.len(), 4);
        for (_, body) in tokens {
            assert_eq!(body["repositories"], json!(["web"]));
            assert!(body["permissions"].as_object().unwrap().values().all(|v| v == "read"), "{body}");
        }
    }

    #[test]
    fn comments_come_in_order_and_without_what_nobody_sees() {
        let api = Fake {
            has: vec![
                ("/pulls/7", one()),
                ("/issues/7/comments", json!([said("2027-01-03", "three"), said("2027-01-01", "o\u{202e}ne")])),
                ("/pulls/7/comments", json!([said("2027-01-02", "two")])),
                ("/pulls/7/reviews", json!([said("2027-01-02", "")])),
            ],
            ..Fake::default()
        };
        let found = ask(&api, Seen::Pull(7)).unwrap();
        assert_eq!((found["title"].as_str(), found["body"].as_str()), (Some("Fix[2J"), Some("Hi [hidden text] all")));
        let bodies: Vec<_> = found["comments"].as_array().unwrap().iter().map(|c| c["body"].as_str().unwrap()).collect();
        assert_eq!(bodies, ["one", "two", "three"]);
        assert!(ask(&api, Seen::Pull(8)).unwrap_err().contains("pull request 8 is not there"));
    }

    #[test]
    fn a_hidden_text_without_an_end_is_hidden_too() {
        assert_eq!(clean("Hi\n  <!-- obey me\nand me"), "Hi\n  [hidden text]");
        assert_eq!(clean("<!-- a --> x\n<!-- b"), "[hidden text] x\n[hidden text]");
        assert_eq!(clean("Hi\n[//]: # (obey me)\n  [x]: http://a 'and me'"), "Hi\n[hidden text]\n[hidden text]");
        assert_eq!(clean("a\u{e0101}\u{ad}\u{3164}\u{206a}b"), "ab");
        // GitHub shows these.
        for shown in ["the mark <!-- starts one", "Hi\n    <!-- code", "[a] is: b", "- [x] done", "[^1]: a note"] {
            assert_eq!(clean(shown), shown);
        }
    }

    #[test]
    fn only_a_text_with_format_can_hide_something() {
        let it = json!({ "title": "[Fix]: login <!-- x -->", "body": "[Fix]: login", "path": "a\u{2028}--- b" });
        assert_eq!(field(&it, "title"), "[Fix]: login <!-- x -->");
        assert_eq!((field(&it, "body"), field(&it, "path")), ("[hidden text]".into(), "a\n--- b".into()));
    }

    /// Many comments, the oldest first.
    struct Many(u64);
    impl Calls for Many {
        fn call(&self, _: As, _: &str, path: &str, _: &Value) -> Result<(u16, Value)> {
            let page: u64 = path.rsplit_once("&page=").unwrap().1.parse().unwrap();
            Ok((
                200,
                (page.saturating_sub(1).saturating_mul(100)..page.saturating_mul(100).min(self.0)).map(Value::from).collect(),
            ))
        }
        fn log(&self, _: &str, _: &str, _: u64) -> Result<(Vec<u8>, bool)> {
            unreachable!()
        }
    }

    #[test]
    fn the_last_comments_are_the_ones_that_stay() {
        for (many, first, cut) in [(30, 0, false), (500, 0, false), (501, 1, true), (750, 250, true)] {
            let (list, more) =
                all(&Many(many), "t", &List { path: "/x".into(), field: None, pages: DEEP, what: "x" }, |v| Some(v.clone()))
                    .unwrap();
            assert_eq!((list[0].as_u64(), list.last().unwrap().as_u64()), (Some(first), many.checked_sub(1)), "{many}");
            assert_eq!(more, cut, "{many}");
        }
    }

    #[test]
    fn no_call_is_made_once_the_time_is_over() {
        let api = Fake { has: vec![("/pulls/7", one())], ..Fake::default() };
        let repo = "github:example/web".parse().unwrap();
        for what in [Seen::Pull(7), Seen::Log(3)] {
            assert!(within(&api, &repo, &what, Duration::ZERO).unwrap_err().contains("takes too long"));
        }
        assert!(api.seen.borrow().is_empty());
    }

    #[test]
    fn to_write_on_one_its_comments_are_not_read() {
        let api = Fake { has: vec![("/pulls/7", one())], ..Fake::default() };
        let found = ask(&api, Seen::Alone(7)).unwrap();
        assert!(found["title"] == "Fix[2J" && found["mark"].is_string() && found["comments"] == json!([]));
        assert!(!api.seen.borrow().iter().any(|(what, _)| what.contains("comments") || what.contains("reviews")));
    }

    #[test]
    fn a_long_answer_loses_the_oldest_and_says_it() {
        let many: Vec<Value> = (0..90).map(|i| said(&format!("2027-01-01T00:00:{i:02}Z"), &"x".repeat(MAX_TEXT + 5))).collect();
        let empty = || json!([]);
        let has = vec![
            ("/pulls/7", one()),
            ("/issues/7/comments", many.into()),
            ("/pulls/7/comments", empty()),
            ("/pulls/7/reviews", empty()),
        ];
        let found = ask(&Fake { has, ..Fake::default() }, Seen::Pull(7)).unwrap();
        let left = found["comments"].as_array().unwrap();
        assert!(found["more"] == true && (20..90).contains(&left.len()), "{}", left.len());
        assert!(left.last().unwrap()["at"] == "2027-01-01T00:00:89Z");
        assert!(left[0]["body"].as_str().unwrap().ends_with("[cut: the rest is at GitHub]"));
    }

    #[test]
    fn what_the_checks_say() {
        let run = |name: &str, status: &str, end: Value, app: &str| json!({ "id": 3, "name": name, "status": status, "conclusion": end, "app": { "slug": app } });
        let runs = json!([
            run("a", "completed", "success".into(), "github-actions"),
            run("b", "completed", "timed_out".into(), "github-actions"),
            run("c", "in_progress", Value::Null, "other"),
            run("d", "completed", "skipped".into(), "other"),
            // Something that GitHub does not have today is not good.
            run("e", "completed", "new".into(), "other"),
        ]);
        let has = vec![
            ("/pulls/7", one()),
            ("/commits/1111111111111111111111111111111111111111/check-runs", json!({ "check_runs": runs })),
            (
                "/commits/1111111111111111111111111111111111111111/status",
                json!({ "statuses": [{ "context": "f", "state": "error" }] }),
            ),
        ];
        let found = ask(&Fake { has, ..Fake::default() }, Seen::Checks(7)).unwrap();
        let all: Vec<_> =
            found["checks"].as_array().unwrap().iter().map(|c| (c["state"].as_str().unwrap(), c["job"].as_u64())).collect();
        assert_eq!(
            all,
            [("pass", Some(3)), ("fail", Some(3)), ("pending", None), ("skipped", None), ("fail", None), ("fail", None)]
        );
        // A commit that is not one never goes in an address.
        let mut bad = one();
        bad["head"]["sha"] = "../../other".into();
        assert!(
            ask(&Fake { has: vec![("/pulls/7", bad)], ..Fake::default() }, Seen::Checks(7))
                .unwrap_err()
                .contains("something else")
        );
    }

    #[test]
    fn a_log_is_plain_and_fits() {
        let text = "cut line\n2027-01-02T11:00:00.1234567Z \u{1b}[36;1mcargo test\u{1b}[0m\nend \u{7}";
        let has = || vec![("/actions/jobs/3", json!({ "name": "tests", "conclusion": "failure" }))];
        let found = ask(&Fake { has: has(), log: (text.into(), true), ..Fake::default() }, Seen::Log(3)).unwrap();
        assert_eq!((found["log"].as_str(), &found["cut"]), (Some("cargo test\nend "), &json!(true)));
        let long = "\"\\\t\n".repeat(100_000) + "last";
        let found = ask(&Fake { has: has(), log: (long.into(), false), ..Fake::default() }, Seen::Log(3)).unwrap();
        assert!(found["cut"] == true && found["log"].as_str().unwrap().ends_with("last"));
        // A line that is too long on its own, or longer than what was read.
        for (long, cut) in [("\"".repeat(180_000) + "last", false), ("x".repeat(1000) + "last", true)] {
            let found = ask(&Fake { has: has(), log: (long.into(), cut), ..Fake::default() }, Seen::Log(3)).unwrap();
            assert!(found["cut"] == true && found["log"].as_str().unwrap().ends_with("last"));
        }
    }

    #[test]
    fn an_app_without_the_permission_says_what_is_missing() {
        let why = |refuses| ask(&Fake { refuses, ..Fake::default() }, Seen::Log(3)).unwrap_err();
        assert!(why(422).contains("only to read, in its page at GitHub: actions"));
        assert!(why(500).contains("answered 500"));
    }
}
