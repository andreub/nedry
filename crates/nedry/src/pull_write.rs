//! Writing on a pull request, each thing with its approval. The host reads the pull request through the keeper, so the approver
//! sees what GitHub has and not what the requester says. See `docs/design.md`.

use std::io::Read;
use std::sync::Arc;
use std::time::Instant;

use nedry_approval::{AuthorizedPull, Site, authorize_pull};
use nedry_core::{
    AskPull, CliEvent, Commit, EXIT_REFUSED, EXIT_UNAVAILABLE, EventKind, MAX_REASON_CHARS, OrderKind, PendingPull, PullAct,
    PullFacts, PullNow, Question as Asked, Repo, Requester, Seen, b64, pull_code,
};
use serde_json::{Value, json};

use crate::daemon::{Daemon, Out, Question, Stop, audit, now, state_of};
use crate::host_key::HostKey;
use crate::hub::{Answer, Kind};
use crate::{cli, config, pulls};

pub const ORDERS: [&str; 5] = ["comment", "review", "edit", "close", "reopen"];
/// More than what can be sent, to say that it is too long instead of cutting it.
const MAX_FILE: u64 = 1024 * 1024;

pub fn main(args: &[String]) -> i32 {
    let ask = parse(args).and_then(|(repo, ask)| Ok(ask(repo.map_or_else(pulls::here, Ok)?)));
    match ask {
        Ok(ask) => cli::talk(&ask, &cli::socket(), true).unwrap_or_else(|e| {
            eprintln!("nedry: not available: {e}");
            EXIT_UNAVAILABLE
        }),
        Err(e) => {
            eprintln!("nedry: {e}\n\n{}", pulls::USAGE);
            EXIT_REFUSED
        }
    }
}

fn file(name: &str) -> Result<String, String> {
    let mut text = String::new();
    let from: Box<dyn Read> = match name {
        "-" => Box::new(std::io::stdin()),
        name => Box::new(std::fs::File::open(name).map_err(|e| format!("{name}: {e}"))?),
    };
    from.take(MAX_FILE).read_to_string(&mut text).map_err(|e| format!("{name}: {e}"))?;
    Ok(text)
}

fn parse(args: &[String]) -> Result<(Option<Repo>, impl FnOnce(Repo) -> AskPull + use<>), String> {
    let mut args = args.iter().map(String::as_str);
    let order = args.next().unwrap_or_default();
    let (mut repo, mut number, mut title, mut body, mut changes, mut reason) = (None, None, None, None, false, String::new());
    let writes = matches!(order, "comment" | "review" | "edit");
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg {
            "-R" | "--repo" => repo = Some(pulls::repo(value()?)?),
            "--reason" => value()?.clone_into(&mut reason),
            "--body" | "-b" if writes && body.is_none() => body = Some(value()?.to_owned()),
            "--body-file" | "-F" if writes && body.is_none() => body = Some(file(value()?)?),
            "--title" | "-t" if order == "edit" => title = Some(value()?.to_owned()),
            "--request-changes" if order == "review" => changes = true,
            "--approve" => return Err("Nedry never approves a pull request: a person does it at GitHub".into()),
            text if number.is_none() && !text.starts_with('-') => number = Some(pulls::number(text)?),
            other => return Err(format!("not understood: {other}")),
        }
    }
    let number = number.ok_or("which number?")?;
    let say = |body: Option<String>| body.ok_or("what does it say? Use --body TEXT or --body-file FILE");
    let act = match order {
        "comment" => PullAct::Comment { body: say(body)? },
        "review" => PullAct::Review { body: say(body)?, changes },
        "edit" => PullAct::Edit { title, body },
        "close" => PullAct::Close,
        "reopen" => PullAct::Reopen,
        other => return Err(format!("not understood: {other}")),
    };
    act.check()?;
    Ok((repo, move |repo| AskPull { git_pull_request: repo, number, act, reason }))
}

/// What the approver sees, from the answer of the keeper.
fn now_there(said: &Value, act: &PullAct) -> Result<PullNow, String> {
    let text = |field: &str| said.get(field).and_then(Value::as_str).unwrap_or_default().to_owned();
    let mark = text("mark");
    if mark.is_empty() {
        return Err("the keeper is older than this host and cannot write on pull requests: update it".into());
    }
    let open = match text("state").as_str() {
        "open" => true,
        "closed" => false,
        _ => return Err("the keeper answered something else".into()),
    };
    let commit = Commit::try_from(text("commit")).map_err(|_| "the keeper answered something else")?;
    let body = matches!(act, PullAct::Edit { body: Some(_), .. }).then(|| text("body"));
    Ok(PullNow { title: text("title"), author: text("author"), open, commit, body, mark })
}

/// Why nobody should be asked for that.
fn useless(said: &Value, act: &PullAct, open: bool) -> Option<&'static str> {
    let merged = said.get("merged_at").is_some_and(|v| !v.is_null());
    match act {
        PullAct::Close if !open => Some("it is closed already"),
        PullAct::Reopen if open => Some("it is open already"),
        PullAct::Reopen if merged => Some("it was merged, so it cannot be open again"),
        PullAct::Review { .. } if !open => Some("it is closed: a review is for an open one"),
        _ => None,
    }
}

impl Daemon {
    pub fn pull_request(&self, cli: &Arc<Out>, who: &Requester, ask: AskPull) -> Result<i32, Stop> {
        let refuse = |why: String| (EXIT_REFUSED, why);
        let missing = |why: String| (EXIT_UNAVAILABLE, why);
        let AskPull { git_pull_request: repo, number, act, reason } = ask;
        self.config.github().map_err(missing)?;
        // Policy first: GitHub is not asked for what it does not allow.
        let policy = self.policy_for(who).map_err(refuse)?;
        let rule = policy.pull_rule(&who.name, &repo).ok_or_else(|| {
            refuse(format!("{} may not write on the pull requests of {repo}: it needs a git-push rule", who.name))
        })?;
        if policy.read(&who.name, &repo).is_none() {
            return Err(refuse(format!("{} also needs a git-read rule for {repo}", who.name)));
        }
        act.check().map_err(refuse)?;
        if reason.chars().count() > MAX_REASON_CHARS {
            return Err(refuse("the reason is too long".into()));
        }
        let credentials = self.credentials(&rule.approvers).map_err(refuse)?;
        let slot = self.limiter.begin(&who.label(), &self.config.limits, Instant::now()).map_err(refuse)?;

        let question = Asked {
            v: 1,
            host: self.config.host.clone(),
            requester: who.name.clone(),
            repo: repo.clone(),
            what: Seen::Alone(number),
            created_at: now(),
        };
        let said = HostKey::load(&self.dir).and_then(|key| key.question(&question)).and_then(|q| self.hub.see(&q));
        let said: Value = serde_json::from_slice(&said.map_err(missing)?).map_err(|e| missing(e.to_string()))?;
        let there = now_there(&said, &act).map_err(missing)?;
        if let Some(why) = useless(&said, &act, there.open) {
            return Err(refuse(format!("pull request {number}: {why}")));
        }

        let facts = PullFacts {
            host: self.config.host.clone(),
            requester: who.clone(),
            repo,
            number,
            now: there,
            act,
            reason,
            rule: rule.rule,
            time: now(),
        };
        let pending = PendingPull::new(facts).map_err(refuse)?;
        let (id, expires_at) = (pending.write().id.clone(), pending.write().expires_at);
        let code = pull_code(pending.bytes());
        let event = self.event(&id, &code, expires_at);
        let shown = self.view.show_pull(&pending, &code);
        let question = Question { id: &id, kind: Kind::Pull, bytes: pending.bytes(), expires_at, event: &event };
        let answer = self.wait_answer(cli, &question, &credentials);
        self.hub.forget(&id);
        drop(shown);
        let authorized = answer.and_then(|a| self.decide_pull(pending, a, who));
        drop(slot);
        let job = match authorized {
            Ok(job) => job,
            Err(stop) => {
                let (state, kind) = state_of(&stop);
                self.tell(&event, kind);
                self.hub.report(&id, state, None);
                return Err(stop);
            }
        };

        // Without the text: GitHub has it.
        let write = job.write();
        let detail = |end: Option<&str>| json!({ "id": id, "by": job.by(), "repo": write.repo, "number": number, "act": name(&write.act), "end": end });
        // Written before anything goes to GitHub.
        audit("pull request", &self.config.host, who, detail(None));
        cli.send(&CliEvent::Started);
        self.hub.report(&id, "running", None);
        self.tell(&event, EventKind::Running);
        let sent = HostKey::load(&self.dir)
            .and_then(|key| key.order(OrderKind::Pull, job.proof().0, job.proof().1))
            .and_then(|order| self.hub.order(&order, None));
        audit("pull request done", &self.config.host, who, detail(Some(sent.as_ref().err().map_or("done", String::as_str))));
        self.tell(&event, if sent.is_ok() { EventKind::Done } else { EventKind::Failed });
        self.hub.report(&id, if sent.is_ok() { "succeeded" } else { "failed" }, Some(i32::from(sent.is_err())));
        let address = sent.map_err(|why| (1, why))?;
        cli.send(&CliEvent::Output { err: false, data: b64(format!("{address}\n").as_bytes()) });
        Ok(0)
    }

    /// Like `decide`: with the files in force now.
    fn decide_pull(&self, pending: PendingPull, answer: Answer, who: &Requester) -> Result<AuthorizedPull, Stop> {
        let assertion = self.assertion(answer, who)?;
        let unavailable = |e| (EXIT_UNAVAILABLE, e);
        let asked = pending.write();
        let policy = self.policy_for(who).map_err(unavailable)?;
        let rule = policy.pull_rule(&who.name, &asked.repo).filter(|r| r.rule == asked.rule);
        let (Some(rule), Some(_)) = (rule, policy.read(&who.name, &asked.repo)) else {
            return Err((EXIT_REFUSED, "the policy changed while waiting".into()));
        };
        let pinned = config::approvers(&self.dir).map_err(unavailable)?;
        let site = Site { origin: &self.config.origin, rp_id: &self.config.hub_name };
        let id = asked.id.clone();
        let done = authorize_pull(pending, &assertion, &site, &pinned, &rule.approvers, now());
        self.checked(done, &id, who)
    }
}

pub fn name(act: &PullAct) -> &'static str {
    match act {
        PullAct::Comment { .. } => "comment",
        PullAct::Review { changes: false, .. } => "review",
        PullAct::Review { changes: true, .. } => "request changes",
        PullAct::Edit { .. } => "edit",
        PullAct::Close => "close",
        PullAct::Reopen => "reopen",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(args: &[&str]) -> Result<AskPull, String> {
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        parse(&args).map(|(repo, ask)| ask(repo.unwrap_or_else(|| "github:example/web".parse().unwrap())))
    }

    #[test]
    fn what_is_asked_for() {
        let ask = asked(&["comment", "#7", "--body", "Hi there", "--reason", "why", "-R", "Example/other"]).unwrap();
        assert_eq!((ask.number, ask.reason.as_str(), ask.git_pull_request.name()), (7, "why", "other"));
        assert_eq!(ask.act, PullAct::Comment { body: "Hi there".into() });
        let act = |args: &[&str]| asked(args).unwrap().act;
        assert_eq!(act(&["review", "7", "-b", "No", "--request-changes"]), PullAct::Review { body: "No".into(), changes: true });
        assert_eq!(act(&["edit", "7", "--title", "New"]), PullAct::Edit { title: Some("New".into()), body: None });
        assert_eq!((act(&["close", "7"]), act(&["reopen", "7"])), (PullAct::Close, PullAct::Reopen));
        for bad in [
            &["comment", "7"][..],
            &["comment", "--body", "x"],
            &["comment", "7", "--body", ""],
            &["comment", "7", "--body", "x", "--request-changes"],
            &["review", "7", "--approve"],
            &["edit", "7"],
            &["close", "7", "--body", "x"],
            &["merge", "7"],
        ] {
            assert!(asked(bad).is_err(), "{bad:?}");
        }
        assert!(asked(&["review", "7", "--approve"]).unwrap_err().contains("a person does it"));
    }

    #[test]
    fn nobody_is_asked_for_what_cannot_be_done() {
        let said = json!({ "title": "Fix", "author": "x", "state": "closed", "merged_at": "2027", "commit": "1".repeat(40), "body": "Old", "mark": "m" });
        let edit = PullAct::Edit { title: None, body: Some("New".into()) };
        assert_eq!(now_there(&said, &edit).unwrap().body.as_deref(), Some("Old"));
        assert_eq!(now_there(&said, &PullAct::Close).unwrap().body, None);
        let review = PullAct::Review { body: "x".into(), changes: false };
        for (act, open, why) in [
            (PullAct::Close, false, true),
            (PullAct::Close, true, false),
            (PullAct::Reopen, true, true),
            (PullAct::Reopen, false, true),
            (review, false, true),
            (edit, false, false),
        ] {
            assert_eq!(useless(&said, &act, open).is_some(), why, "{act:?} {open}");
        }
        let mut old = said.clone();
        old["mark"] = Value::Null;
        assert!(now_there(&old, &PullAct::Close).unwrap_err().contains("older"));
    }
}
