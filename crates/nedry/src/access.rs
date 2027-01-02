//! Access to a repository of GitHub, with one approval. The requester asks with `nedry access`; `nedryd` makes the
//! key that reads and the rules, the keeper sets it up at GitHub, and then the policy changes. See `docs/design.md`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Instant;

use nedry_approval::{Site, authorize_access};
use nedry_core::{
    AccessFacts, AskAccess, CliEvent, EXIT_REFUSED, EXIT_UNAVAILABLE, EventKind, MAX_REASON_CHARS, OrderKind, PendingAccess,
    PolicyChange, Requester, access_code, b64,
};
use nedry_policy::{Policy, with_access};

use crate::daemon::{Asked, Daemon, Out, Question, Stop, audit, now, state_of};
use crate::host_key::HostKey;
use crate::hub::{Answer, Kind};
use crate::{cli, config, keys};

pub const USAGE: &str = "\
nedry access [--reason TEXT] github:OWNER/NAME
Ask for a repository of GitHub: to read it always, and to push to branches of your own (YOU/*), each push with its approval.
It has to exist, and the GitHub App of Nedry has to have it. Example:
  nedry access --reason 'To fix the login' github:owner/web
Exit code: 0 if you have it, 120 denied, 121 expired, 122 refused, 123 not available.";

pub fn main(args: &[String]) -> i32 {
    match parse(args) {
        Ok(ask) => cli::talk(&ask, &cli::socket(), false).unwrap_or_else(|e| {
            eprintln!("nedry: not available: {e}");
            EXIT_UNAVAILABLE
        }),
        Err(e) => {
            eprintln!("nedry: {e}\n\n{USAGE}");
            EXIT_REFUSED
        }
    }
}

fn parse(args: &[String]) -> Result<AskAccess, String> {
    let (mut reason, mut repo) = (String::new(), None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--reason" => reason.clone_from(args.next().ok_or("--reason needs a value")?),
            text if repo.is_none() && !text.starts_with('-') => repo = Some(text.parse()?),
            other => return Err(format!("not understood: {other}")),
        }
    }
    Ok(AskAccess { git_access: repo.ok_or("which repository?")?, reason })
}

/// Frees the only place when it is dropped.
struct Place<'a>(&'a AtomicBool);
impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Takes away the new key when it is dropped, unless it was approved: then GitHub may have it, and asking again uses the same.
struct NewKey<'a> {
    daemon: &'a Daemon,
    ask: (&'a str, &'a nedry_core::Repo),
    stays: bool,
}
impl Drop for NewKey<'_> {
    fn drop(&mut self) {
        if !self.stays {
            keys::discard(&self.daemon.dir, self.ask.0, self.ask.1);
        }
    }
}

impl Daemon {
    pub fn access(&self, cli: &Arc<Out>, who: &Requester, ask: AskAccess, asked: &mut Asked) -> Result<i32, Stop> {
        let refuse = |why: String| (EXIT_REFUSED, why);
        let missing = |why: String| (EXIT_UNAVAILABLE, why);
        let AskAccess { git_access: repo, reason } = ask;
        asked.set("kind", "access");
        asked.set("repo", repo.to_string());
        self.policy_for(who).map_err(refuse)?;
        self.config.github().map_err(missing)?;
        let Some(view) = self.config.signed_view().map_err(missing)?.map(str::to_owned) else {
            return Err(missing(
                "this host does not take changes from the phone (policy: signed): the admin gives access here".into(),
            ));
        };
        if reason.chars().count() > MAX_REASON_CHARS {
            return Err(refuse("the reason is too long".into()));
        }
        // Whoever gives it approves its pushes too.
        let mut givers = config::approvers(&self.dir).map_err(missing)?;
        givers.retain(|k| k.policy);
        if givers.is_empty() {
            return Err(missing("no passkey may change the policy here: sudo nedry approver policy NAME DEVICE on".into()));
        }
        let mut names: Vec<&str> = givers.iter().map(|k| k.approver.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        let keeper = self.hub.keeper_ready().map_err(missing)?;

        let old = self.texts().map_err(missing)?;
        let policy = with_access(&old.0, &who.name, &repo, &names).map_err(refuse)?;
        let known = keeper.repos.contains(&format!("{}/{}", repo.owner(), repo.name()));
        if policy == old.0 && known && keys::registered(&self.dir, &who.name, &repo) {
            return Err(refuse(format!("{} has access to {repo} already", who.name)));
        }
        // Its own ones, or what the rules said before.
        let branches = Policy::parse(&policy).map_err(refuse)?.push_targets(&who.name, &repo);
        let slot = self.limiter.begin(&who.label(), &self.config.limits, Instant::now()).map_err(refuse)?;
        if self.giving.swap(true, Ordering::SeqCst) {
            return Err(refuse("another access is waiting for an answer".into()));
        }
        let _place = Place(&self.giving);

        let (read_key, new) = keys::make(&self.dir, &self.config.host, &who.name, &repo).map_err(missing)?;
        let mut key = NewKey { daemon: self, ask: (&who.name, &repo), stays: !new };
        let hashes = (PolicyChange::hash(&old.0, &old.1), PolicyChange::hash(&policy, &old.1));
        let pending = PendingAccess::new(AccessFacts {
            host: self.config.host.clone(),
            requester: who.clone(),
            repo: repo.clone(),
            branches: branches.clone(),
            reason,
            key_title: keys::title(&self.config.host, &who.name),
            read_key,
            view,
            replaces: hashes.0,
            policy_sha256: hashes.1,
            now: now(),
        })
        .map_err(refuse)?;
        let (id, expires_at) = (pending.access().id.clone(), pending.access().expires_at);
        asked.set("id", id.as_str());
        let code = access_code(pending.bytes());
        let event = self.event(&id, &code, expires_at);
        let shown = self.view.show_access(&pending, &code);
        // It gives something that stays, so nobody approves it without the page to compare with.
        if !shown.is_there() {
            return Err(missing("the second view could not be written, see the log of the host".into()));
        }
        let question = Question { id: &id, kind: Kind::Access, bytes: pending.bytes(), expires_at, event: &event };
        let credentials: Vec<String> = givers.into_iter().map(|k| k.credential_id).collect();
        let answer = self.wait_answer(cli, &question, &credentials);
        self.hub.forget(&id);
        drop(shown);
        let given = answer.and_then(|a| self.give(pending, a, who, &policy, &mut key.stays));
        drop(slot);
        let (state, kind) = match &given {
            Ok(()) => ("succeeded", EventKind::Done),
            // Approved, and something after that did not work.
            Err((1, _)) => ("failed", EventKind::Failed),
            Err(stop) => state_of(stop),
        };
        self.tell(&event, kind);
        self.hub.report(&id, state, (state == "failed").then_some(1));
        given?;
        let said = format!("nedry: you can read {repo}, and ask to push to {}\n", branches.join(", "));
        cli.send(&CliEvent::Output { err: true, data: b64(said.as_bytes()) });
        Ok(0)
    }

    fn texts(&self) -> Result<(String, String), String> {
        let _reading = self.rules.read().unwrap_or_else(PoisonError::into_inner);
        let _lock = config::lock_shared(&self.dir)?;
        config::policy_texts(&self.dir)
    }

    /// Checks the answer against the files in force now, has the keeper set it up at GitHub, and changes the policy.
    /// `sent` says that the keeper got it.
    fn give(&self, pending: PendingAccess, answer: Answer, who: &Requester, policy: &str, sent: &mut bool) -> Result<(), Stop> {
        let assertion = self.assertion(answer, who)?;
        let no = |e: String| (EXIT_UNAVAILABLE, e);
        // It may be locked since it asked.
        self.policy_for(who).map_err(no)?;
        let now_there = self.texts().map_err(no)?;
        let pinned = config::approvers(&self.dir).map_err(no)?;
        let (active, new) = (PolicyChange::hash(&now_there.0, &now_there.1), PolicyChange::hash(policy, &now_there.1));
        let (id, signed) = (pending.access().id.clone(), pending.bytes().to_vec());
        if pending.access().replaces != active {
            return Err((EXIT_REFUSED, "the policy changed while waiting: ask again".into()));
        }
        let site = Site { origin: &self.config.origin, rp_id: &self.config.hub_name };
        let done = authorize_access(pending, &assertion, &site, &pinned, (&active, &new), now());
        let given = self.checked(done, &id, who)?;
        // Written before it takes effect.
        let access = given.access();
        let detail = |end: Option<&str>| {
            serde_json::json!({ "id": id, "by": given.by(), "repo": access.repo,
                "branches": access.branches, "old": active, "new": new, "end": end })
        };
        audit("access", &self.config.host, who, detail(None));
        self.hub.report(&id, "running", None);
        // It takes some seconds, and every other request needs these files meanwhile.
        let order = HostKey::load(&self.dir).and_then(|key| key.order(OrderKind::Access, &signed, &assertion));
        let order = order.and_then(|order| keys::unsure(&self.dir, &who.name, &access.repo).map(|()| order));
        *sent |= order.is_ok();
        let end = order.and_then(|order| self.hub.order(&order, None)).and_then(|_| {
            keys::sure(&self.dir, &who.name, &access.repo);
            let _writing = self.rules.write().unwrap_or_else(PoisonError::into_inner);
            let _lock = config::lock_keys(&self.dir)?;
            config::not_locked(&self.dir, Some(&who.name))?;
            if config::policy_texts(&self.dir)? != now_there {
                return Err("GitHub is ready, but the policy changed meanwhile: ask again".into());
            }
            config::write_policy(&self.dir, policy, &now_there.1)
        });
        audit("access done", &self.config.host, who, detail(Some(end.as_ref().err().map_or("done", String::as_str))));
        end.map_err(|why| (1, why))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_asked_for() {
        let words = |text: &str| text.split(' ').map(str::to_owned).collect::<Vec<_>>();
        let ask = parse(&words("--reason Please github:Example/web")).unwrap();
        assert_eq!((ask.git_access.to_string().as_str(), ask.reason.as_str()), ("github:example/web", "Please"));
        for bad in ["", "--reason", "github:a/b github:a/c", "--admin github:a/b", "--new github:a/b", "a/b", "github:a/../b"] {
            assert!(parse(&words(bad)).is_err(), "{bad:?}");
        }
    }
}
