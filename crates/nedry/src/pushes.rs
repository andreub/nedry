//! A push, from what the requester sends to what reaches GitHub. The packs wait on the disk, in files without a name: the
//! service has little memory, and nobody can change a file that is in no folder.

use std::fs::{File, OpenOptions};
use std::io::{BufReader, ErrorKind, Read, Seek, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nedry_approval::{AuthorizedPush, Site, authorize_push};
use nedry_core::{
    AskPush, CliEvent, EXIT_REFUSED, EXIT_UNAVAILABLE, EventKind, Look, MAX_PACK, MAX_REASON_CHARS, OrderKind, PendingPush,
    PushFacts, Requester, push_code, sha256_of,
};

use crate::config::{self, Runner};
use crate::daemon::{Asked, Daemon, Out, Question, Reading, Stop, audit, now, state_of};
use crate::hub::{Answer, Kind};
use crate::look::{MAX_PACK_BYTES, Tag};
use crate::{host_key::HostKey, keys, runner};

/// Of one requester, waiting or on its way. Each one takes room on the disk.
const MAX_PUSHES: usize = 2;
/// Where systemd gives no folder on the disk, what is written counts as memory of the service.
const MAX_WITHOUT_DISK: u64 = 16 * 1024 * 1024;
/// The next bytes of the pack.
const PATIENCE: Duration = Duration::from_secs(30);

pub fn unnamed(folder: &std::path::Path) -> std::io::Result<File> {
    let name = nedry_core::random_id().ok_or_else(|| std::io::Error::other("no randomness available"))?;
    let path = folder.join(format!("pack-{name}"));
    let file = OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&path)?;
    std::fs::remove_file(path)?;
    Ok(file)
}

impl Daemon {
    /// The folder for the packs, and how big one may be there.
    fn packs(&self) -> (PathBuf, u64) {
        match std::env::var_os("CACHE_DIRECTORY") {
            Some(folder) => (folder.into(), MAX_PACK_BYTES),
            None => (PathBuf::from(&self.config.run_dir).join("jobs"), MAX_WITHOUT_DISK),
        }
    }

    pub fn push(
        &self,
        from: &mut BufReader<&UnixStream>,
        cli: &Arc<Out>,
        who: &Requester,
        ask: AskPush,
        asked: &mut Asked,
    ) -> Result<i32, Stop> {
        let refuse = |why: String| (EXIT_REFUSED, why);
        let missing = |why: String| (EXIT_UNAVAILABLE, why);
        let AskPush { git_push: repo, branch, old, new, pack_bytes, reason, pull_request } = ask;
        asked.set("kind", "push");
        asked.set("repo", repo.to_string());
        asked.set("branch", branch.as_str());
        // `null` deletes the branch.
        asked.set("old", old.as_ref().map(|c| c.as_str()));
        asked.set("new", new.as_ref().map(|c| c.as_str()));
        if branch.tag().is_some() && (old.is_some() || new.is_none()) {
            return Err(refuse("a tag cannot be moved or deleted through Nedry".into()));
        }
        if new.is_none() && (old.is_none() || pack_bytes > 0) {
            return Err(refuse("there is nothing to delete".into()));
        }
        if pull_request && (branch.tag().is_some() || new.is_none()) {
            return Err(refuse("a pull request is for a branch that is pushed".into()));
        }
        let github = self.config.github().map_err(missing)?;
        // The keeper refuses it too, but nobody should be asked for that.
        if ["main", "master"].iter().any(|name| branch.as_str().eq_ignore_ascii_case(name)) {
            return Err(refuse(format!("{branch} changes only through a pull request: push another branch, with --pr")));
        }
        // Policy first: nothing is read, and GitHub is not asked, for what it does not allow.
        let policy = self.policy_for(who).map_err(refuse)?;
        let rule = policy
            .push(&who.name, &repo, &branch)
            .ok_or_else(|| refuse(format!("the policy does not let {} push to {branch} of {repo}", who.name)))?;
        let read = policy
            .read(&who.name, &repo)
            .ok_or_else(|| refuse(format!("to push, {} also needs a git-read rule for {repo}", who.name)))?;
        if self.config.runner != Runner::Systemd {
            return Err(missing("pushing needs a host with systemd".into()));
        }
        let read_key = keys::read_key(&self.dir, &who.name, &repo);
        if !read_key.is_file() {
            return Err(missing(format!("there is no key for it yet: nedry access {repo}")));
        }
        let keeper = self.hub.keeper_ready().map_err(missing)?;
        // Before anybody is asked: without this, the approval would be for nothing.
        if !keeper.repos.contains(&format!("{}/{}", repo.owner(), repo.name())) {
            return Err(missing(format!("the keeper may not push to {repo} for this host yet: nedry access {repo}")));
        }
        let credentials = self.credentials(&rule.approvers).map_err(refuse)?;
        let (folder, max) = self.packs();
        let max = max.min(MAX_PACK);
        if pack_bytes > max {
            return Err(refuse(format!("the push is too big: {} MB at most", max / (1024 * 1024))));
        }
        if reason.chars().count() > MAX_REASON_CHARS {
            return Err(refuse("the reason is too long".into()));
        }
        let _room = Reading::begin(&self.pushing, &who.name, MAX_PUSHES)
            .ok_or_else(|| refuse(format!("{} already has {MAX_PUSHES} pushes here: wait for one to end", who.name)))?;
        let slot = self.limiter.begin(&who.label(), &self.config.limits, Instant::now()).map_err(refuse)?;

        let disk = |e: std::io::Error| (EXIT_UNAVAILABLE, format!("the push could not be kept: {e}"));
        let mut pack = unnamed(&folder).map_err(disk)?;
        let _ = from.get_ref().set_read_timeout(Some(PATIENCE));
        cli.send(&CliEvent::Ready);
        let arrived = std::io::copy(&mut from.take(pack_bytes), &mut pack);
        if arrived.as_ref().is_err_and(|e| e.kind() != ErrorKind::WouldBlock) {
            arrived.map_err(disk)?;
        } else if !arrived.is_ok_and(|n| n == pack_bytes) {
            return Err(refuse("the push did not arrive whole".into()));
        }
        pack.flush().and_then(|()| pack.rewind()).map_err(disk)?;

        // `runner` starts this same program, inside of its units.
        let nedry = std::env::current_exe().map_err(|e| missing(e.to_string()))?;
        let id = nedry_core::random_id().ok_or_else(|| missing("no randomness available".into()))?;
        let how = runner::GitRead { id: &id, key: &read_key, github, v2: true };
        // `PACK`, the version and the number of objects.
        let mut head = [0u8; 12];
        let whole = pack.read_exact(&mut head).is_ok();
        pack.rewind().map_err(disk)?;
        let empty = whole && head.ends_with(&[0; 4]);
        // For a tag, the commit that it names, and what it says.
        let tag = match (branch.tag(), &new) {
            (Some(_), Some(new)) if empty => Some(Tag { commit: new.clone(), message: String::new() }),
            // More than the tag itself would be things that nobody sees.
            (Some(name), Some(new)) if head.ends_with(&[0, 0, 0, 1]) => {
                let tag = runner::tag(&nedry, &id, new, name, &pack).map_err(refuse)?;
                pack.rewind().map_err(disk)?;
                Some(tag)
            }
            (Some(_), _) => return Err(refuse("GitHub does not have that commit: push its branch first".into())),
            (None, _) => None,
        };
        let target = tag.as_ref().map(|t| &t.commit);
        let theirs = runner::theirs(&nedry, &read, &branch, target, &how, unnamed(&folder).map_err(disk)?).map_err(missing)?;
        if theirs.at != old {
            return Err(refuse(format!("{branch} moved at GitHub: fetch and try again")));
        }
        if theirs.at == new {
            return Err(refuse(format!("{branch} is already at that commit")));
        }
        if tag.is_none() && empty && theirs.base != new {
            return Err(refuse(
                "GitHub already has that commit in another branch, so there is nothing to show: add a commit".into(),
            ));
        }
        let look = match (&new, tag) {
            (_, Some(tag)) => {
                let message = Some(tag.message).filter(|m| !m.is_empty());
                let look = runner::last(&nedry, &id, &theirs).map_err(refuse)?;
                Look { advances: true, tip: theirs.tip.clone(), message, ..look }
            }
            (None, None) => runner::last(&nedry, &id, &theirs).map_err(refuse)?,
            (Some(new), None) => runner::look(&nedry, &id, &theirs, new, &pack).map_err(refuse)?,
        };
        pack.rewind().map_err(disk)?;
        let (pack_sha256, pack_bytes) = sha256_of(&mut pack).map_err(disk)?;

        let facts = PushFacts {
            host: self.config.host.clone(),
            requester: who.clone(),
            repo,
            branch,
            old: theirs.at.clone(),
            new,
            pack_sha256,
            pack_bytes,
            look,
            reason,
            pull_request,
            rule: rule.rule,
            now: now(),
        };
        drop(theirs);
        let pending = PendingPush::new(facts).map_err(refuse)?;
        let id = pending.push().id.clone();
        asked.set("id", id.as_str());
        let code = push_code(pending.bytes());
        let event = self.event(&id, &code, pending.push().expires_at);
        let shown = self.view.show_push(&pending, &code);
        let question =
            Question { id: &id, kind: Kind::Push, bytes: pending.bytes(), expires_at: pending.push().expires_at, event: &event };
        let answer = self.wait_answer(cli, &question, &credentials);
        self.hub.forget(&id);
        drop(shown);
        let authorized = answer.and_then(|a| self.decide_push(pending, pack, a, who));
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

        let push = job.push();
        let detail = |exit: Option<i32>, why: Option<&str>| {
            serde_json::json!({ "id": id, "by": job.by(), "repo": push.repo, "branch": push.branch, "old": push.old, "new": push.new,
                "pack": push.pack_sha256, "exit": exit, "why": why })
        };
        // Written before anything goes to GitHub.
        audit("push", &self.config.host, who, detail(None, None));
        cli.send(&CliEvent::Started);
        self.hub.report(&id, "running", None);
        self.tell(&event, EventKind::Running);
        let sent = HostKey::load(&self.dir)
            .and_then(|key| key.order(OrderKind::Push, job.proof().0, job.proof().1))
            .and_then(|order| self.hub.order(&order, Some((job.pack(), push.pack_bytes))));
        let exit = i32::from(sent.is_err());
        audit(
            "push done",
            &self.config.host,
            who,
            detail(Some(exit), Some(sent.as_ref().unwrap_or_else(|why| why).as_str()).filter(|s| !s.is_empty())),
        );
        self.tell(&event, if exit == 0 { EventKind::Done } else { EventKind::Failed });
        self.hub.report(&id, if exit == 0 { "succeeded" } else { "failed" }, Some(exit));
        if let Some(note) = sent.as_ref().ok().filter(|a| !a.is_empty()) {
            let said = format!("nedry: {note}\n");
            cli.send(&CliEvent::Output { err: true, data: nedry_core::b64(said.as_bytes()) });
        }
        sent.map(|_| 0).map_err(|why| (1, why))
    }

    /// Like `decide`: with the files in force now.
    fn decide_push(
        &self,
        pending: PendingPush,
        pack: File,
        answer: Answer,
        who: &Requester,
    ) -> Result<AuthorizedPush<File>, Stop> {
        let assertion = self.assertion(answer, who)?;
        let unavailable = |e| (EXIT_UNAVAILABLE, e);
        let asked = pending.push();
        let policy = self.policy_for(who).map_err(unavailable)?;
        let rule = policy.push(&who.name, &asked.repo, &asked.branch).filter(|r| r.rule == asked.rule);
        let (Some(rule), Some(_)) = (rule, policy.read(&who.name, &asked.repo)) else {
            return Err((EXIT_REFUSED, "the policy changed while waiting".into()));
        };
        let pinned = config::approvers(&self.dir).map_err(unavailable)?;
        let site = Site { origin: &self.config.origin, rp_id: &self.config.hub_name };
        let id = asked.id.clone();
        let done = authorize_push(pending, pack, &assertion, &site, &pinned, &rule.approvers, now());
        self.checked(done, &id, who)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_without_a_name_is_in_no_folder() {
        let folder = std::env::temp_dir().join(format!("nedry-unnamed-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let mut file = unnamed(&folder).unwrap();
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
        file.write_all(b"abc").unwrap();
        file.rewind().unwrap();
        assert_eq!(sha256_of(&mut file).unwrap(), (nedry_core::hex(&nedry_core::sha256(&[b"abc"])), 3));
        std::fs::remove_dir(folder).unwrap();
    }
}
