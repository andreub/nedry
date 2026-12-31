//! A new policy that comes from the phone. The hub only carries the proposal: this host compares it with the policy that it
//! really has, makes a request of its own, and takes it only with a good signature of a passkey that may sign policies.

use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::mpsc::channel;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use nedry_approval::{Site, authorize_policy};
use nedry_core::{ActivePolicy, FolderPolicy, MAX_POLICY_BYTES, PendingPolicy, PolicyChange, PolicyRefused, policy_code};
use nedry_policy::{Change, Policy, account_changes, changes};

use crate::config::{self, Config, Other, PolicySource};
use crate::daemon::{Daemon, now};
use crate::hub::Answer;

/// What the hub sent.
pub struct Proposal {
    pub id: String,
    pub policy: String,
    pub requesters: String,
}

/// What `nedry status` says about the folder of the policy. Nothing if they are the same, or there is no folder.
pub fn folder_note(dir: &Path, config: &Config) -> Option<String> {
    folder(dir, config).map(|(note, ..)| note)
}

/// The same, with how long ago the files changed and the policy of the folder. Only if it is one: a wrong path must not show another file on the phone, and
/// the reason why it is not valid would quote it.
pub fn folder(dir: &Path, config: &Config) -> Option<(String, Duration, Option<FolderPolicy>)> {
    let folder = config.policy_folder.as_ref()?;
    match config::differs_from(Path::new(&folder.path), dir) {
        Ok(None) => None,
        Ok(Some(Other { names, texts, age })) => {
            Some((format!("{} is not the one of {}", names.join(" and "), folder.path), age, valid(texts)))
        }
        Err(e) => Some((format!("the policy cannot be compared with its folder: {e}"), Duration::ZERO, None)),
    }
}

fn valid(texts: Vec<Vec<u8>>) -> Option<FolderPolicy> {
    let mut texts = texts.into_iter().map(|t| String::from_utf8(t).ok().filter(|t| t.len() <= MAX_POLICY_BYTES));
    let (policy, requesters) = (texts.next()??, texts.next()??);
    Policy::parse(&policy).ok()?;
    config::accounts_in(&policy, &requesters).ok()?;
    Some(FolderPolicy { policy, requesters })
}

/// What each requester would gain and lose. It fails if one of the files is not valid as a whole.
pub fn compare(old: (&str, &str), new: (&str, &str)) -> Result<Vec<Change>, String> {
    let policy = |text: &str| Policy::parse(text).map_err(|e| format!("policy.yaml: {e}"));
    let mut found = account_changes(&config::accounts_in(old.0, old.1)?, &config::accounts_in(new.0, new.1)?);
    found.extend(changes(&policy(old.0)?, &policy(new.0)?));
    found.sort_by_key(|c| !c.gain);
    Ok(found)
}

pub fn active(dir: &Path, source: PolicySource) -> Option<ActivePolicy> {
    let _lock = config::lock_shared(dir).ok()?;
    let (policy, requesters) = config::policy_texts(dir).ok()?;
    Some(ActivePolicy { signed: source == PolicySource::Signed, policy, requesters, differs: false, folder: None })
}

impl Daemon {
    /// Returns at once: it waits for the answer in its own thread, one at a time.
    pub fn propose(self: &Arc<Self>, proposal: Proposal) {
        let refuse = |why: String| {
            eprintln!("nedryd: a new policy was not asked for: {}", why.escape_debug());
            self.hub.refuse_policy(PolicyRefused { id: proposal.id.clone(), why });
        };
        if self.proposing.swap(true, Ordering::SeqCst) {
            return refuse("another policy is waiting for an answer".into());
        }
        let done = |daemon: &Daemon| daemon.proposing.store(false, Ordering::SeqCst);
        match self.prepare(&proposal) {
            Ok((pending, credentials)) => {
                let daemon = self.clone();
                std::thread::spawn(move || {
                    daemon.ask_policy(&proposal.id, pending, &credentials);
                    done(&daemon);
                });
            }
            Err(why) => {
                done(self);
                refuse(why);
            }
        }
    }

    fn prepare(&self, new: &Proposal) -> Result<(PendingPolicy, Vec<String>), String> {
        config::not_locked(&self.dir, None)?;
        let view = self.config.signed_view()?.ok_or("this host only takes its policy from its own files (policy: file)")?;
        let credentials: Vec<String> =
            config::approvers(&self.dir)?.into_iter().filter(|k| k.policy).map(|k| k.credential_id).collect();
        if credentials.is_empty() {
            return Err("no passkey may sign policies here: sudo nedry approver policy NAME DEVICE on".into());
        }
        let (policy, requesters) = {
            let _reading = self.rules.read().unwrap_or_else(PoisonError::into_inner);
            let _lock = config::lock_shared(&self.dir)?;
            config::policy_texts(&self.dir)?
        };
        let (old, new) = ((policy.as_str(), requesters.as_str()), (new.policy.as_str(), new.requesters.as_str()));
        if old == new {
            return Err("it is the policy that this host has now".into());
        }
        let pending = PendingPolicy::new(&self.config.host, old, new, &compare(old, new)?, view, now())?;
        Ok((pending, credentials))
    }

    fn ask_policy(self: &Arc<Self>, proposal: &str, pending: PendingPolicy, credentials: &[String]) {
        let id = pending.change().id.clone();
        // First the second view: the phone may open it as soon as it has the link.
        let shown = self.view.show_policy(&pending, &policy_code(pending.bytes()));
        if !shown.is_there() {
            return self.hub.refuse_policy(PolicyRefused {
                id: proposal.to_owned(),
                why: "the second view could not be written, see the log of the host".into(),
            });
        }
        let (tx, rx) = channel();
        if let Err(e) = self.hub.publish_policy(&id, proposal, pending.bytes(), credentials, tx) {
            eprintln!("nedryd: new policy: hub not available: {e}");
            return self.hub.forget(&id);
        }
        let left = Duration::from_secs(pending.change().expires_at.saturating_sub(now()));
        let answer = rx.recv_timeout(left);
        self.hub.forget(&id);
        drop(shown);
        let state = match answer {
            Ok(Answer::Assertion(assertion)) => match self.take_policy(pending, &assertion) {
                Ok(()) => {
                    // Before the page says that it is done. If the hub is away for longer, it hears it when it is back.
                    let daemon = Arc::clone(self);
                    at_most(Duration::from_secs(5), move || {
                        let start = Instant::now();
                        while !matches!(daemon.hub.tell_policy(&daemon), Ok(true)) && start.elapsed() < Duration::from_secs(5) {
                            std::thread::sleep(Duration::from_secs(1));
                        }
                    });
                    "succeeded"
                }
                Err(why) => {
                    self.audit_policy("ALERT new policy refused", &serde_json::json!({ "id": id, "why": why }));
                    "rejected"
                }
            },
            Ok(_) => "denied",
            Err(_) => "expired",
        };
        self.hub.report(&id, state, None);
    }

    fn take_policy(self: &Arc<Self>, pending: PendingPolicy, answer: &nedry_core::Assertion) -> Result<(), String> {
        // Until the end nobody reads half of the change, and the files are the ones that were compared.
        let writing = self.rules.write().unwrap_or_else(PoisonError::into_inner);
        // Also against `nedry policy set`, which is another process.
        let _lock = config::lock_keys(&self.dir)?;
        config::not_locked(&self.dir, None)?;
        let (policy, requesters) = config::policy_texts(&self.dir)?;
        let pinned = config::approvers(&self.dir)?;
        let site = Site { origin: &self.config.origin, rp_id: &self.config.hub_name };
        let old = PolicyChange::hash(&policy, &requesters);
        let signed = authorize_policy(pending, answer, &site, &pinned, &old, now()).map_err(|e| format!("{e:?}"))?;
        let new = signed.change();
        // The accounts of the host may have changed while it waited.
        let accounts = config::requesters_in(&new.policy, &new.requesters)?;
        let now_changes = compare((&policy, &requesters), (&new.policy, &new.requesters))?;
        if serde_json::to_value(now_changes).ok().as_ref() != Some(&new.changes) {
            return Err("the accounts of this host changed while it waited".into());
        }
        let hash = PolicyChange::hash(&new.policy, &new.requesters);
        // Written before it takes effect.
        self.audit_policy(
            "new policy",
            &serde_json::json!({ "id": new.id, "by": signed.by(), "old": old, "new": hash, "changes": new.changes }),
        );
        config::write_policy(&self.dir, &new.policy, &new.requesters)?;
        self.open_sockets(accounts).map_err(|e| format!("the policy is active, but {e}"))?;
        drop(writing);
        Ok(())
    }

    fn audit_policy(&self, event: &str, detail: &serde_json::Value) {
        eprintln!("{}", serde_json::json!({ "audit": event, "host": self.config.host, "detail": detail }));
    }
}

/// Waits for `work`, but no longer than `limit`. After that it goes on alone: a call to a hub that never answers takes
/// longer than that to give up.
fn at_most(limit: Duration, work: impl FnOnce() + Send + 'static) {
    let (done, wait) = channel();
    std::thread::spawn(move || {
        work();
        let _ = done.send(());
    });
    let _ = wait.recv_timeout(limit);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_waits_for_the_work_and_never_longer_than_the_limit() {
        let start = Instant::now();
        at_most(Duration::from_millis(50), || std::thread::sleep(Duration::from_secs(20)));
        assert!((Duration::from_millis(50)..Duration::from_secs(10)).contains(&start.elapsed()));

        let (tx, rx) = channel();
        at_most(Duration::from_secs(20), move || tx.send("told").unwrap());
        assert_eq!(rx.try_recv(), Ok("told"), "it was waited for");
    }
}
