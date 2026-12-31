//! Access to a repository of GitHub, or a new one, with one approval. The requester asks with `nedry access`; `nedryd` makes the
//! key that reads, the rules and the workflow, signs all of it, and changes its policy only with a signature of a passkey of
//! the page that gives access. See `docs/design.md`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Instant;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use nedry_approval::{Site, authorize_access};
use nedry_core::{
    ACCESS_CONTEXT, AccessFacts, AskAccess, CliEvent, EXIT_REFUSED, EXIT_UNAVAILABLE, EventKind, MAX_REASON_CHARS, PendingAccess,
    PolicyChange, Requester, SealedAccess, access_code, b64, challenge, host_key_id, unb64,
};
use nedry_policy::{Policy, own_branches, with_access};

use crate::daemon::{Daemon, Out, Question, Stop, audit, now, state_of};
use crate::hub::{Answer, Kind};
use crate::{cli, config, gate, keys};

pub const USAGE: &str = "\
nedry access [--new] [--reason TEXT] github:OWNER/NAME
Ask for a repository of GitHub: to read it always, and to push to branches of your own (YOU/*), each push with its approval.
With --new the repository does not exist yet, and it is created, private. Example:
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
    let (mut create, mut reason, mut repo) = (false, String::new(), None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--new" => create = true,
            "--reason" => reason.clone_from(args.next().ok_or("--reason needs a value")?),
            text if repo.is_none() && !text.starts_with('-') => repo = Some(text.parse()?),
            other => return Err(format!("not understood: {other}")),
        }
    }
    Ok(AskAccess { git_access: repo.ok_or("which repository?")?, create, reason })
}

/// The two keys with which this host signs what it asks to the page that gives access. Made the first time.
pub struct HostKey {
    es256: EcdsaKeyPair,
    mldsa65: PqdsaKeyPair,
}

impl HostKey {
    pub fn load(dir: &std::path::Path) -> Result<HostKey, String> {
        let bad = |_| "access-key is not valid: delete it, and add this host to the page again".to_owned();
        let text = config::secret(dir, "access-key", || {
            let no = |_| "a key could not be made".to_owned();
            let es256 = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).map_err(no)?;
            let mldsa65 = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(no)?;
            let (one, two) = (es256.to_pkcs8v1().map_err(no)?, mldsa65.to_pkcs8v1().map_err(no)?);
            Ok(format!("{}\n{}\n", b64(one.as_ref()), b64(two.as_ref())))
        })?;
        let mut parts = text.lines().map(|l| unb64(l).unwrap_or_default());
        let (one, two) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
        Ok(HostKey {
            es256: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &one).map_err(bad)?,
            mldsa65: PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &two).map_err(bad)?,
        })
    }

    fn public(&self) -> (String, String) {
        (b64(self.es256.public_key().as_ref()), b64(self.mldsa65.public_key().as_ref()))
    }

    /// What the page that gives access learns from the terminal.
    pub fn id(&self) -> String {
        let (es256, mldsa65) = self.public();
        host_key_id(&es256, &mldsa65)
    }

    fn seal(&self, bytes: &[u8], page: &str) -> Result<SealedAccess, String> {
        let no = |_| "it could not be signed".to_owned();
        // The same bytes that a passkey signs, but nobody can take one for the other: a passkey signs more than that.
        let es256 = self.es256.sign(&SystemRandom::new(), &challenge(ACCESS_CONTEXT, bytes)).map_err(no)?;
        let mut mldsa65 = vec![0; ML_DSA_65_SIGNING.signature_len()];
        self.mldsa65.sign_with_context(bytes, HOST_CONTEXT, &mut mldsa65).map_err(no)?;
        let (host_es256, host_mldsa65) = self.public();
        let (es256, mldsa65, page) = (b64(es256.as_ref()), b64(&mldsa65), page.to_owned());
        Ok(SealedAccess { access: b64(bytes), es256, mldsa65, host_es256, host_mldsa65, page })
    }
}
/// Not the one of the approver, who signs the same bytes.
const HOST_CONTEXT: &[u8] = b"nedry/v1/access-host";

/// Frees the only place when it is dropped.
struct Place<'a>(&'a AtomicBool);
impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Takes away the new key when it is dropped, unless the access was given.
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
    pub fn access(&self, cli: &Arc<Out>, who: &Requester, ask: AskAccess) -> Result<i32, Stop> {
        let refuse = |why: String| (EXIT_REFUSED, why);
        let missing = |why: String| (EXIT_UNAVAILABLE, why);
        let AskAccess { git_access: repo, create, reason } = ask;
        self.policy_for(who).map_err(refuse)?;
        let site = self.config.access_site().map_err(missing)?;
        let (Some(_), Some(page), Some(_)) = (site, &self.config.access_page, self.config.signed_view().map_err(missing)?) else {
            return Err(missing("this host does not give access from the phone: the admin does it here".into()));
        };
        if reason.chars().count() > MAX_REASON_CHARS {
            return Err(refuse("the reason is too long".into()));
        }
        let mut givers = config::access_approvers(&self.dir).map_err(missing)?;
        givers.retain(|k| k.policy);
        if givers.is_empty() {
            return Err(missing("no passkey may give access to repositories here yet: sudo nedry approver access NAME".into()));
        }
        // Whoever gives it approves its pushes, with the passkey of the hub.
        let pinned = config::approvers(&self.dir).map_err(missing)?;
        let mut names: Vec<&str> = givers.iter().map(|k| k.approver.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        names.retain(|name| pinned.iter().any(|k| k.approver == *name));

        let old = self.texts().map_err(missing)?;
        let policy = with_access(&old.0, &who.name, &repo, &names).map_err(refuse)?;
        let parsed = Policy::parse(&policy).map_err(refuse)?;
        let gate = gate::workflow(&parsed, &pinned, &repo, &self.config.origin, &self.config.hub_name).map_err(refuse)?;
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
            create,
            branches: vec![own_branches(&who.name)],
            reason,
            key_title: keys::title(&self.config.host, &who.name),
            read_key,
            gate,
            replaces: hashes.0,
            policy_sha256: hashes.1,
            now: now(),
        })
        .map_err(refuse)?;
        let sealed = HostKey::load(&self.dir).and_then(|k| k.seal(pending.bytes(), page)).map_err(missing)?;
        let bytes = serde_json::to_vec(&sealed).map_err(|e| missing(e.to_string()))?;
        let (id, expires_at) = (pending.access().id.clone(), pending.access().expires_at);
        let event = self.event(&id, &access_code(pending.bytes()), expires_at);
        let question = Question { id: &id, kind: Kind::Access, bytes: &bytes, expires_at, event: &event };
        let credentials: Vec<String> = givers.into_iter().map(|k| k.credential_id).collect();
        let answer = self.wait_answer(cli, &question, &credentials);
        self.hub.forget(&id);
        let given = answer.and_then(|a| self.give(pending, a, who, &policy));
        drop(slot);
        let (state, kind) = given.as_ref().map_or_else(state_of, |()| ("succeeded", EventKind::Done));
        key.stays |= given.is_ok();
        self.tell(&event, kind);
        self.hub.report(&id, state, None);
        given?;
        let said = format!("nedry: you can read {repo}, and ask to push to {}\n", own_branches(&who.name));
        cli.send(&CliEvent::Output { err: true, data: b64(said.as_bytes()) });
        Ok(0)
    }

    fn texts(&self) -> Result<(String, String), String> {
        let _reading = self.rules.read().unwrap_or_else(PoisonError::into_inner);
        let _lock = config::lock_shared(&self.dir)?;
        config::policy_texts(&self.dir)
    }

    /// Checks the answer against the files in force now, and changes the policy.
    fn give(&self, pending: PendingAccess, answer: Answer, who: &Requester, policy: &str) -> Result<(), Stop> {
        let assertion = self.assertion(answer, who)?;
        let no = |e: String| (EXIT_UNAVAILABLE, e);
        // It may be locked since it asked.
        self.policy_for(who).map_err(no)?;
        let (origin, rp_id) = self.config.access_site().map_err(no)?.ok_or_else(|| no("there is no page".into()))?;
        let _writing = self.rules.write().unwrap_or_else(PoisonError::into_inner);
        let _lock = config::lock_keys(&self.dir).map_err(no)?;
        config::not_locked(&self.dir, Some(&who.name)).map_err(no)?;
        let now_there = config::policy_texts(&self.dir).map_err(no)?;
        let givers = config::access_approvers(&self.dir).map_err(no)?;
        let (active, new) = (PolicyChange::hash(&now_there.0, &now_there.1), PolicyChange::hash(policy, &now_there.1));
        let id = pending.access().id.clone();
        if pending.access().replaces != active {
            return Err((EXIT_REFUSED, "the policy changed while waiting: ask again".into()));
        }
        let done = authorize_access(pending, &assertion, &Site { origin, rp_id }, &givers, (&active, &new), now());
        let given = self.checked(done, &id, who)?;
        // Written before it takes effect.
        let access = given.access();
        let detail = serde_json::json!({ "id": id, "by": given.by(), "repo": access.repo, "create": access.create,
            "branches": access.branches, "old": active, "new": new });
        audit("access", &self.config.host, who, detail);
        config::write_policy(&self.dir, policy, &now_there.1).map_err(no)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_asked_for() {
        let words = |text: &str| text.split(' ').map(str::to_owned).collect::<Vec<_>>();
        let ask = parse(&words("--new --reason Please github:Example/web")).unwrap();
        assert_eq!(
            (ask.git_access.to_string().as_str(), ask.create, ask.reason.as_str()),
            ("github:example/web", true, "Please")
        );
        for bad in ["", "--reason", "github:a/b github:a/c", "--admin github:a/b", "a/b", "github:a/../b"] {
            assert!(parse(&words(bad)).is_err(), "{bad:?}");
        }
    }
}
