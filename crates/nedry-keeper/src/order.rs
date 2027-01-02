//! Decides if an order is good. The hub brings it, and nothing that the hub says is believed.

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, ML_DSA_65, ParsedPublicKey, PqdsaVerifier, UnparsedPublicKey};
use nedry_approval::{PinnedKey, Site, signer};
use nedry_core::{
    ACCESS_CONTEXT, ACCESS_HOST_CONTEXT, Access, HostSeal, MAX_REQUEST_SECONDS, Order, OrderKind, PULL_CONTEXT,
    PULL_HOST_CONTEXT, PUSH_CONTEXT, PUSH_HOST_CONTEXT, PullWrite, Push, Question, SEE_HOST_CONTEXT, SealedQuestion, challenge,
    unb64,
};
use serde::de::DeserializeOwned;

/// An approval that arrives this late is still taken: the host looked at the time when the answer came.
pub const GRACE: u64 = 60;
/// How far the clock of a host may be ahead.
const AHEAD: u64 = 120;

/// What the owner told the keeper about a host, in its terminal.
pub struct Trusted {
    pub host: String,
    pub es256: Vec<u8>,
    pub mldsa65: Vec<u8>,
    /// The page where its approvers sign.
    pub origin: String,
    pub rp_id: String,
    pub approvers: Vec<PinnedKey>,
}

/// A push that a host asked for and somebody approved. Only this module makes one.
#[derive(Debug)]
pub struct GoodPush {
    push: Push,
    by: String,
}

impl GoodPush {
    pub fn push(&self) -> &Push {
        &self.push
    }
    pub fn by(&self) -> &str {
        &self.by
    }
}

/// The same for access to a repository.
#[derive(Debug)]
pub struct GoodAccess {
    access: Access,
    by: String,
}

impl GoodAccess {
    pub fn access(&self) -> &Access {
        &self.access
    }
    pub fn by(&self) -> &str {
        &self.by
    }
}

/// The same for something written on a pull request.
#[derive(Debug)]
pub struct GoodPull {
    write: PullWrite,
    by: String,
}

impl GoodPull {
    pub fn write(&self) -> &PullWrite {
        &self.write
    }
    pub fn by(&self) -> &str {
        &self.by
    }
}

/// A question that a host asked. Nobody approves it, so it is never enough to change something.
#[derive(Debug)]
pub struct GoodQuestion(Question);

impl GoodQuestion {
    pub fn question(&self) -> &Question {
        &self.0
    }
}

/// It can be brought twice while it is new: it changes nothing, and whoever brings it saw the first answer already.
pub fn question(sealed: &SealedQuestion, hosts: &[Trusted], now: u64) -> Result<GoodQuestion, String> {
    let (_, question) = from_host::<Question>(&sealed.bytes, &sealed.host, SEE_HOST_CONTEXT, hosts, |q| &q.host)?;
    if question.v != 1 {
        return Err("the question is of another version of Nedry".into());
    }
    if question.created_at.abs_diff(now) > AHEAD {
        return Err("the time of the question is not right: look at the clock of the host".into());
    }
    Ok(GoodQuestion(question))
}

pub fn push(order: &Order, hosts: &[Trusted], now: u64) -> Result<GoodPush, String> {
    let (push, by) = open::<Push>(order, OrderKind::Push, hosts, |p| &p.host)?;
    in_time(push.created_at, push.expires_at, now)?;
    if push.v != 1 {
        return Err("the push is of another version of Nedry".into());
    }
    // Any way to write it: a server may not tell them apart.
    if ["main", "master"].iter().any(|name| push.branch.as_str().eq_ignore_ascii_case(name)) {
        return Err(format!("{} changes only through a pull request", push.branch));
    }
    if push.branch.tag().is_some() && (push.old.is_some() || push.new.is_none()) {
        return Err("a tag is never moved or deleted".into());
    }
    if push.old.is_none() && push.new.is_none() {
        return Err("there is nothing to push".into());
    }
    Push::check_title(push.pull_request, push.title.as_deref())?;
    Ok(GoodPush { push, by })
}

pub fn access(order: &Order, hosts: &[Trusted], now: u64) -> Result<GoodAccess, String> {
    let (access, by) = open::<Access>(order, OrderKind::Access, hosts, |a| &a.host)?;
    in_time(access.created_at, access.expires_at, now)?;
    if access.v != 1 {
        return Err("the access is of another version of Nedry".into());
    }
    Ok(GoodAccess { access, by })
}

pub fn pull(order: &Order, hosts: &[Trusted], now: u64) -> Result<GoodPull, String> {
    let (write, by) = open::<PullWrite>(order, OrderKind::Pull, hosts, |w| &w.host)?;
    in_time(write.created_at, write.expires_at, now)?;
    if write.v != 1 {
        return Err("the order is of another version of Nedry".into());
    }
    write.act.check()?;
    Ok(GoodPull { write, by })
}

fn in_time(created: u64, expires: u64, now: u64) -> Result<(), String> {
    if now >= expires.saturating_add(GRACE) {
        return Err("the approval came too late".into());
    }
    if created > now.saturating_add(AHEAD) || expires.saturating_sub(created) > MAX_REQUEST_SECONDS {
        return Err("the time of the order is not right: look at the clock of the host".into());
    }
    Ok(())
}

/// What was signed, and who approved it, if both signatures are good.
fn open<T: DeserializeOwned>(
    order: &Order,
    kind: OrderKind,
    hosts: &[Trusted],
    name: impl Fn(&T) -> &str,
) -> Result<(T, String), String> {
    if order.kind != kind {
        return Err("the order is of another kind".into());
    }
    let (of_host, of_approver) = match kind {
        OrderKind::Push => (PUSH_HOST_CONTEXT, PUSH_CONTEXT),
        OrderKind::Access => (ACCESS_HOST_CONTEXT, ACCESS_CONTEXT),
        OrderKind::Pull => (PULL_HOST_CONTEXT, PULL_CONTEXT),
    };
    let (bytes, said) = from_host::<T>(&order.bytes, &order.host, of_host, hosts, &name)?;
    let host = hosts.iter().find(|h| h.host == name(&said)).ok_or("the keeper does not know that host")?;
    let site = Site { origin: &host.origin, rp_id: &host.rp_id };
    let key = signer(of_approver, &bytes, &order.answer, &site, &host.approvers)
        .map_err(|why| format!("the approval is not valid: {why:?}"))?;
    // It gives access for good, so it takes the same permission as a change of the policy.
    if kind == OrderKind::Access && !key.policy {
        return Err("that passkey may not give access".into());
    }
    Ok((said, format!("signature:{}:{}", key.approver, key.credential_id)))
}

/// The bytes and what they say, if the host that they name signed them.
fn from_host<T: DeserializeOwned>(
    bytes: &str,
    seal: &HostSeal,
    context: &[u8],
    hosts: &[Trusted],
    name: impl Fn(&T) -> &str,
) -> Result<(Vec<u8>, T), String> {
    let bytes = unb64(bytes).ok_or("the order is not valid")?;
    let said: T = serde_json::from_slice(&bytes).map_err(|_| "the order is not valid")?;
    let host = hosts.iter().find(|h| h.host == name(&said)).ok_or("the keeper does not know that host")?;
    if !sealed(&bytes, seal, context, host) {
        return Err("that host did not sign this order".into());
    }
    Ok((bytes, said))
}

fn sealed(bytes: &[u8], seal: &HostSeal, context: &[u8], host: &Trusted) -> bool {
    let (Some(es256), Some(mldsa65)) = (unb64(&seal.es256), unb64(&seal.mldsa65)) else { return false };
    let text = challenge(context, bytes);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &host.es256).verify(&text, &es256).is_ok()
        && ParsedPublicKey::new(&ML_DSA_65, &host.mldsa65)
            .and_then(|k| PqdsaVerifier::new(&k))
            .is_ok_and(|v| v.verify_with_context(bytes, context, &mldsa65).is_ok())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
    use nedry_core::{HostTrust, TrustedKey, b64};
    use nedry_testkey::{Forge, SoftKey};
    use serde_json::{Value, json};

    const ORIGIN: &str = "https://nedry.example.com";
    const RP: &str = "nedry.example.com";

    pub struct HostKey(EcdsaKeyPair, PqdsaKeyPair);
    impl HostKey {
        fn new() -> Self {
            HostKey(
                EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
                PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap(),
            )
        }
        fn seal(&self, bytes: &[u8], context: &[u8]) -> HostSeal {
            let es256 = self.0.sign(&SystemRandom::new(), &challenge(context, bytes)).unwrap();
            let mut mldsa65 = vec![0; ML_DSA_65_SIGNING.signature_len()];
            self.1.sign_with_context(bytes, context, &mut mldsa65).unwrap();
            HostSeal { es256: b64(es256.as_ref()), mldsa65: b64(&mldsa65) }
        }
    }

    impl World {
        /// What the host prints for the keeper.
        pub fn says(&self) -> HostTrust {
            let (one, key) = (&self.known[0], &self.known[0].approvers[0]);
            let key = TrustedKey {
                approver: key.approver.clone(),
                credential_id: key.credential_id.clone(),
                es256: b64(&key.es256),
                mldsa65: b64(&key.mldsa65),
                policy: key.policy,
            };
            let (es256, mldsa65) = (b64(&one.es256), b64(&one.mldsa65));
            HostTrust {
                v: 1,
                host: one.host.clone(),
                es256,
                mldsa65,
                origin: one.origin.clone(),
                rp_id: one.rp_id.clone(),
                approvers: vec![key],
            }
        }
    }

    fn as_used(context: &'static [u8], bytes: &[u8]) -> Forge {
        Forge { context: Some(context), challenge: Some(challenge(context, bytes)), ..Forge::default() }
    }

    pub struct World {
        pub host: HostKey,
        pub phone: SoftKey,
        pub known: Vec<Trusted>,
    }

    pub fn world() -> World {
        let (host, phone) = (HostKey::new(), SoftKey::new());
        let pinned = PinnedKey {
            approver: "admin".into(),
            credential_id: phone.id.clone(),
            es256: phone.es256_public(),
            mldsa65: phone.mldsa65_public(),
            policy: true,
        };
        let known = vec![Trusted {
            host: "host-a".into(),
            es256: host.0.public_key().as_ref().to_vec(),
            mldsa65: host.1.public_key().as_ref().to_vec(),
            origin: ORIGIN.into(),
            rp_id: RP.into(),
            approvers: vec![pinned],
        }];
        World { host, phone, known }
    }

    pub fn asked() -> Value {
        json!({ "v": 1, "id": "one", "host": "host-a", "requester": nedry_core::Requester::local(1002, "bot".into()),
            "repo": "github:example/web", "branch": "bot/x", "old": null, "new": "1".repeat(40), "pack_sha256": "00", "pack_bytes": 1,
            "look": { "commits": [], "commits_total": 0, "files": [], "files_total": 0, "advances": true, "older_missing": false, "workflows": false }, "reason": "", "rule": "r", "created_at": 1000, "expires_at": 1300 })
    }

    pub fn order_for(w: &World, what: &Value) -> Order {
        let bytes = serde_json::to_vec(what).unwrap();
        let answer = w.phone.sign(&bytes, ORIGIN, RP, &as_used(PUSH_CONTEXT, &bytes));
        Order { kind: OrderKind::Push, bytes: b64(&bytes), host: w.host.seal(&bytes, PUSH_HOST_CONTEXT), answer }
    }

    pub fn access_for(w: &World, created: u64) -> Order {
        let what = json!({ "v": 1, "id": "two", "host": "host-a", "requester": nedry_core::Requester::local(1002, "bot".into()),
            "repo": "github:example/web", "branches": ["bot/*"], "reason": "", "key_title": "t",
            "read_key": "ssh-ed25519 READ t", "view": "", "replaces": "", "policy_sha256": "", "created_at": created,
            "expires_at": created.saturating_add(600) });
        let bytes = serde_json::to_vec(&what).unwrap();
        let answer = w.phone.sign(&bytes, ORIGIN, RP, &as_used(ACCESS_CONTEXT, &bytes));
        Order { kind: OrderKind::Access, bytes: b64(&bytes), host: w.host.seal(&bytes, ACCESS_HOST_CONTEXT), answer }
    }

    #[test]
    fn a_push_with_both_signatures_is_good() {
        let w = world();
        let good = push(&order_for(&w, &asked()), &w.known, 1100).unwrap();
        assert_eq!((good.push().branch.as_str(), good.by()), ("bot/x", format!("signature:admin:{}", w.phone.id).as_str()));
    }

    #[test]
    fn without_one_of_the_signatures_it_is_refused() {
        let w = world();
        let good = order_for(&w, &asked());
        let mut other = asked();
        other["branch"] = "bot/y".into();
        let other = order_for(&w, &other);
        let bytes = unb64(&good.bytes).unwrap();
        let titled = |title: &str| {
            let mut what = asked();
            (what["pull_request"], what["title"]) = (true.into(), title.into());
            order_for(&w, &what)
        };
        let (title, title_later) = (titled("feat: x"), titled("fix: x"));
        assert_eq!(push(&title, &w.known, 1100).unwrap().push().pull_title(), "feat: x");
        let stranger = HostKey::new();
        let half = HostSeal { es256: good.host.es256.clone(), mldsa65: stranger.seal(&bytes, PUSH_HOST_CONTEXT).mldsa65 };
        let (ends_host, ends_approval) = ("did not sign", "approval is not valid");
        for (name, bad, why) in [
            ("a hub that changes what was asked", Order { bytes: other.bytes.clone(), ..good.clone() }, ends_host),
            ("a hub that invents a request", Order { host: stranger.seal(&bytes, PUSH_HOST_CONTEXT), ..good.clone() }, ends_host),
            ("only half of the host", Order { host: half, ..good.clone() }, ends_host),
            ("the host for another use", Order { host: w.host.seal(&bytes, ACCESS_HOST_CONTEXT), ..good.clone() }, ends_host),
            ("the approval of another push", Order { answer: other.answer.clone(), ..good.clone() }, ends_approval),
            (
                "another passkey",
                Order { answer: SoftKey::new().sign(&bytes, ORIGIN, RP, &as_used(PUSH_CONTEXT, &bytes)), ..good.clone() },
                ends_approval,
            ),
            (
                "the approval of a command",
                Order { answer: w.phone.sign(&bytes, ORIGIN, RP, &Forge::default()), ..good.clone() },
                ends_approval,
            ),
            ("a title changed after the signatures", Order { bytes: title_later.bytes.clone(), ..title.clone() }, ends_host),
            ("the approval of another title", Order { answer: title.answer.clone(), ..title_later.clone() }, ends_approval),
            ("another kind", Order { kind: OrderKind::Access, ..good.clone() }, "another kind"),
        ] {
            let said = push(&bad, &w.known, 1100).unwrap_err();
            assert!(said.contains(why), "{name}: {said}");
        }
        assert!(push(&good, &[], 1100).unwrap_err().contains("does not know that host"));
    }

    #[test]
    fn what_is_never_pushed_even_with_an_approval() {
        let w = world();
        let one = json!("1".repeat(40));
        for (field, value) in [
            ("branch", json!("main")),
            ("branch", json!("Master")),
            ("branch", json!("../main")),
            ("host", json!("host-b")),
            ("new", json!(null)),
            ("v", json!(2)),
            ("created_at", json!(5000)),
            ("expires_at", json!(1040)),
            ("expires_at", json!(1000 + MAX_REQUEST_SECONDS + 1)),
            ("more", json!(1)),
        ] {
            let mut what = asked();
            what[field] = value.clone();
            assert!(push(&order_for(&w, &what), &w.known, 1100).is_err(), "{field}: {value}");
        }
        for (title, pull_request) in
            [("x".repeat(257), true), (String::new(), true), ("a\nb".into(), true), ("feat: x".into(), false)]
        {
            let mut what = asked();
            (what["title"], what["pull_request"]) = (title.clone().into(), pull_request.into());
            assert!(push(&order_for(&w, &what), &w.known, 1100).unwrap_err().contains("the title"), "{title:?}");
        }
        for (old, new) in [(one.clone(), json!(null)), (one.clone(), json!("2".repeat(40)))] {
            let mut what = asked();
            (what["branch"], what["old"], what["new"]) = (json!("refs/tags/v1"), old, new);
            assert!(push(&order_for(&w, &what), &w.known, 1100).unwrap_err().contains("a tag"));
        }
    }

    pub fn pull_for(w: &World, what: &Value) -> Order {
        let bytes = serde_json::to_vec(what).unwrap();
        let answer = w.phone.sign(&bytes, ORIGIN, RP, &as_used(PULL_CONTEXT, &bytes));
        Order { kind: OrderKind::Pull, bytes: b64(&bytes), host: w.host.seal(&bytes, PULL_HOST_CONTEXT), answer }
    }

    #[test]
    fn a_pull_request_takes_both_signatures_made_for_that() {
        let w = world();
        let said = json!({ "v": 1, "id": "three", "host": "host-a", "requester": { "uid": 1002, "name": "bot" },
            "repo": "github:example/web", "number": 7, "act": { "comment": { "body": "Hi" } }, "reason": "", "rule": "r",
            "now": { "title": "Fix", "author": "someone", "open": true, "commit": "1".repeat(40), "mark": "" },
            "created_at": 1000, "expires_at": 1300 });
        let good = pull_for(&w, &said);
        assert_eq!(pull(&good, &w.known, 1100).unwrap().write().number, 7);
        let bytes = unb64(&good.bytes).unwrap();
        for bad in [
            Order { host: w.host.seal(&bytes, PUSH_HOST_CONTEXT), ..good.clone() },
            Order { answer: w.phone.sign(&bytes, ORIGIN, RP, &as_used(PUSH_CONTEXT, &bytes)), ..good.clone() },
            Order { kind: OrderKind::Push, ..good.clone() },
        ] {
            assert!(pull(&bad, &w.known, 1100).is_err());
        }
        assert!(pull(&good, &w.known, 1360).is_err() && pull(&good, &[], 1100).is_err());
        for (field, value) in
            [("act", json!("merge")), ("act", json!({ "comment": { "body": "" } })), ("v", json!(2)), ("more", json!(1))]
        {
            let mut what = said.clone();
            what[field] = value.clone();
            assert!(pull(&pull_for(&w, &what), &w.known, 1100).is_err(), "{field}: {value}");
        }
    }

    pub fn question_for(w: &World, what: &Value) -> SealedQuestion {
        let bytes = serde_json::to_vec(what).unwrap();
        SealedQuestion { bytes: b64(&bytes), host: w.host.seal(&bytes, SEE_HOST_CONTEXT) }
    }
    pub fn wonders(created: u64) -> Value {
        json!({ "v": 1, "host": "host-a", "requester": "bot", "repo": "github:example/web", "what": { "pull": 7 }, "created_at": created })
    }

    #[test]
    fn only_a_new_question_of_a_known_host_is_answered() {
        let w = world();
        let good = question_for(&w, &wonders(1000));
        assert_eq!(question(&good, &w.known, 1100).unwrap().question().what, nedry_core::Seen::Pull(7));
        for now in [1121, 879] {
            assert!(question(&good, &w.known, now).unwrap_err().contains("clock"), "{now}");
        }
        assert!(question(&good, &[], 1100).unwrap_err().contains("does not know"));
        let other = question_for(
            &w,
            &json!({ "v": 1, "host": "host-a", "requester": "bot", "repo": "github:example/other", "what": { "pull": 7 }, "created_at": 1000 }),
        );
        let bytes = unb64(&good.bytes).unwrap();
        for host in [other.host, HostKey::new().seal(&bytes, SEE_HOST_CONTEXT), w.host.seal(&bytes, PUSH_HOST_CONTEXT)] {
            assert!(question(&SealedQuestion { host, ..good.clone() }, &w.known, 1100).unwrap_err().contains("did not sign"));
        }
        for (field, value) in [
            ("v", json!(2)),
            ("what", json!({ "pull": "7/../../other" })),
            ("what", json!({ "merge": 7 })),
            ("repo", json!("github:example/../other")),
            ("more", json!(1)),
        ] {
            let mut what = wonders(1000);
            what[field] = value.clone();
            assert!(question(&question_for(&w, &what), &w.known, 1100).is_err(), "{field}: {value}");
        }
    }

    #[test]
    fn access_needs_a_passkey_that_may_change_the_policy() {
        let mut w = world();
        let order = access_for(&w, 1000);
        assert_eq!(access(&order, &w.known, 1100).unwrap().access().branches, ["bot/*"]);
        assert!(access(&order, &w.known, 1660).is_err());
        w.known[0].approvers[0].policy = false;
        assert!(access(&order, &w.known, 1100).unwrap_err().contains("may not give access"));
    }
}
