//! Verifies an approval. This crate is the only place that can create an [`AuthorizedRequest`], and the runner
//! accepts nothing else, so running an unapproved request does not compile.

use std::io::{Read, Seek};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, ML_DSA_65, ParsedPublicKey, PqdsaVerifier, UnparsedPublicKey};
use nedry_core::{
    ACCESS_CONTEXT, APPROVE_CONTEXT, Access, Assertion, ENROLL_CONTEXT, Endorsement, FORGET_CONTEXT, HostRemoval, NewPasskey,
    ORDER_SECONDS, PAIR_CONTEXT, POLICY_CONTEXT, PULL_CONTEXT, PUSH_CONTEXT, PendingAccess, PendingPolicy, PendingPull,
    PendingPush, PendingRequest, PolicyChange, PullWrite, Push, REMOVE_HOST_CONTEXT, Removal, Request, TRUST_CONTEXT, challenge,
    sha256, sha256_of, unb64,
};
use serde::Deserialize;

const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;

/// A passkey accepted on this host.
#[derive(Debug, Clone)]
pub struct PinnedKey {
    pub approver: String,
    pub credential_id: String,
    /// Uncompressed P-256 point, 65 bytes.
    pub es256: Vec<u8>,
    pub mldsa65: Vec<u8>,
    /// It may also sign policies. Only root on the host gives it.
    pub policy: bool,
}

pub struct Site<'a> {
    pub origin: &'a str,
    pub rp_id: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    Expired,
    UnknownCredential,
    ApproverNotAllowed,
    /// The files of the host changed while it was waiting.
    Outdated,
    ClientData,
    AuthenticatorData,
    Es256,
    MlDsa65,
}

#[derive(Debug)]
pub struct AuthorizedRequest {
    request: Request,
    by: String,
}

impl AuthorizedRequest {
    pub fn request(&self) -> &Request {
        &self.request
    }
    /// Why it may run, for the audit log.
    pub fn by(&self) -> &str {
        &self.by
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: bool,
}

/// Takes the request by value: whatever the result, the same request cannot be tried again.
pub fn authorize(
    pending: PendingRequest,
    answer: &Assertion,
    site: &Site,
    pinned: &[PinnedKey],
    approvers: &[String],
    now: u64,
) -> Result<AuthorizedRequest, Reject> {
    if now >= pending.request().expires_at {
        return Err(Reject::Expired);
    }
    let key = pinned.iter().find(|k| k.credential_id == answer.credential_id).ok_or(Reject::UnknownCredential)?;
    if !approvers.contains(&key.approver) {
        return Err(Reject::ApproverNotAllowed);
    }

    verify(APPROVE_CONTEXT, pending.bytes(), answer, site, key)?;
    let by = format!("signature:{}:{}", key.approver, key.credential_id);
    Ok(AuthorizedRequest { request: pending.into_request(), by })
}

/// A policy that somebody with the permission signed for this host. Only this crate can create it.
#[derive(Debug)]
pub struct AuthorizedPolicy {
    change: PolicyChange,
    by: String,
}

impl AuthorizedPolicy {
    pub fn change(&self) -> &PolicyChange {
        &self.change
    }
    pub fn by(&self) -> &str {
        &self.by
    }
}

/// `active` is the hash of the files in force now, from [`PolicyChange::hash`].
pub fn authorize_policy(
    pending: PendingPolicy,
    answer: &Assertion,
    site: &Site,
    pinned: &[PinnedKey],
    active: &str,
    now: u64,
) -> Result<AuthorizedPolicy, Reject> {
    if now >= pending.change().expires_at {
        return Err(Reject::Expired);
    }
    if pending.change().replaces != active {
        return Err(Reject::Outdated);
    }
    let key = pinned.iter().find(|k| k.credential_id == answer.credential_id).ok_or(Reject::UnknownCredential)?;
    if !key.policy {
        return Err(Reject::ApproverNotAllowed);
    }
    verify(POLICY_CONTEXT, pending.bytes(), answer, site, key)?;
    let by = format!("signature:{}:{}", key.approver, key.credential_id);
    Ok(AuthorizedPolicy { change: pending.into_change(), by })
}

/// Access to a repository that somebody with the permission signed for this host. Only this crate can create it.
#[derive(Debug)]
pub struct AuthorizedAccess {
    access: Access,
    by: String,
}

impl AuthorizedAccess {
    pub fn access(&self) -> &Access {
        &self.access
    }
    pub fn by(&self) -> &str {
        &self.by
    }
}

/// Like [`authorize_policy`], because it changes the policy. `active` and `new` are the
/// hashes of the policy in force now and of the one that will be written.
pub fn authorize_access(
    pending: PendingAccess,
    answer: &Assertion,
    site: &Site,
    pinned: &[PinnedKey],
    (active, new): (&str, &str),
    now: u64,
) -> Result<AuthorizedAccess, Reject> {
    if now >= pending.access().expires_at {
        return Err(Reject::Expired);
    }
    if pending.access().replaces != active || pending.access().policy_sha256 != new {
        return Err(Reject::Outdated);
    }
    let key = pinned.iter().find(|k| k.credential_id == answer.credential_id).ok_or(Reject::UnknownCredential)?;
    // It changes the policy, so it takes the same permission.
    if !key.policy {
        return Err(Reject::ApproverNotAllowed);
    }
    verify(ACCESS_CONTEXT, pending.bytes(), answer, site, key)?;
    let by = format!("signature:{}:{}", key.approver, key.credential_id);
    Ok(AuthorizedAccess { access: pending.into_access(), by })
}

/// A push that somebody approved, with the pack that was signed. Only this crate can create it.
#[derive(Debug)]
pub struct AuthorizedPush<P> {
    push: Push,
    pack: P,
    by: String,
    signed: Vec<u8>,
    answer: Assertion,
}

impl<P> AuthorizedPush<P> {
    pub fn push(&self) -> &Push {
        &self.push
    }
    /// What was signed, and the answer: the keeper checks them again.
    pub fn proof(&self) -> (&[u8], &Assertion) {
        (&self.signed, &self.answer)
    }
    /// At its start.
    pub fn pack(&self) -> &P {
        &self.pack
    }
    pub fn by(&self) -> &str {
        &self.by
    }
}

/// `pack` is what will be sent: it is read whole, and has to be the one of the request.
pub fn authorize_push<P: Read + Seek>(
    pending: PendingPush,
    mut pack: P,
    answer: &Assertion,
    site: &Site,
    pinned: &[PinnedKey],
    approvers: &[String],
    now: u64,
) -> Result<AuthorizedPush<P>, Reject> {
    if now >= pending.push().expires_at {
        return Err(Reject::Expired);
    }
    let read = pack.rewind().and_then(|()| sha256_of(&mut pack)).and_then(|found| pack.rewind().map(|()| found));
    if !read.is_ok_and(|(hash, _)| hash == pending.push().pack_sha256) {
        return Err(Reject::Outdated);
    }
    let key = pinned.iter().find(|k| k.credential_id == answer.credential_id).ok_or(Reject::UnknownCredential)?;
    if !approvers.contains(&key.approver) {
        return Err(Reject::ApproverNotAllowed);
    }
    verify(PUSH_CONTEXT, pending.bytes(), answer, site, key)?;
    let by = format!("signature:{}:{}", key.approver, key.credential_id);
    let signed = pending.bytes().to_vec();
    Ok(AuthorizedPush { push: pending.into_push(), pack, by, signed, answer: answer.clone() })
}

/// Something for a pull request that somebody approved. Only this crate can create it.
#[derive(Debug)]
pub struct AuthorizedPull {
    write: PullWrite,
    by: String,
    signed: Vec<u8>,
    answer: Assertion,
}

impl AuthorizedPull {
    pub fn write(&self) -> &PullWrite {
        &self.write
    }
    /// What was signed, and the answer: the keeper checks them again.
    pub fn proof(&self) -> (&[u8], &Assertion) {
        (&self.signed, &self.answer)
    }
    pub fn by(&self) -> &str {
        &self.by
    }
}

pub fn authorize_pull(
    pending: PendingPull,
    answer: &Assertion,
    site: &Site,
    pinned: &[PinnedKey],
    approvers: &[String],
    now: u64,
) -> Result<AuthorizedPull, Reject> {
    if now >= pending.write().expires_at {
        return Err(Reject::Expired);
    }
    let key = pinned.iter().find(|k| k.credential_id == answer.credential_id).ok_or(Reject::UnknownCredential)?;
    if !approvers.contains(&key.approver) {
        return Err(Reject::ApproverNotAllowed);
    }
    verify(PULL_CONTEXT, pending.bytes(), answer, site, key)?;
    let by = format!("signature:{}:{}", key.approver, key.credential_id);
    let signed = pending.bytes().to_vec();
    Ok(AuthorizedPull { write: pending.into_write(), by, signed, answer: answer.clone() })
}

/// For the keeper, which did not make the request: the key that signed those bytes, if it is one of `pinned`. Whoever calls it
/// still has to look at what the bytes say.
pub fn signer<'a>(
    context: &[u8],
    bytes: &[u8],
    answer: &Assertion,
    site: &Site,
    pinned: &'a [PinnedKey],
) -> Result<&'a PinnedKey, Reject> {
    let key = pinned.iter().find(|k| k.credential_id == answer.credential_id).ok_or(Reject::UnknownCredential)?;
    verify(context, bytes, answer, site, key).map(|()| key)
}

/// Checks both signatures over `bytes`, made by the same passkey.
fn verify(context: &[u8], bytes: &[u8], answer: &Assertion, site: &Site, key: &PinnedKey) -> Result<(), Reject> {
    let client_data = unb64(&answer.client_data).ok_or(Reject::ClientData)?;
    let parsed: ClientData = serde_json::from_slice(&client_data).map_err(|_| Reject::ClientData)?;
    let same_challenge = unb64(&parsed.challenge).is_some_and(|c| c == challenge(context, bytes));
    if parsed.kind != "webauthn.get" || parsed.origin != site.origin || parsed.cross_origin || !same_challenge {
        return Err(Reject::ClientData);
    }

    let auth_data = unb64(&answer.authenticator_data).ok_or(Reject::AuthenticatorData)?;
    let (rp_hash, rest) = auth_data.split_at_checked(32).ok_or(Reject::AuthenticatorData)?;
    let flags = *rest.first().ok_or(Reject::AuthenticatorData)?;
    let needed = USER_PRESENT | USER_VERIFIED;
    if rest.len() < 5 || rp_hash != sha256(&[site.rp_id.as_bytes()]) || flags & needed != needed {
        return Err(Reject::AuthenticatorData);
    }

    let mut signed = auth_data;
    signed.extend_from_slice(&sha256(&[&client_data]));
    let es256 = unb64(&answer.es256).ok_or(Reject::Es256)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &key.es256).verify(&signed, &es256).map_err(|_| Reject::Es256)?;

    let mldsa = unb64(&answer.mldsa65).ok_or(Reject::MlDsa65)?;
    ParsedPublicKey::new(&ML_DSA_65, &key.mldsa65)
        .and_then(|k| PqdsaVerifier::new(&k))
        .map_err(|_| Reject::MlDsa65)?
        .verify_with_context(bytes, context, &mldsa)
        .map_err(|_| Reject::MlDsa65)?;
    Ok(())
}

/// Checks a new passkey: it must have made both signatures over the name of the hub. A passkey that cannot derive the
/// post-quantum key fails here, and not on the first request.
pub fn check_passkey(answer: &NewPasskey, site: &Site) -> Result<PinnedKey, Reject> {
    self_signed(ENROLL_CONTEXT, site.rp_id.as_bytes(), answer, "", site)
}

/// Checks the passkey of somebody who adds a host, over the text of that pairing.
pub fn check_pairing(text: &str, answer: &NewPasskey, approver: &str, site: &Site) -> Result<PinnedKey, Reject> {
    self_signed(PAIR_CONTEXT, text.as_bytes(), answer, approver, site)
}

/// Checks the signatures of somebody who removes a passkey. Who may do it is for the caller to say.
pub fn check_removal(removal: &Removal, site: &Site) -> Result<PinnedKey, Reject> {
    self_signed(FORGET_CONTEXT, removal.text(site.rp_id).as_bytes(), &removal.by, "", site)
}

/// Checks the new passkey, and the signatures of whoever accepts it. If that person may do it is for the caller to say.
/// Returns the new one.
pub fn check_endorsement(order: &Endorsement, site: &Site) -> Result<PinnedKey, Reject> {
    in_time(order.at)?;
    self_signed(TRUST_CONTEXT, order.text(site.rp_id).as_bytes(), &order.by, "", site)?;
    check_passkey(&order.passkey, site)
}

pub fn check_host_removal(order: &HostRemoval, site: &Site) -> Result<PinnedKey, Reject> {
    in_time(order.at)?;
    self_signed(REMOVE_HOST_CONTEXT, order.text(site.rp_id).as_bytes(), &order.by, "", site)
}

fn in_time(at: u64) -> Result<(), Reject> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    if now.abs_diff(at) > ORDER_SECONDS { Err(Reject::Expired) } else { Ok(()) }
}

/// Both signatures, with the keys that come next to them.
fn self_signed(context: &[u8], bytes: &[u8], answer: &NewPasskey, approver: &str, site: &Site) -> Result<PinnedKey, Reject> {
    let key = PinnedKey {
        approver: approver.to_owned(),
        credential_id: answer.assertion.credential_id.clone(),
        es256: unb64(&answer.es256).ok_or(Reject::Es256)?,
        mldsa65: unb64(&answer.mldsa65).ok_or(Reject::MlDsa65)?,
        policy: false,
    };
    if unb64(&key.credential_id).is_none_or(|id| id.len() < 16 || id.len() > 1023) {
        return Err(Reject::UnknownCredential);
    }
    verify(context, bytes, &answer.assertion, site, &key)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nedry_core::{Ask, Branch, Commit, HostFacts, Look, PushFacts, Requester, Step, build, hex};
    use nedry_testkey::{Forge, SoftKey};

    const ORIGIN: &str = "https://nedry.example.com";
    const RP: &str = "nedry.example.com";

    fn pending() -> PendingRequest {
        let ask = Ask { steps: vec![Step { argv: vec!["/bin/true".into()], cwd: "/".into() }], ..Ask::default() };
        let facts = HostFacts {
            host: "host-a".into(),
            requester: Requester::local(1002, "bot".into()),
            run_as: "root".into(),
            rule: "any".into(),
            flags: Default::default(),
            now: 1000,
            seconds: nedry_core::REQUEST_SECONDS,
        };
        build(ask, facts).unwrap()
    }
    fn pin(key: &SoftKey, approver: &str) -> PinnedKey {
        PinnedKey {
            approver: approver.into(),
            credential_id: key.id.clone(),
            es256: key.es256_public(),
            mldsa65: key.mldsa65_public(),
            policy: false,
        }
    }
    fn try_with(key: &SoftKey, forge: Forge, now: u64) -> Result<AuthorizedRequest, Reject> {
        let p = pending();
        let answer = key.sign(p.bytes(), ORIGIN, RP, &forge);
        authorize(p, &answer, &Site { origin: ORIGIN, rp_id: RP }, &[pin(key, "admin")], &["admin".into()], now)
    }

    #[test]
    fn a_valid_approval_is_accepted() {
        let key = SoftKey::new();
        let ok = try_with(&key, Forge::default(), 1001).unwrap();
        assert_eq!(ok.by(), format!("signature:admin:{}", key.id));
    }

    #[test]
    fn every_broken_field_is_rejected() {
        let key = SoftKey::new();
        let f = Forge::default;
        for (name, forge, expected) in [
            ("wrong type", Forge { kind: Some("webauthn.create"), ..f() }, Reject::ClientData),
            ("wrong origin", Forge { origin: Some("https://evil.example"), ..f() }, Reject::ClientData),
            ("cross origin", Forge { cross_origin: true, ..f() }, Reject::ClientData),
            ("other challenge", Forge { challenge: Some(vec![0; 32]), ..f() }, Reject::ClientData),
            ("wrong RP", Forge { rp_id: Some("evil.example"), ..f() }, Reject::AuthenticatorData),
            ("no user verification", Forge { flags: Some(0x01), ..f() }, Reject::AuthenticatorData),
            ("no user presence", Forge { flags: Some(0x04), ..f() }, Reject::AuthenticatorData),
            ("other ML-DSA context", Forge { context: Some(b"other"), ..f() }, Reject::MlDsa65),
        ] {
            assert_eq!(try_with(&key, forge, 1001).unwrap_err(), expected, "{name}");
        }
    }

    #[test]
    fn expired_is_rejected() {
        assert_eq!(try_with(&SoftKey::new(), Forge::default(), 1300).unwrap_err(), Reject::Expired);
    }

    /// Signs one request and answers another way.
    fn altered(
        change: impl Fn(&mut Assertion, &PendingRequest),
        pinned: &[PinnedKey],
        key: &SoftKey,
        approvers: &[String],
    ) -> Reject {
        let p = pending();
        let mut answer = key.sign(p.bytes(), ORIGIN, RP, &Forge::default());
        change(&mut answer, &p);
        authorize(p, &answer, &Site { origin: ORIGIN, rp_id: RP }, pinned, approvers, 1001).unwrap_err()
    }

    #[test]
    fn both_signatures_are_required_and_from_the_same_credential() {
        let (key, other) = (SoftKey::new(), SoftKey::new());
        let pinned = [pin(&key, "admin"), pin(&other, "admin")];
        let admin = ["admin".to_string()];
        let flip = |s: &mut String| {
            let mut b = unb64(s).unwrap();
            let last = b.len() - 1;
            b[last] ^= 1;
            *s = nedry_core::b64(&b);
        };
        assert_eq!(altered(|a, _| a.mldsa65.clear(), &pinned, &key, &admin), Reject::MlDsa65);
        assert_eq!(altered(|a, _| flip(&mut a.mldsa65), &pinned, &key, &admin), Reject::MlDsa65);
        assert_eq!(altered(|a, _| a.es256.clear(), &pinned, &key, &admin), Reject::Es256);
        assert_eq!(altered(|a, _| flip(&mut a.es256), &pinned, &key, &admin), Reject::Es256);
        let from_other =
            |a: &mut Assertion, p: &PendingRequest| a.mldsa65 = other.sign(p.bytes(), ORIGIN, RP, &Forge::default()).mldsa65;
        assert_eq!(altered(from_other, &pinned, &key, &admin), Reject::MlDsa65);
        assert_eq!(
            altered(|a, _| a.authenticator_data = nedry_core::b64(&[0; 10]), &pinned, &key, &admin),
            Reject::AuthenticatorData
        );
    }

    #[test]
    fn only_pinned_and_allowed_approvers() {
        let (key, other) = (SoftKey::new(), SoftKey::new());
        let admin = ["admin".to_string()];
        assert_eq!(altered(|_, _| (), &[pin(&other, "admin")], &key, &admin), Reject::UnknownCredential);
        assert_eq!(altered(|_, _| (), &[pin(&key, "guest")], &key, &admin), Reject::ApproverNotAllowed);
        assert_eq!(altered(|_, _| (), &[pin(&key, "admin")], &key, &[]), Reject::ApproverNotAllowed);
    }

    #[test]
    fn an_answer_does_not_work_for_another_request() {
        let key = SoftKey::new();
        let old = key.sign(pending().bytes(), ORIGIN, RP, &Forge::default());
        assert_eq!(altered(|a, _| *a = old.clone(), &[pin(&key, "admin")], &key, &["admin".into()]), Reject::ClientData);
    }

    #[test]
    fn a_passkey_is_only_enrolled_with_its_own_two_signatures() {
        let (key, other) = (SoftKey::new(), SoftKey::new());
        let site = Site { origin: ORIGIN, rp_id: RP };
        let good = key.enroll(RP.as_bytes(), ORIGIN, RP);
        let pinned = check_passkey(&good, &site).unwrap();
        assert_eq!(pinned.credential_id, key.id);
        assert!(check_passkey(&key.enroll(b"another", ORIGIN, RP), &site).is_err());
        let swapped = NewPasskey { es256: nedry_core::b64(&other.es256_public()), ..good.clone() };
        assert_eq!(check_passkey(&swapped, &site).unwrap_err(), Reject::Es256);
        let swapped = NewPasskey { mldsa65: nedry_core::b64(&other.mldsa65_public()), ..good };
        assert_eq!(check_passkey(&swapped, &site).unwrap_err(), Reject::MlDsa65);
    }

    #[test]
    fn a_pairing_is_signed_for_one_host() {
        let key = SoftKey::new();
        let site = Site { origin: ORIGIN, rp_id: RP };
        let good = key.prove(PAIR_CONTEXT, b"host-a", ORIGIN, RP);
        assert_eq!(check_pairing("host-a", &good, "admin", &site).unwrap().approver, "admin");
        assert_eq!(check_pairing("host-b", &good, "admin", &site).unwrap_err(), Reject::ClientData);
        let other_use = key.prove(ENROLL_CONTEXT, b"host-a", ORIGIN, RP);
        assert_eq!(check_pairing("host-a", &other_use, "admin", &site).unwrap_err(), Reject::ClientData);
    }

    const ACTIVE: (&str, &str) = ("version: 1\nrules: []\n", "{}\n");
    const NEW: (&str, &str) = ("version: 1\nrules: [x]\n", "bot: {user: bot}\n");

    fn proposal(host: &str) -> PendingPolicy {
        PendingPolicy::new(host, ACTIVE, NEW, &["bot can now ask"], "", 1000).unwrap()
    }

    #[test]
    fn a_policy_needs_its_own_permission_and_its_own_signature() {
        let (key, other) = (SoftKey::new(), SoftKey::new());
        let site = Site { origin: ORIGIN, rp_id: RP };
        let admin = PinnedKey { policy: true, ..pin(&key, "admin") };
        let active = PolicyChange::hash(ACTIVE.0, ACTIVE.1);
        let sign = |p: &PendingPolicy, k: &SoftKey| k.prove(POLICY_CONTEXT, p.bytes(), ORIGIN, RP).assertion;
        let p = proposal("host-a");
        let answer = sign(&p, &key);
        let done = authorize_policy(p, &answer, &site, std::slice::from_ref(&admin), &active, 1599).unwrap();
        assert_eq!((done.change().policy.as_str(), done.change().requesters.as_str()), NEW);
        assert_eq!(done.by(), format!("signature:admin:{}", key.id));

        let refused = |pinned: &PinnedKey, signer: &SoftKey, active: &str, now| {
            let p = proposal("host-a");
            let answer = sign(&p, signer);
            authorize_policy(p, &answer, &site, std::slice::from_ref(pinned), active, now).unwrap_err()
        };
        assert_eq!(refused(&pin(&key, "admin"), &key, &active, 1001), Reject::ApproverNotAllowed);
        assert_eq!(refused(&admin, &other, &active, 1001), Reject::UnknownCredential);
        assert_eq!(refused(&admin, &key, &active, 1600), Reject::Expired);
        assert_eq!(refused(&admin, &key, &PolicyChange::hash(NEW.0, NEW.1), 1001), Reject::Outdated);

        let answered = |make: &dyn Fn(&PendingPolicy) -> Assertion| {
            let p = proposal("host-a");
            let answer = make(&p);
            authorize_policy(p, &answer, &site, std::slice::from_ref(&admin), &active, 1001).unwrap_err()
        };
        // An approval of a command, the same proposal on another host, and one made a moment earlier.
        assert_eq!(answered(&|p| key.sign(p.bytes(), ORIGIN, RP, &Forge::default())), Reject::ClientData);
        assert_eq!(answered(&|_| sign(&proposal("host-b"), &key)), Reject::ClientData);
        assert_eq!(answered(&|_| sign(&proposal("host-a"), &key)), Reject::ClientData);
        assert_eq!(
            answered(&|p| Assertion { mldsa65: sign(&proposal("host-a"), &key).mldsa65, ..sign(p, &key) }),
            Reject::MlDsa65
        );
        // And the other way round: the signature of a policy does not approve a command.
        let as_policy = |a: &mut Assertion, p: &PendingRequest| *a = key.prove(POLICY_CONTEXT, p.bytes(), ORIGIN, RP).assertion;
        assert_eq!(altered(as_policy, std::slice::from_ref(&admin), &key, &["admin".into()]), Reject::ClientData);
    }

    #[test]
    fn access_is_given_only_by_a_passkey_that_may_change_the_policy_and_for_one_policy() {
        const PAGE: (&str, &str) = (ORIGIN, RP);
        let (key, hub) = (SoftKey::new(), SoftKey::new());
        let admin = PinnedKey { policy: true, ..pin(&key, "admin") };
        let pending = || {
            PendingAccess::new(nedry_core::AccessFacts {
                host: "host-a".into(),
                requester: Requester { name: "bot".into(), uid: Some(1002), from: None },
                repo: "github:example/web".parse().unwrap(),
                branches: vec!["bot/*".into()],
                reason: "to fix the title".into(),
                key_title: "nedry/host-a/bot/read".into(),
                read_key: "ssh-ed25519 AAAA".into(),
                view: String::new(),
                replaces: "old".into(),
                policy_sha256: "new".into(),
                now: 1000,
            })
            .unwrap()
        };
        let try_it = |pinned: &PinnedKey, site: (&str, &str), policy, now, make: &dyn Fn(&PendingAccess) -> Assertion| {
            let (p, site) = (pending(), Site { origin: site.0, rp_id: site.1 });
            let answer = make(&p);
            authorize_access(p, &answer, &site, std::slice::from_ref(pinned), policy, now)
        };
        let good = |p: &PendingAccess| key.prove(ACCESS_CONTEXT, p.bytes(), PAGE.0, PAGE.1).assertion;
        let now_and_new = ("old", "new");
        let done = try_it(&admin, PAGE, now_and_new, 1001, &good).unwrap();
        assert_eq!((done.access().repo.name(), done.by()), ("web", format!("signature:admin:{}", key.id).as_str()));

        let refused = |pinned: &PinnedKey, policy, now, make: &dyn Fn(&PendingAccess) -> Assertion| {
            try_it(pinned, PAGE, policy, now, make).unwrap_err()
        };
        assert_eq!(refused(&pin(&key, "admin"), now_and_new, 1001, &good), Reject::ApproverNotAllowed);
        assert_eq!(refused(&admin, now_and_new, 1000 + nedry_core::POLICY_SECONDS, &good), Reject::Expired);
        assert_eq!(refused(&admin, ("changed", "new"), 1001, &good), Reject::Outdated);
        assert_eq!(refused(&admin, ("old", "wider"), 1001, &good), Reject::Outdated);
        // A passkey that nobody knows here, a good one on another page, another access, and another kind of signature.
        let by = |k: &SoftKey, context, bytes: &[u8], site: (&str, &str)| k.prove(context, bytes, site.0, site.1).assertion;
        let unknown = |p: &PendingAccess| by(&hub, ACCESS_CONTEXT, p.bytes(), PAGE);
        assert_eq!(refused(&admin, now_and_new, 1001, &unknown), Reject::UnknownCredential);
        let elsewhere = |p: &PendingAccess| by(&key, ACCESS_CONTEXT, p.bytes(), ("https://evil.example", "evil.example"));
        assert_eq!(refused(&admin, now_and_new, 1001, &elsewhere), Reject::ClientData);
        assert_eq!(refused(&admin, now_and_new, 1001, &|_| good(&pending())), Reject::ClientData);
        for context in [PUSH_CONTEXT, POLICY_CONTEXT, APPROVE_CONTEXT] {
            assert_eq!(refused(&admin, now_and_new, 1001, &|p| by(&key, context, p.bytes(), PAGE)), Reject::ClientData);
        }
    }

    #[test]
    fn a_push_is_approved_for_one_pack_and_one_branch_and_nothing_else() {
        let key = SoftKey::new();
        let site = Site { origin: ORIGIN, rp_id: RP };
        let pinned = [pin(&key, "admin")];
        let commit = |c: &str| Commit::try_from(c.repeat(40)).unwrap();
        let titled = |branch: &str, title: &str| {
            let look = Look {
                commits: vec![],
                commits_total: 1,
                files: vec![],
                files_total: 0,
                advances: true,
                older_missing: false,
                workflows: false,
                tip: None,
                message: None,
            };
            let facts = PushFacts {
                host: "host-a".into(),
                requester: Requester::local(1000, "bot".into()),
                repo: "github:example/web".parse().unwrap(),
                branch: Branch::try_from(branch.to_owned()).unwrap(),
                old: Some(commit("1")),
                new: Some(commit("2")),
                pack_sha256: hex(&sha256(&[b"PACK"])),
                pack_bytes: 4,
                look,
                reason: "why".into(),
                pull_request: true,
                title: Some(title.into()),
                rule: "r".into(),
                now: 1000,
            };
            PendingPush::new(facts).unwrap()
        };
        let push = |branch: &str| titled(branch, "feat: x");
        let sign = |p: &PendingPush| key.prove(PUSH_CONTEXT, p.bytes(), ORIGIN, RP).assertion;
        let try_it = |pack: &[u8], who: &str, now: u64, make: &dyn Fn(&PendingPush) -> Assertion| {
            let p = push("bot/x");
            let answer = make(&p);
            authorize_push(p, std::io::Cursor::new(pack.to_vec()), &answer, &site, &pinned, &[who.to_owned()], now)
        };
        let done = try_it(b"PACK", "admin", 1299, &sign).unwrap();
        assert_eq!((done.push().branch.as_str(), &done.pack().get_ref()[..], done.pack().position()), ("bot/x", &b"PACK"[..], 0));
        assert_eq!(done.by(), format!("signature:admin:{}", key.id));

        let refused =
            |pack: &[u8], who: &str, now, make: &dyn Fn(&PendingPush) -> Assertion| try_it(pack, who, now, make).unwrap_err();
        assert_eq!(refused(b"PACK", "admin", 1300, &sign), Reject::Expired);
        assert_eq!(refused(b"PACk", "admin", 1001, &sign), Reject::Outdated);
        assert_eq!(refused(b"PACK", "other", 1001, &sign), Reject::ApproverNotAllowed);
        assert_eq!(refused(b"PACK", "admin", 1001, &|_| sign(&push("main"))), Reject::ClientData);
        // The same push, with another title for its pull request.
        assert_eq!(refused(b"PACK", "admin", 1001, &|_| sign(&titled("bot/x", "fix: x"))), Reject::ClientData);
        // The signature of a command or of a policy over the same bytes, and half of it.
        assert_eq!(refused(b"PACK", "admin", 1001, &|p| key.sign(p.bytes(), ORIGIN, RP, &Forge::default())), Reject::ClientData);
        let as_policy = |p: &PendingPush| key.prove(POLICY_CONTEXT, p.bytes(), ORIGIN, RP).assertion;
        assert_eq!(refused(b"PACK", "admin", 1001, &as_policy), Reject::ClientData);
        assert_eq!(refused(b"PACK", "admin", 1001, &|p| Assertion { mldsa65: as_policy(p).mldsa65, ..sign(p) }), Reject::MlDsa65);
        // And the other way round.
        let as_push = |a: &mut Assertion, p: &PendingRequest| *a = key.prove(PUSH_CONTEXT, p.bytes(), ORIGIN, RP).assertion;
        assert_eq!(altered(as_push, &pinned, &key, &["admin".into()]), Reject::ClientData);
    }

    #[test]
    fn the_hash_covers_which_file_has_each_text() {
        let hash = PolicyChange::hash;
        assert_ne!(hash("ab", "c"), hash("a", "bc"));
        assert_ne!(hash("a", "b"), hash("b", "a"));
        assert_eq!(hash("a", "b"), hash("a", "b"));
        let long = "x".repeat(300 * 1024);
        assert!(PendingPolicy::new("host-a", ACTIVE, (&long, ""), &(), "", 0).is_err());
    }

    #[test]
    fn an_enrollment_signature_is_not_an_approval() {
        let key = SoftKey::new();
        let as_enrollment = |a: &mut Assertion, p: &PendingRequest| *a = key.enroll(p.bytes(), ORIGIN, RP).assertion;
        assert_eq!(altered(as_enrollment, &[pin(&key, "admin")], &key, &["admin".into()]), Reject::ClientData);
    }
}
