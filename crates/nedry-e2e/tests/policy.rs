//! A new policy for a host, from the phone. The hub, or somebody with a passkey that is not for this, tries to change it.

mod common;

use std::os::unix::net::UnixStream;
use std::path::Path;

use common::*;
use nedry_core::{EXIT_REFUSED, PolicyChange};

const REQUESTERS: &str = "bot:\n  user: \"1002\"\nreviewer:\n  user: \"1003\"\nstranger:\n  user: \"1004\"\n";

fn world() -> World {
    let mut w = World::with(Setup { list: true, ..Setup::default() });
    w.sign_policies("host-a");
    w
}

/// Only `stranger` may ask.
fn only_stranger() -> String {
    let (head, _) = POLICY.split_once("  - id: reviewer-any").unwrap();
    head.replace("bot", "stranger").replace(", www-data", "")
}

fn files(w: &World) -> (String, String) {
    let read = |name: &str| std::fs::read_to_string(w.dir.join("host-a").join(name)).unwrap();
    (read("policy.yaml"), read("requesters.yaml"))
}

fn refused(w: &World, who: &str, uid: u32) -> String {
    let out = w.nedry("host-a", who, uid, &["--", "true"]).output().unwrap();
    assert_eq!(out.status.code(), Some(EXIT_REFUSED));
    String::from_utf8(out.stderr).unwrap()
}

#[test]
fn a_signed_policy_takes_effect_at_once_and_without_a_restart() {
    let w = world();
    refused(&w, "stranger", STRANGER);
    // `ci` is new, and `reviewer` goes away.
    let requesters = "bot:\n  user: \"1002\"\nstranger:\n  user: \"1004\"\nci:\n  user: \"1003\"\n";
    let id = w.propose("host-a", &only_stranger(), requesters).unwrap();
    assert_eq!(files(&w), (POLICY.into(), REQUESTERS.into()), "nothing changes before the signature");

    // The phone and the second view say the same, and the host made both.
    let change: PolicyChange = serde_json::from_slice(&w.look(&id).1).unwrap();
    let page = std::fs::read_to_string(w.dir.join(format!("view-host-a/{id}.html"))).unwrap();
    assert!(change.view == "https://view.example.com" && page.contains(&nedry_core::policy_code(&w.look(&id).1)));
    let text = change.changes.to_string();
    for part in [r#""requester":"stranger","user":"root""#, r#""account":"1003","kind":"account","requester":"ci""#] {
        assert!(text.contains(part), "{text}");
    }
    assert!(page.contains("<b>stranger</b>") && page.contains("<b>ci</b>"), "{page}");

    assert_eq!(w.answer(&id, &w.sign_policy(&id, &w.key)), 200);
    w.reaches(&id, "succeeded");
    assert_eq!(files(&w), (only_stranger(), requesters.into()));
    assert!(!w.dir.join(format!("view-host-a/{id}.html")).exists() && !w.dir.join("host-a/policy.next").exists());
    let log = w.log("host-a");
    assert!(log.contains(r#""audit":"new policy""#) && log.contains(&format!("signature:admin:{}", w.key.id)), "{log}");

    refused(&w, "bot", BOT);
    assert!(!w.socket("host-a", "reviewer").exists() && w.socket("host-a", "ci").exists());
    let child = w.nedry("host-a", "stranger", STRANGER, &["--", "id", "-u"]).spawn().unwrap();
    let asked = Asked::wait(child);
    w.approve(&asked.id);
    assert_eq!(asked.end().stdout, "0\n");

    // The hub keeps both versions, and the other host did not change.
    let page = String::from_utf8(w.call(None, "GET", "/policy/host-a", b"").1).unwrap();
    assert!(page.contains(r#""signed":true"#) && page.matches(r#""at":"#).count() == 2, "{page}");
    let asked = w.ask("host-b", &["--", "true"]);
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
}

/// Only `stranger` may ask, and its requesters are in the policy.
fn only_stranger_in_policy() -> String {
    only_stranger().replacen("rules:\n", "requesters:\n  stranger:\n    user: \"1004\"\nrules:\n", 1)
}

/// The requesters move into the policy: the phone sends none for `requesters.yaml`, and the file goes.
#[test]
fn a_signed_policy_can_drop_the_requesters_file() {
    let w = world();
    let id = w.propose("host-a", &only_stranger_in_policy(), "").unwrap();
    assert_eq!(w.answer(&id, &w.sign_policy(&id, &w.key)), 200);
    w.reaches(&id, "succeeded");
    assert_eq!(std::fs::read_to_string(w.dir.join("host-a/policy.yaml")).unwrap(), only_stranger_in_policy());
    assert!(!w.dir.join("host-a/requesters.yaml").exists() && !w.dir.join("host-a/policy.next").exists());
    let asked = Asked::wait(w.nedry("host-a", "stranger", STRANGER, &["--", "id", "-u"]).spawn().unwrap());
    w.approve(&asked.id);
    assert_eq!(asked.end().stdout, "0\n");
    // The requesters that are gone have no socket.
    assert!(!w.socket("host-a", "bot").exists() && !w.socket("host-a", "reviewer").exists());
}

/// A cut in the middle of that change ends it, and the file goes too.
#[test]
fn a_cut_that_drops_the_requesters_file_ends_it() {
    let mut w = world();
    w.stop_host("host-a");
    let next = serde_json::to_string(&(only_stranger_in_policy(), "")).unwrap();
    let path = w.dir.join("host-a/policy.next");
    std::fs::write(&path, next).unwrap();
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    w.start_host("host-a");
    assert_eq!(std::fs::read_to_string(w.dir.join("host-a/policy.yaml")).unwrap(), only_stranger_in_policy());
    assert!(!w.dir.join("host-a/requesters.yaml").exists() && !path.exists());
    UnixStream::connect(w.socket("host-a", "stranger")).unwrap();
}

#[test]
fn only_the_right_signature_changes_it() {
    let w = world();
    let try_it = |answer: &dyn Fn(&str) -> nedry_core::Assertion| {
        let id = w.propose("host-a", &only_stranger(), REQUESTERS).unwrap();
        assert_eq!(w.answer(&id, &answer(&id)), 200);
        w.reaches(&id, "rejected");
        assert_eq!(files(&w), (POLICY.into(), REQUESTERS.into()));
        id
    };
    // The approval of a command, a passkey that nobody knows, and a signature for an earlier proposal.
    let first = try_it(&|id| w.sign(id));
    try_it(&|id| w.sign_policy(id, &nedry_testkey::SoftKey::new()));
    let old = w.sign_policy(&first, &w.key);
    try_it(&|_| old.clone());
    assert_eq!(w.log("host-a").matches("ALERT new policy refused").count(), 3);

    // And the signature of a policy does not approve a command.
    let asked = w.ask("host-a", &["--", "touch", "/tmp/never"]);
    assert_eq!(w.answer(&asked.id, &w.sign_policy(&asked.id, &w.key)), 200);
    assert_ne!(asked.end().code, 0);
    assert!(!Path::new("/tmp/never").exists());

    // Denied: it stays, and there can be another one.
    let id = w.propose("host-a", &only_stranger(), REQUESTERS).unwrap();
    let busy = w.propose("host-a", &only_stranger(), REQUESTERS).unwrap_err();
    assert!(busy.contains("another policy is waiting"), "{busy}");
    w.deny(&id);
    w.reaches(&id, "denied");
    assert_eq!(files(&w).0, POLICY);

    // Root changes the file while it waits, also in a way that gives or takes nothing: what was compared is not there any more.
    for mine in [POLICY.replace(", www-data", ""), format!("{POLICY}# a note\n")] {
        std::fs::write(w.dir.join("host-a/policy.yaml"), POLICY).unwrap();
        let id = w.propose("host-a", &only_stranger(), REQUESTERS).unwrap();
        std::fs::write(w.dir.join("host-a/policy.yaml"), &mine).unwrap();
        assert_eq!(w.answer(&id, &w.sign_policy(&id, &w.key)), 200);
        w.reaches(&id, "rejected");
        assert_eq!(files(&w).0, mine);
    }
}

#[test]
fn a_host_says_no_before_asking() {
    let mut w = world();
    let no = |w: &World, host: &str, policy: &str, requesters: &str, why: &str| {
        let said = w.propose(host, policy, requesters).unwrap_err();
        assert!(said.starts_with("422") && said.contains(why), "{said}");
    };
    no(&w, "host-a", POLICY, REQUESTERS, "the policy that this host has now");
    no(&w, "host-a", &POLICY.replacen("approval: required", "approval: never", 1), REQUESTERS, "policy.yaml");
    no(&w, "host-a", POLICY, "bot:\n  user: root\n", "root cannot be a requester");
    no(&w, "host-a", POLICY, &REQUESTERS.replace("1003", "nobody-here"), "user not found");
    no(&w, "host-a", &format!("{POLICY}#{}", "x".repeat(20_000)), REQUESTERS, "too long");
    // This one only takes its files.
    no(&w, "host-b", &only_stranger(), REQUESTERS, "policy: file");
    // Without the permission no passkey is asked for.
    w.restart_with("host-a", "approvers.yaml", |t| t.replace("policy: true", "policy: false"));
    w.connected();
    no(&w, "host-a", &only_stranger(), REQUESTERS, "no passkey may sign policies");
    assert!(w.propose("host-z", POLICY, REQUESTERS).unwrap_err().starts_with("503"));

    // Another page in the browser, or a device that is not in the list, proposes nothing.
    let body = serde_json::json!({ "host": "host-a", "policy": only_stranger(), "requesters": REQUESTERS });
    assert_eq!(w.post("https://evil.example.com", "/api/v1/policies/propose", &body), 403);
    *w.device.lock().unwrap() = Some("other-id");
    assert_eq!(w.post(ORIGIN, "/api/v1/policies/propose", &body), 403);
    assert_eq!(w.call(None, "GET", "/policy/host-a", b"").0, 403);
    // Nor does a host speak for another one.
    let theirs = serde_json::json!({ "v": 1, "id": "x", "host": "host-a", "replaces": "", "policy": "", "requesters": "", "changes": [], "view": "", "created_at": 0, "expires_at": 0 });
    let token = Some(w.token("host-b"));
    assert_eq!(w.call(token, "POST", "/api/v1/policies", theirs.to_string().as_bytes()).0, 403);
}

#[test]
fn another_account_takes_a_name_and_the_old_one_loses_everything() {
    let w = world();
    // `bot` waits for an answer, and has its socket open, when its name goes to the account of `reviewer`.
    let asked = w.ask("host-a", &["--", "true"]);
    let open = UnixStream::connect(w.socket("host-a", "bot")).unwrap();
    let id = w.propose("host-a", &POLICY[..POLICY.find("  - id: reviewer").unwrap()], "bot:\n  user: \"1003\"\n").unwrap();
    assert_eq!(w.answer(&id, &w.sign_policy(&id, &w.key)), 200);
    w.reaches(&id, "succeeded");
    w.approve(&asked.id);
    let end = asked.end();
    assert_ne!(end.code, 0, "a request of the old account ran");
    assert!(end.stderr.contains("not that requester any more"), "{}", end.stderr);
    drop(open);
    let mut old = w.nedry("host-a", "bot", BOT, &["--", "true"]);
    assert_ne!(old.output().unwrap().status.code(), Some(0));
    let asked = Asked::wait(w.nedry("host-a", "bot", REVIEWER, &["--", "true"]).spawn().unwrap());
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
}

#[test]
fn a_cut_in_the_middle_of_a_change_ends_it() {
    let mut w = world();
    w.stop_host("host-a");
    let next = serde_json::to_string(&(only_stranger(), "stranger:\n  user: \"1004\"\n")).unwrap();
    let path = w.dir.join("host-a/policy.next");
    std::fs::write(&path, next).unwrap();
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    w.start_host("host-a");
    assert_eq!(files(&w), (only_stranger(), "stranger:\n  user: \"1004\"\n".into()));
    assert!(!path.exists());
    // The files of the old sockets may still be there, but nobody listens.
    assert!(UnixStream::connect(w.socket("host-a", "bot")).is_err());
    UnixStream::connect(w.socket("host-a", "stranger")).unwrap();
}

/// `requesters.yaml` cannot be written, so `policy.yaml` must not change either.
#[test]
fn a_change_that_cannot_be_written_whole_changes_nothing() {
    let w = world();
    let requesters = "stranger:\n  user: \"1004\"\n";
    let id = w.propose("host-a", &only_stranger(), requesters).unwrap();
    let blocked = w.dir.join("host-a/requesters.yaml.new");
    std::fs::create_dir(&blocked).unwrap();
    assert_eq!(w.answer(&id, &w.sign_policy(&id, &w.key)), 200);
    w.reaches(&id, "rejected");
    assert_eq!(files(&w), (POLICY.into(), REQUESTERS.into()));
    assert!(w.log("host-a").contains("The old policy stays") && !w.dir.join("host-a/policy.next").exists());
    let asked = w.ask("host-a", &["--", "true"]);
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);

    // Half done, as after a disk that filled up: nobody uses one file of each, and it ends without a restart.
    let next = w.dir.join("host-a/policy.next");
    let text = serde_json::to_string(&(only_stranger(), requesters)).unwrap();
    std::fs::write(w.dir.join("host-a/tmp"), text).unwrap();
    std::fs::set_permissions(w.dir.join("host-a/tmp"), std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    std::fs::rename(w.dir.join("host-a/tmp"), &next).unwrap();
    assert!(refused(&w, "bot", BOT).contains("half done"));
    std::fs::remove_dir(&blocked).unwrap();
    soon("the change did not end", || !next.exists());
    assert_eq!(files(&w), (only_stranger(), requesters.into()));
    soon("the new requester has no socket", || UnixStream::connect(w.socket("host-a", "stranger")).is_ok());
    let asked = Asked::wait(w.nedry("host-a", "stranger", STRANGER, &["--", "true"]).spawn().unwrap());
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
}

/// Its socket could not be opened, and the host would not start again.
#[test]
fn a_requester_with_a_name_too_long_is_refused_before_anything_changes() {
    let w = world();
    let requesters = format!("{REQUESTERS}{}:\n  user: \"1005\"\n", "a".repeat(100));
    let why = w.propose("host-a", &only_stranger(), &requesters).unwrap_err();
    assert!(format!("{why:?}").contains("longer than 32"), "{why:?}");
    assert_eq!(files(&w), (POLICY.into(), REQUESTERS.into()));
}

#[test]
fn signed_policies_need_the_second_view() {
    let mut w = World::new();
    w.stop_host("host-a");
    let config = w.dir.join("host-a/nedryd.yaml");
    let text = std::fs::read_to_string(&config).unwrap();
    for bad in ["", "view_dir: /tmp/v\n", "view_dir: /tmp/v\nview_url: http://a.example.com\n"] {
        std::fs::write(&config, format!("{text}policy: signed\n{bad}")).unwrap();
        let out = std::process::Command::new(binary("nedry")).args(["daemon"]).arg(w.dir.join("host-a")).output().unwrap();
        assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("`policy: signed` needs"), "{bad}");
    }
}
