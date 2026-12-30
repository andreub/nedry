//! What root does by hand on a host: stop it, and change its policy without the phone.

mod common;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::process::{Command, Output, Stdio};

use common::*;
use nedry_core::EXIT_REFUSED;

const REQUESTERS: &str = "bot:\n  user: \"1002\"\nreviewer:\n  user: \"1003\"\nstranger:\n  user: \"1004\"\n";

fn root(w: &World, args: &[&str]) -> Output {
    Command::new(binary("nedry")).args(args).arg("--config").arg(w.dir.join("host-a")).stdin(Stdio::null()).output().unwrap()
}
fn good(w: &World, args: &[&str]) -> String {
    let out = root(w, args);
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}
fn bad(w: &World, args: &[&str], why: &str) {
    let out = root(w, args);
    let said = String::from_utf8(out.stderr).unwrap();
    assert!(!out.status.success() && said.contains(why), "{args:?}: {said}");
}
fn refused(w: &World, who: &str, uid: u32, why: &str) {
    let out = w.nedry("host-a", who, uid, &["--", "true"]).output().unwrap();
    let said = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.code() == Some(EXIT_REFUSED) && said.contains(why), "{said}");
}
fn files(w: &World) -> (String, String) {
    let read = |name: &str| std::fs::read_to_string(w.dir.join("host-a").join(name)).unwrap();
    (read("policy.yaml"), read("requesters.yaml"))
}
#[test]
fn a_locked_host_runs_nothing_not_even_what_was_waiting() {
    let mut w = World::with(Setup { list: true, ..Setup::default() });
    w.sign_policies("host-a");
    let mark = w.dir.join("ran");
    let asked = w.ask("host-a", &["--", "touch", mark.to_str().unwrap()]);
    let policy = w.propose("host-a", &POLICY.replace(", www-data", ""), REQUESTERS).unwrap();
    good(&w, &["lock"]);

    // Both had a good signature.
    w.approve(&asked.id);
    let end = asked.end();
    assert!(end.code != 0 && end.stderr.contains("locked"), "{}", end.stderr);
    assert!(!mark.exists());
    assert_eq!(w.answer(&policy, &w.sign_policy(&policy, &w.key)), 200);
    w.reaches(&policy, "rejected");
    assert_eq!(files(&w).0, POLICY);

    refused(&w, "bot", BOT, "this host is locked");
    let said = w.propose("host-a", &POLICY.replace(", www-data", ""), REQUESTERS).unwrap_err();
    assert!(said.contains("locked"), "{said}");
    // Nor does a new passkey come in, also with a good signature.
    let new = nedry_testkey::SoftKey::new();
    assert_eq!(w.register(&w.key), 200);
    assert_eq!(w.register(&new), 200);
    assert!(!w.endorse(&new, &w.key).1.contains(&"host-a".to_owned()));
    assert_eq!(w.passkeys_on("host-a").lines().count(), 1);

    // It stays after a restart, and the other host goes on.
    w.stop_host("host-a");
    w.start_host("host-a");
    w.connected();
    refused(&w, "bot", BOT, "this host is locked");
    let other = w.ask("host-b", &["--", "true"]);
    w.approve(&other.id);
    assert_eq!(other.end().code, 0);

    bad(&w, &["unlock", "bot"], "the whole host is locked");
    good(&w, &["unlock"]);
    let asked = w.ask("host-a", &["--", "true"]);
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
}

#[test]
fn one_requester_is_locked_and_the_others_go_on() {
    let w = World::new();
    bad(&w, &["lock", "bto"], "not a requester");
    good(&w, &["lock", "bot"]);
    refused(&w, "bot", BOT, "bot is locked");
    let asked = Asked::wait(w.nedry("host-a", "reviewer", REVIEWER, &["--", "true"]).spawn().unwrap());
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);

    // Locking and unlocking everything also works on top of it.
    good(&w, &["lock"]);
    refused(&w, "reviewer", REVIEWER, "this host is locked");
    good(&w, &["unlock"]);
    good(&w, &["lock", "bot"]);
    good(&w, &["unlock", "bot"]);
    bad(&w, &["unlock", "bot"], "was not locked");
    let asked = w.ask("host-a", &["--", "true"]);
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
}

#[test]
fn a_lock_that_cannot_be_read_locks_everything() {
    let w = World::new();
    let path = w.dir.join("host-a/locked");
    // Readable by others, not text, and a link to nowhere.
    std::fs::write(&path, "").unwrap();
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o644)).unwrap();
    refused(&w, "bot", BOT, "locked");
    std::fs::write(&path, [0xff, 0xfe]).unwrap();
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).unwrap();
    refused(&w, "bot", BOT, "locked");
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("/nowhere", &path).unwrap();
    refused(&w, "bot", BOT, "locked");
    good(&w, &["lock"]);
    refused(&w, "bot", BOT, "refuses everything");
    // A requester cannot take the lock away.
    let out = Command::new(binary("nedry")).args(["unlock", "--config"]).arg(w.dir.join("host-a")).uid_of(BOT).output().unwrap();
    assert!(!out.status.success());
    refused(&w, "bot", BOT, "locked");
    good(&w, &["unlock"]);
    assert!(!path.exists());
}

trait UidOf {
    fn uid_of(&mut self, uid: u32) -> &mut Self;
}
impl UidOf for Command {
    fn uid_of(&mut self, uid: u32) -> &mut Self {
        std::os::unix::process::CommandExt::uid(self, uid)
    }
}

#[test]
fn root_changes_the_policy_by_hand() {
    let w = World::new();
    let from = w.dir.join("new");
    std::fs::create_dir(&from).unwrap();
    let new = from.to_str().unwrap();
    let before = files(&w);
    assert!(good(&w, &["policy", "show"]).contains("bot-any"));

    // Nothing there, a file that is not valid, and one with an account that does not exist.
    bad(&w, &["policy", "set", new, "--yes"], "has no policy.yaml");
    std::fs::write(from.join("policy.yaml"), before.0.replacen("approval: required", "approval: never", 1)).unwrap();
    bad(&w, &["policy", "set", new, "--yes"], "policy.yaml");
    std::fs::write(from.join("policy.yaml"), before.0.replace(", www-data", "")).unwrap();
    std::fs::write(from.join("requesters.yaml"), "bot:\n  user: nobody-here\n").unwrap();
    bad(&w, &["policy", "set", new, "--yes"], "requesters.yaml");
    // An empty file is not a missing one.
    std::fs::write(from.join("policy.yaml"), in_policy(&before.0)).unwrap();
    std::fs::write(from.join("requesters.yaml"), "").unwrap();
    bad(&w, &["policy", "set", new, "--yes"], "requesters.yaml is empty");
    assert_eq!(files(&w), before);

    // Only `ci` asks now, with the account that `reviewer` had.
    let (head, _) = POLICY.split_once("  - id: reviewer-any").unwrap();
    let policy = head.replace("bot", "ci").replace(", www-data", "");
    std::fs::write(from.join("policy.yaml"), &policy).unwrap();
    std::fs::write(from.join("requesters.yaml"), "ci:\n  user: \"1003\"\n").unwrap();
    let said = good(&w, &["policy", "check", new]);
    for part in ["+ gains  ci may ask to run as root", "- loses  bot may ask to run as root", "Nothing was changed"] {
        assert!(said.contains(part), "{said}");
    }
    bad(&w, &["policy", "set", new], "Nothing was changed");
    assert_eq!(files(&w), before);

    // Somebody else changes it while this one waits for the answer.
    let mut child = Command::new(binary("nedry"));
    child.args(["policy", "set", new, "--config"]).arg(w.dir.join("host-a"));
    let mut child = child.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    // When it asks, it has read the old one.
    let (mut said, mut byte) = (Vec::new(), [0]);
    let out = child.stdout.as_mut().unwrap();
    while !said.ends_with(b"Type yes to change it: ") {
        assert_eq!(std::io::Read::read(out, &mut byte).unwrap(), 1, "{}", String::from_utf8_lossy(&said));
        said.push(byte[0]);
    }
    std::fs::write(w.dir.join("host-a/policy.yaml"), format!("{}# a note\n", before.0)).unwrap();
    child.stdin.take().unwrap().write_all(b"yes\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("in the meantime"));

    // A request that waited does not run with the new one, and the sockets follow without a restart.
    let asked = w.ask("host-a", &["--", "true"]);
    good(&w, &["policy", "set", new, "--yes"]);
    assert_eq!(files(&w), (policy, "ci:\n  user: \"1003\"\n".into()));
    w.approve(&asked.id);
    assert_ne!(asked.end().code, 0);
    soon("the new requester has no socket", || UnixStream::connect(w.socket("host-a", "ci")).is_ok());
    soon("the old requester kept its socket", || !w.socket("host-a", "bot").exists());
    let asked = Asked::wait(w.nedry("host-a", "ci", REVIEWER, &["--", "true"]).spawn().unwrap());
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
}

/// The same requesters, as the section of `policy.yaml`.
const SECTION: &str =
    "requesters:\n  bot:\n    user: \"1002\"\n  reviewer:\n    user: \"1003\"\n  stranger:\n    user: \"1004\"\n";

fn in_policy(policy: &str) -> String {
    policy.replacen("rules:\n", &format!("{SECTION}rules:\n"), 1)
}

#[test]
fn a_host_with_one_file_asks_and_runs() {
    let w = World::new();
    std::fs::write(w.dir.join("host-a/policy.yaml"), in_policy(POLICY)).unwrap();
    std::fs::remove_file(w.dir.join("host-a/requesters.yaml")).unwrap();
    let asked = w.ask("host-a", &["--", "id", "-u"]);
    w.approve(&asked.id);
    assert_eq!(asked.end().stdout, "0\n");
    let asked = Asked::wait(w.nedry("host-a", "reviewer", REVIEWER, &["--", "true"]).spawn().unwrap());
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
}

#[test]
fn two_files_become_one_without_changing_anybody() {
    let w = World::new();
    let from = w.dir.join("new");
    std::fs::create_dir(&from).unwrap();
    let new = from.to_str().unwrap();
    std::fs::write(from.join("policy.yaml"), in_policy(POLICY)).unwrap();
    let said = good(&w, &["policy", "check", new]);
    assert!(said.contains("nobody gains or loses anything") && !said.contains("+ gains") && !said.contains("- loses"), "{said}");
    good(&w, &["policy", "set", new, "--yes"]);
    assert!(!w.dir.join("host-a/requesters.yaml").exists());
    assert_eq!(std::fs::read_to_string(w.dir.join("host-a/policy.yaml")).unwrap(), in_policy(POLICY));
    let asked = Asked::wait(w.nedry("host-a", "reviewer", REVIEWER, &["--", "true"]).spawn().unwrap());
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);

    // What `change` refuses, each time before anything changes.
    let before = std::fs::read_to_string(w.dir.join("host-a/policy.yaml")).unwrap();
    std::fs::write(from.join("requesters.yaml"), "bot:\n  user: \"1002\"\n").unwrap();
    bad(&w, &["policy", "set", new, "--yes"], "leave only one");
    std::fs::remove_file(from.join("policy.yaml")).unwrap();
    bad(&w, &["policy", "set", new, "--yes"], "leave only one");
    std::fs::remove_file(from.join("requesters.yaml")).unwrap();
    std::fs::write(from.join("policy.yaml"), POLICY).unwrap();
    bad(&w, &["policy", "set", new, "--yes"], "nobody may ask");
    assert_eq!(std::fs::read_to_string(w.dir.join("host-a/policy.yaml")).unwrap(), before);
    assert!(!w.dir.join("host-a/requesters.yaml").exists());

    // And back to two files, with the same people.
    std::fs::write(from.join("policy.yaml"), POLICY).unwrap();
    std::fs::write(from.join("requesters.yaml"), REQUESTERS).unwrap();
    good(&w, &["policy", "set", new, "--yes"]);
    assert_eq!(files(&w), (POLICY.into(), REQUESTERS.into()));
}

#[test]
fn both_at_once_refuse_every_request() {
    let w = World::new();
    std::fs::write(w.dir.join("host-a/policy.yaml"), in_policy(POLICY)).unwrap();
    refused(&w, "bot", BOT, "leave only one");
    refused(&w, "reviewer", REVIEWER, "leave only one");
    std::fs::write(w.dir.join("host-a/requesters.yaml"), "{}\n").unwrap();
    refused(&w, "bot", BOT, "leave only one");
    // Only the section is left: it works.
    std::fs::remove_file(w.dir.join("host-a/requesters.yaml")).unwrap();
    let asked = Asked::wait(w.nedry("host-a", "bot", BOT, &["--", "true"]).spawn().unwrap());
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
}
