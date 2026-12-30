//! How a new host gets into the hub, and how it gets out.

mod common;

use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::{Duration, Instant};

use common::*;

/// `nedry-hub host …` as the admin, or as another user.
fn admin(w: &World, uid: u32, words: &[&str]) -> (bool, String) {
    let mut c = Command::new(binary("nedry-hub"));
    let out = c.arg("host").args(words).env("NEDRY_HUB_CONFIG", w.dir.join("hub.yaml")).uid(uid).gid(uid).output().unwrap();
    (out.status.success(), String::from_utf8(out.stdout).unwrap() + &String::from_utf8(out.stderr).unwrap())
}

fn code(w: &World, host: &str) -> String {
    let out = Command::new(binary("nedry")).arg("host").arg(w.dir.join(host)).output().unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn wait_for(what: &str, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(8), "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// host-c is like host-a, but it was just installed: it has no token.
fn with_new_host() -> World {
    let mut w = World::with(Setup { list: true, ..Setup::default() });
    let (from, to) = (w.dir.join("host-a"), w.dir.join("host-c"));
    assert!(Command::new("cp").arg("-a").args([&from, &to]).status().unwrap().success());
    std::fs::remove_file(to.join("hub-token")).unwrap();
    let text = std::fs::read_to_string(to.join("nedryd.yaml")).unwrap().replace("host-a", "host-c");
    std::fs::write(to.join("nedryd.yaml"), text).unwrap();
    w.start_host("host-c");
    let start = Instant::now();
    while !admin(&w, 0, &["list"]).1.contains("waiting   host-c") {
        let late = start.elapsed() > Duration::from_secs(8);
        assert!(!late, "the new host does not ask: {}\n{}\nhub: {}", admin(&w, 0, &["list"]).1, w.log("host-c"), w.hub_log());
        std::thread::sleep(Duration::from_millis(50));
    }
    w
}

fn fails(w: &World) -> bool {
    let end = w.nedry("host-c", "bot", BOT, &["--", "true"]).output().unwrap();
    end.status.code() == Some(nedry_core::EXIT_UNAVAILABLE)
}

fn runs(w: &World) {
    let asked = w.ask("host-c", &["--", "echo", "hello"]);
    w.approve(&asked.id);
    assert_eq!(asked.end().stdout, "hello\n");
}

#[test]
fn a_new_host_works_only_after_the_admin_compares_its_code() {
    let mut w = with_new_host();
    assert_eq!(std::fs::metadata(w.dir.join("host-c/hub-token")).unwrap().mode() & 0o777, 0o600);
    let code = code(&w, "host-c");
    assert!(code.len() == 24 && admin(&w, 0, &["list"]).1.contains(&code));
    wait_for("the log says what to do", || w.log("host-c").contains(&format!("nedry-hub host accept host-c {code}")));
    assert!(fails(&w), "it cannot ask before");
    assert!(!w.log("host-c").contains(&w.token("host-c")));

    for wrong in ["0000 0000 0000 0000 0000", "", &code[..19]] {
        assert!(!admin(&w, 0, &["accept", "host-c", wrong]).0, "{wrong:?}");
    }
    assert!(!admin(&w, BOT, &["accept", "host-c", &code]).0, "only the admin");
    let (ok, text) = admin(&w, 0, &["accept", "host-c", &code]);
    assert!(ok && text.contains("my-phone"), "{text}");
    connects(&w);
    runs(&w);

    w.stop_hub();
    w.start_hub();
    connects(&w);
    runs(&w);

    assert!(admin(&w, 0, &["remove", "host-c"]).0);
    assert!(fails(&w));
    // It asks again, but nothing works until somebody accepts it.
    wait_for("it asks again", || admin(&w, 0, &["list"]).1.contains("waiting   host-c"));
    assert!(fails(&w));
}

/// It asks every two seconds, so by then it has its stream.
fn connects(w: &World) {
    wait_for("it connects by itself", || w.call(Some(w.token("host-c")), "POST", "/api/v1/ping", b"").0 == 200);
    std::thread::sleep(Duration::from_millis(2500));
}

#[test]
fn a_token_only_works_from_its_own_device() {
    let w = with_new_host();
    assert!(admin(&w, 0, &["accept", "host-c", &code(&w, "host-c")]).0);
    let ping = || w.call(Some(w.token("host-c")), "POST", "/api/v1/ping", b"").0;
    assert_eq!(ping(), 200);
    for other in [Some("another-id"), None] {
        *w.device.lock().unwrap() = other;
        assert_eq!((ping(), w.call(Some(w.token("host-c")), "GET", "/api/v1/stream", b"").0), (401, 401));
    }
}

#[test]
fn nobody_can_take_the_name_of_another_host() {
    let w = with_new_host();
    let good = code(&w, "host-c");
    let join =
        |name: &str| w.call(Some("x".repeat(43)), "POST", "/api/v1/hosts/join", format!("{{\"host\":\"{name}\"}}").as_bytes()).0;
    // Somebody else asks with the same name: the code is what tells them apart.
    assert_eq!(join("host-c"), 202);
    assert_eq!(admin(&w, 0, &["list"]).1.matches("waiting   host-c").count(), 2);
    assert!(admin(&w, 0, &["accept", "host-c", &good]).0);
    assert_eq!(w.call(Some("x".repeat(43)), "POST", "/api/v1/ping", b"").0, 401);
    // The name of a host that is already in.
    assert_eq!(join("host-a"), 202);
    let list = admin(&w, 0, &["list"]).1;
    let theirs = list.lines().find(|l| l.starts_with("waiting   host-a")).unwrap().split_once("code ").unwrap().1;
    let (ok, text) = admin(&w, 0, &["accept", "host-a", theirs]);
    assert!(!ok && text.contains("already"), "{text}");
    for bad in ["", "Host", "a b", "../x", "a\\nok", &"a".repeat(41)] {
        assert_eq!(join(bad), 400, "{bad:?}");
    }
}

#[test]
fn a_flood_of_hosts_does_not_fill_the_hub_or_keep_the_good_one_out() {
    let w = with_new_host();
    for n in 0..60 {
        let token = format!("{n:043}");
        assert_eq!(w.call(Some(token), "POST", "/api/v1/hosts/join", format!("{{\"host\":\"evil-{n}\"}}").as_bytes()).0, 202);
    }
    assert!(admin(&w, 0, &["list"]).1.matches("waiting").count() <= 20);
    wait_for("the good one is back", || admin(&w, 0, &["list"]).1.contains("waiting   host-c"));
    assert!(admin(&w, 0, &["accept", "host-c", &code(&w, "host-c")]).0);
}
