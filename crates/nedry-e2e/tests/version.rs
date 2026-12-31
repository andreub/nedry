//! The version of each program, whether the hub and the hosts understand each other, and what `nedry status` says of it.

mod common;

use std::os::unix::process::CommandExt;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use common::*;
use nedry_core::{PROTOCOL, PROTOCOL_HEADER};

#[test]
fn every_program_says_its_version() {
    for name in ["nedry", "nedry-hub", "nedry-notify"] {
        for word in ["version", "--version", "-V"] {
            let out = Command::new(binary(name)).arg(word).env_clear().uid(BOT).gid(BOT).output().unwrap();
            assert!(out.status.success(), "{name} {word}: {}", String::from_utf8_lossy(&out.stderr));
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(said.starts_with(&format!("{name} {}\nprotocol: {PROTOCOL} ", env!("CARGO_PKG_VERSION"))), "{said}");
        }
    }
}

/// Whoever copies an instruction gets the latest version, so no number in it can stay behind. A sentence such as "since 0.4.0"
/// is history, and not one of these.
#[test]
fn the_instructions_have_no_old_version() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // What each file must have: if the words change, this test must not pass because it finds nothing.
    let files = [
        ("README.md", "nedry-host:latest"),
        ("README.md", "nedry-update VERSION"),
        ("README.md", "nedry-hub-update VERSION"),
        ("docs/design.md", "nedry-update VERSION@sha256:"),
        ("site/index.html", "nedry-host:latest"),
        ("site/es/index.html", "nedry-host:latest"),
        ("site/llms.txt", "nedry-host:latest"),
        ("examples/hub/compose.yaml", "nedry-hub:latest"),
        ("examples/hub/nedry-hub-update", "nedry-hub-update VERSION@sha256:"),
        ("systemd/nedry-update", "nedry-update VERSION@sha256:"),
    ];
    let before = ["nedry-host:", "nedry-hub:", "nedry-update ", "nedry-hub-update ", "clone -b v"];
    let is_version = |c: char| c.is_ascii_digit() || c == '.';
    let mut old = Vec::new();
    for (file, has) in files {
        let all = std::fs::read_to_string(root.join(file)).unwrap();
        assert!(all.contains(has), "{file}: no {has}");
        for (n, line) in all.lines().enumerate() {
            let after = before.iter().flat_map(|b| line.match_indices(b).map(|(at, word)| at + word.len()));
            let digests = line.match_indices("@sha256:").map(|(at, _)| line[..at].trim_end_matches(is_version).len());
            for at in after.chain(digests) {
                let version: String = line[at..].chars().take_while(|c| is_version(*c)).collect();
                // 1.2.3 is the example of what a version looks like.
                if version.trim_end_matches('.').split('.').count() == 3 && version != "1.2.3" {
                    old.push(format!("{file}:{}: {version}", n + 1));
                }
            }
        }
    }
    assert!(old.is_empty(), "use `latest`, or VERSION in an update:\n{}", old.join("\n"));
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn nedry(w: &World, who: &str, uid: u32, args: &[&str]) -> Output {
    let mut c = Command::new(binary("nedry"));
    c.args(args).env("NEDRY_SOCKET", w.socket("host-a", who)).uid(uid).gid(uid).output().unwrap()
}

fn root(w: &World, args: &[&str]) -> Output {
    // Next to the folder of the sockets of the requesters.
    let socket = w.socket("host-a", "bot").ancestors().nth(2).unwrap().join("root.sock");
    Command::new(binary("nedry")).args(args).env("NEDRY_SOCKET", socket).output().unwrap()
}

fn until(what: &str, mut good: impl FnMut() -> bool) {
    let start = Instant::now();
    while !good() {
        assert!(start.elapsed() < Duration::from_secs(12), "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn help_is_there_and_a_wrong_command_says_so() {
    let run = |args: &[&str]| Command::new(binary("nedry")).args(args).uid(BOT).gid(BOT).output().unwrap();
    for args in [&["--help"][..], &["help"], &["-h"]] {
        let out = run(args);
        assert!(out.status.success() && text(&out.stdout).contains("nedry COMMAND --help") && out.stderr.is_empty());
    }
    // Also for what only root can do, and it does nothing.
    for command in ["run", "status", "whoami", "skill", "install", "uninstall", "approver", "policy", "lock"] {
        let out = run(&[command, "--help"]);
        assert!(out.status.success() && text(&out.stdout).contains(&format!("nedry {command}")), "{command}");
    }
    let out = run(&["stauts"]);
    assert_eq!((out.status.code(), out.stdout.len()), (Some(2), 0));
    assert!(text(&out.stderr).contains("there is no command \"stauts\""));
    assert_eq!(run(&[]).status.code(), Some(2));
}

#[test]
fn status_and_whoami() {
    let w = World::with(Setup { list: true, ..Setup::default() });
    w.connected();
    let out = nedry(&w, "bot", BOT, &["status"]);
    let said = text(&out.stdout);
    assert!(out.status.success() && said.contains("hub: connected, Nedry") && said.ends_with("Everything works.\n"), "{said}");

    let out = nedry(&w, "bot", BOT, &["whoami"]);
    let said = text(&out.stdout);
    assert!(
        said.starts_with("bot on host-a (uid 1002)") && said.contains("any command as root or www-data, if admin approves it")
    );
    let out = nedry(&w, "stranger", STRANGER, &["whoami"]);
    assert!(text(&out.stdout).contains("The policy gives it nothing"));
    let json: serde_json::Value = serde_json::from_slice(&nedry(&w, "bot", BOT, &["whoami", "--json"]).stdout).unwrap();
    assert_eq!((&json["requester"]["name"], &json["can"][0]["rule"]), (&"bot".into(), &"bot-any".into()));

    // Each one sees only what is its own, and root sees all. Nobody gets the id: it is the link.
    let asked = w.ask("host-a", &["--", "true"]);
    let waits = |out: Output| {
        assert!(!text(&out.stdout).contains(&asked.id));
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()["waiting"].as_array().unwrap().len()
    };
    assert_eq!(waits(nedry(&w, "bot", BOT, &["status", "--json"])), 1);
    assert_eq!(waits(nedry(&w, "reviewer", REVIEWER, &["status", "--json"])), 0);
    assert_eq!(waits(root(&w, &["status", "--json"])), 1);
    // The socket of root is only for root, and only for this.
    let socket = w.socket("host-a", "bot").ancestors().nth(2).unwrap().join("root.sock");
    let mut other = Command::new(binary("nedry"));
    assert_eq!(other.arg("status").env("NEDRY_SOCKET", &socket).uid(BOT).gid(BOT).output().unwrap().status.code(), Some(123));
    let out = Command::new(binary("nedry")).args(["run", "--", "id"]).env("NEDRY_SOCKET", &socket).output().unwrap();
    assert!(!out.status.success() && out.stdout.is_empty(), "a command got through the socket of root");
    w.deny(&asked.id);
    asked.end();

    let lock = |args: &[&str]| {
        assert!(Command::new(binary("nedry")).args(args).arg("--config").arg(w.dir.join("host-a")).status().unwrap().success());
    };
    lock(&["lock"]);
    let out = nedry(&w, "bot", BOT, &["status"]);
    assert!(out.status.code() == Some(1) && text(&out.stdout).contains("PROBLEM: "), "{}", text(&out.stdout));
    assert!(text(&nedry(&w, "bot", BOT, &["whoami"]).stdout).contains("Nothing for now"));
    lock(&["unlock"]);
}

#[test]
fn a_hub_refuses_a_host_that_is_too_new_and_says_it() {
    let w = World::with(Setup { list: true, ..Setup::default() });
    w.connected();
    let ping = |says: Option<&str>, token: Option<String>| {
        let mut client = w.client(token);
        client.says = says.map(|s| (PROTOCOL_HEADER, s.to_owned()));
        let mut conn = client.connect(Duration::from_secs(5)).unwrap();
        let answer = client.send(&mut conn, "POST", "/api/v1/ping", b"", 1024).unwrap();
        (answer.status, answer.head.header(PROTOCOL_HEADER).map(str::to_owned))
    };
    let token = || Some(w.token("host-b"));
    let (status, says) = ping(Some("9 0 9.0.0"), token());
    assert!(status == 200 && says.unwrap().starts_with(&format!("{PROTOCOL} ")));
    assert_eq!(ping(None, token()).0, 200, "0.2.0 says nothing, and still works");
    let (status, says) = ping(Some("9 9 9.0.0"), token());
    assert!(status == 426 && says.is_some());
    // The number opens nothing, and strangers do not see the one of the hub.
    assert_eq!(ping(Some("1 0 1.0.0"), Some("wrong".into())).0, 401);
    assert_eq!(ping(Some("9 9 9.0.0"), None), (401, None));
}

/// A host in front of a hub that needs a newer one.
#[test]
fn a_host_says_what_to_update_and_does_not_ask_in_vain() {
    let mut w = World::with(Setup { list: true, ..Setup::default() });
    w.connected();
    w.stop_hub();
    let newer = pretend_hub(&w, "426 Upgrade Required", "9 9 9.0.0");
    until("the host does not say it", || {
        let out = nedry(&w, "bot", BOT, &["status"]);
        let said = text(&out.stdout);
        out.status.code() == Some(1) && said.contains("the hub has Nedry 9.0.0, too new") && said.contains("Update this host")
    });
    let out = nedry(&w, "bot", BOT, &["run", "--", "true"]);
    assert_eq!(out.status.code(), Some(123));
    assert!(text(&out.stderr).contains("Update this host"), "{}", text(&out.stderr));
    // Once in the log, not each time that it tries.
    assert_eq!(
        w.log("host-a").lines().filter(|l| l.starts_with("hub stream") && l.contains("too new")).count(),
        1,
        "{}",
        w.log("host-a")
    );
    drop(newer);

    // When the versions are good again, it works without touching the host.
    w.start_hub();
    until("it did not come back", || nedry(&w, "bot", BOT, &["status"]).status.success());
    let asked = w.ask("host-a", &["--", "true"]);
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
}

/// `nedry status --json > file` with a full disk must not look like a good answer.
#[test]
fn an_answer_that_cannot_be_written_is_a_failure() {
    let w = World::new();
    let mut c = Command::new(binary("nedry"));
    let full = std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap();
    c.args(["whoami", "--json"]).env("NEDRY_SOCKET", w.socket("host-a", "bot")).uid(BOT).gid(BOT).stdout(full);
    let out = c.stderr(std::process::Stdio::piped()).spawn().unwrap().wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("could not be written"));
}
