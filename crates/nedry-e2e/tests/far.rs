//! Asking on one host for another. The hub only carries it: the other host decides, and nothing runs without a signature.

mod common;

use std::io::{BufRead, BufReader};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::{Duration, Instant};

use common::*;
use nedry_core::{CliEvent, FarAsk, FarEvents, HubMessage, PROTOCOL_HEADER, random_id};

const FROM_A: &str =
    "  - {id: from-a, who: bot, from: host-a, can: any, run_as: [root], approval: required, approvers: [admin]}\n";

fn policy(w: &World, host: &str, text: &str) {
    std::fs::write(w.dir.join(host).join("policy.yaml"), text).unwrap();
}

/// `bot` of host A may ask on host B.
fn world() -> World {
    let w = World::new();
    policy(&w, "host-b", &format!("{POLICY}{FROM_A}"));
    w
}

fn on_b(w: &World, args: &[&str]) -> Asked {
    w.ask("host-a", &[&["--on", "host-b"], args].concat())
}

fn refused(w: &World, host: &str, who: (&str, u32), args: &[&str]) -> (i32, String) {
    let mut child = w.nedry(host, who.0, who.1, args).spawn().unwrap();
    let mut text = String::new();
    let mut lines = BufReader::new(child.stderr.take().unwrap());
    while lines.read_line(&mut text).unwrap() > 0 {
        if text.contains("/r/") {
            child.kill().unwrap();
            panic!("it reached the phone: {text}");
        }
    }
    (child.wait().unwrap().code().unwrap(), text)
}

const ME: (&str, u32) = ("bot", BOT);

#[test]
fn the_other_host_runs_it_and_the_result_comes_back() {
    let w = world();
    std::fs::write(w.home(BOT).join("job.sh"), "echo from $1; pwd; echo oops >&2; exit 7\n").unwrap();
    let asked = on_b(&w, &["--reason", "try", "--", "sh", "job.sh", "there"]);
    let shown: serde_json::Value = serde_json::from_slice(&w.look(&asked.id).1).unwrap();
    assert_eq!((shown["host"].as_str(), shown["rule"].as_str()), (Some("host-b"), Some("from-a")));
    assert_eq!(shown["requester"], serde_json::json!({ "name": "bot", "from": "host-a" }));
    w.approve(&asked.id);
    let id = asked.id.clone();
    let end = asked.end();
    assert_eq!((end.code, end.stdout.as_str(), end.stderr.as_str()), (7, "from there\n/\n", "oops\n"));
    w.reaches(&id, "failed");
    w.logged("host-b", "bot@host-a");
    w.logged("host-b", "\"audit\":\"run\"");
    w.logged("host-a", "\"audit\":\"asked\"");
    assert!(!w.log("host-a").contains("\"audit\":\"run\""));
}

/// More than one line of the stream can carry.
#[test]
fn a_long_script_arrives_whole() {
    let w = world();
    std::fs::write(w.home(BOT).join("long.sh"), format!("# {}\ntail -c 6 \"$0\"\n#last\n", "x".repeat(200_000))).unwrap();
    let asked = on_b(&w, &["--", "sh", "long.sh"]);
    w.approve(&asked.id);
    assert_eq!(asked.end().stdout, "#last\n");
}

#[test]
fn only_a_rule_of_the_other_host_opens_it() {
    let w = World::new();
    // Its own rules for `bot` say nothing of a `bot` of another host.
    let (code, text) = refused(&w, "host-a", ME, &["--on", "host-b", "--", "true"]);
    assert!(code == 122 && text.contains("host-b: the policy does not allow it as root"), "{text}");
    for other in ["from: host-c", "from: host-b"] {
        policy(&w, "host-b", &format!("{POLICY}{}", FROM_A.replace("from: host-a", other)));
        assert_eq!(refused(&w, "host-a", ME, &["--on", "host-b", "--", "true"]).0, 122, "{other}");
    }
    // One user more, one requester more, and the same rule used on its own host.
    policy(&w, "host-b", &format!("version: 1\nrules:\n{FROM_A}"));
    assert_eq!(refused(&w, "host-a", ME, &["--on", "host-b", "--as", "www-data", "--", "true"]).0, 122);
    assert_eq!(refused(&w, "host-a", ("reviewer", REVIEWER), &["--on", "host-b", "--", "true"]).0, 122);
    assert_eq!(refused(&w, "host-b", ME, &["--", "true"]).0, 122);
    // Nobody was asked, and the log does not look as if somebody was. After a denial both hosts have the id of the request.
    let logged = |host: &str, why: &str| {
        w.logged(host, why);
        let log = w.log(host);
        let line = log.lines().rfind(|l| l.contains(r#""audit":"refused""#) && l.contains(why)).unwrap();
        serde_json::from_str::<serde_json::Value>(line).unwrap()["detail"].take()
    };
    let detail = logged("host-a", "host-b: the policy does not allow it");
    assert!(detail["id"].is_null() && detail["forwarded_id"].is_string() && detail["on"] == "host-b", "{detail}");
    let asked = on_b(&w, &["--", "true"]);
    let id = asked.id.clone();
    w.deny(&id);
    assert_eq!(asked.end().code, 120);
    assert_eq!(logged("host-a", "host-b: denied")["id"], id.as_str());
    assert_eq!(logged("host-b", r#""why":"denied""#)["id"], id.as_str());
    // What the other host cannot run is said by it.
    let (code, text) = refused(&w, "host-a", ME, &["--on", "host-b", "--", "not-a-program"]);
    assert!(code == 122 && text.contains("host-b: program not found"), "{text}");
}

#[test]
fn a_locked_host_or_requester_is_refused_on_both_sides() {
    let w = world();
    let nedry = |host: &str, args: &[&str]| {
        let out = Command::new(binary("nedry")).args(args).arg("--config").arg(w.dir.join(host)).output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    for (host, lock) in [("host-b", "bot@host-a"), ("host-b", "bot"), ("host-a", "bot")] {
        nedry(host, &["lock", lock]);
        let (code, text) = refused(&w, "host-a", ME, &["--on", "host-b", "--", "true"]);
        assert!(code == 122 && text.contains("locked"), "{host} {lock}: {text}");
        nedry(host, &["unlock", lock]);
    }
    let asked = on_b(&w, &["--", "true"]);
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);

    // The name alone is good for a requester that only exists on other hosts.
    std::fs::write(w.dir.join("host-b/requesters.yaml"), "{}\n").unwrap();
    nedry("host-b", &["lock", "bot"]);
    assert!(refused(&w, "host-a", ME, &["--on", "host-b", "--", "true"]).1.contains("locked"));
}

#[test]
fn a_lock_where_it_was_asked_stops_what_waits_on_the_other_host() {
    let w = world();
    let nedry = |args: &[&str]| {
        assert!(Command::new(binary("nedry")).args(args).arg("--config").arg(w.dir.join("host-a")).status().unwrap().success());
    };
    let go = w.dir.join("go");
    let line = format!("while [ ! -e {} ]; do sleep 0.1; done; exit 4", go.display());
    let running = on_b(&w, &["--", "sh", "-c", &line]);
    w.approve(&running.id);
    w.reaches(&running.id, "running");
    let waiting = on_b(&w, &["--", "touch", w.dir.join("ran").to_str().unwrap()]);
    let signature = w.sign(&waiting.id);
    nedry(&["lock", "bot"]);
    w.reaches(&waiting.id, "cancelled");
    assert_eq!(w.answer(&waiting.id, &signature), 409);
    let end = waiting.end();
    assert!(end.code == 122 && end.stderr.contains("locked"), "{} {}", end.code, end.stderr);
    assert!(!w.dir.join("ran").exists());
    // What already ran goes on.
    std::fs::write(&go, "").unwrap();
    assert_eq!(running.end().code, 4);
}

#[test]
fn two_lists_of_requesters_refuse_other_hosts_too() {
    let w = world();
    let waiting = on_b(&w, &["--", "true"]);
    policy(&w, "host-b", &format!("requesters: {{}}\n{POLICY}{FROM_A}"));
    let (code, text) = refused(&w, "host-a", ME, &["--on", "host-b", "--", "true"]);
    assert!(code != 0 && text.contains("leave only one"), "{code} {text}");
    w.approve(&waiting.id);
    let end = waiting.end();
    assert!(end.code != 0 && end.stderr.contains("leave only one"), "{}", end.stderr);
}

#[test]
fn who_leaves_while_the_hub_starts_again_leaves_nothing_to_approve() {
    let mut w = world();
    let mut asked = on_b(&w, &["--", "touch", w.dir.join("ran").to_str().unwrap()]);
    w.stop_hub();
    asked.child.kill().unwrap();
    asked.child.wait().unwrap();
    w.start_hub();
    let start = Instant::now();
    // The hub starts without it, and hears from host B.
    let path = format!("/api/v1/requests/{}", asked.id);
    while !String::from_utf8_lossy(&w.call(None, "GET", &path, b"").1).contains("\"cancelled\"") {
        assert!(start.elapsed() < Duration::from_secs(60), "it can still be approved");
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(!w.dir.join("ran").exists());
}

#[test]
fn denying_and_ctrl_c_reach_the_other_side() {
    let w = world();
    let asked = on_b(&w, &["--", "true"]);
    w.deny(&asked.id);
    let end = asked.end();
    assert!(end.code == 120 && end.stderr.contains("host-b: denied"), "{}", end.stderr);

    let mut asked = on_b(&w, &["--", "touch", w.dir.join("ran").to_str().unwrap()]);
    let signature = w.sign(&asked.id);
    asked.child.kill().unwrap();
    asked.child.wait().unwrap();
    w.reaches(&asked.id, "cancelled");
    assert_eq!(w.answer(&asked.id, &signature), 409);
    assert!(!w.dir.join("ran").exists());
}

#[test]
fn a_signature_for_something_else_runs_nothing() {
    let w = world();
    let mark = w.dir.join("ran");
    let (one, two) = (on_b(&w, &["--", "true"]), on_b(&w, &["--", "touch", mark.to_str().unwrap()]));
    assert_eq!(w.answer(&two.id, &w.sign(&one.id)), 200);
    let end = two.end();
    assert!(end.code == 123 && !mark.exists(), "{}", end.stderr);
}

/// This is how a hub is updated: it goes away in the middle of the command that somebody approved on it.
#[test]
fn the_hub_can_start_again_while_the_command_runs() {
    let mut w = world();
    let go = w.dir.join("go");
    let line = format!("echo before; while [ ! -e {} ]; do sleep 0.1; done; echo after; exit 5", go.display());
    let asked = on_b(&w, &["--", "sh", "-c", &line]);
    w.approve(&asked.id);
    w.reaches(&asked.id, "running");
    // An update of host B waits for this before it restarts nedryd.
    let socket = w.dir.join("run-host-b/root.sock");
    let undelivered = || {
        let out = Command::new(binary("nedry")).args(["status", "--json"]).env("NEDRY_SOCKET", &socket).output().unwrap();
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()["undelivered"].as_u64().unwrap()
    };
    assert_eq!(undelivered(), 1);
    w.stop_hub();
    // It ends while there is no hub.
    std::fs::write(&go, "").unwrap();
    soon("it did not end", || w.log("host-b").contains("\"audit\":\"done\""));
    assert_eq!(undelivered(), 1);
    w.start_hub();
    let end = asked.end();
    assert_eq!((end.code, end.stdout.as_str()), (5, "before\nafter\n"), "{}", end.stderr);
    let start = Instant::now();
    while undelivered() != 0 {
        assert!(start.elapsed() < PATIENCE, "it was delivered, and is still counted");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_hub_can_start_again_while_somebody_decides() {
    let mut w = world();
    let asked = on_b(&w, &["--", "echo", "done"]);
    w.stop_hub();
    w.start_hub();
    w.published(&asked.id);
    w.approve(&asked.id);
    let end = asked.end();
    assert_eq!((end.code, end.stdout.as_str()), (0, "done\n"), "{}", end.stderr);
}

#[test]
fn a_host_that_starts_again_does_not_leave_the_other_waiting() {
    let mut w = World::with(Setup { list: true, ..Setup::default() });
    policy(&w, "host-b", &format!("{POLICY}{FROM_A}"));
    let asked = on_b(&w, &["--", "true"]);
    w.stop_host("host-b");
    w.start_host("host-b");
    let end = asked.end();
    assert!(end.code == 123 && end.stderr.contains("started again"), "{}", end.stderr);

    // And when it is the one that asked, the request leaves the phone.
    w.connected();
    let asked = on_b(&w, &["--", "true"]);
    w.stop_host("host-a");
    w.start_host("host-a");
    w.reaches(&asked.id, "cancelled");
}

#[test]
fn a_host_that_cannot_be_reached_is_said_at_once() {
    let mut w = world();
    let start = Instant::now();
    let (code, text) = refused(&w, "host-a", ME, &["--on", "host-c", "--", "true"]);
    assert!(code == 123 && text.contains("host-c is not connected"), "{text}");
    let (code, text) = refused(&w, "host-a", ME, &["--on", "host-a", "--", "true"]);
    assert!(code == 122 && text.contains("leave out --on"), "{text}");
    for bad in [&["--on", "../x", "--", "true"][..], &["--on", "host-b", "--dir", "here", "--", "true"]] {
        assert_eq!(refused(&w, "host-a", ME, bad).0, 122, "{bad:?}");
    }
    w.stop_host("host-b");
    assert_eq!(refused(&w, "host-a", ME, &["--on", "host-b", "--", "true"]).0, 123);
    assert!(start.elapsed() < PATIENCE);
}

#[test]
fn a_rule_can_keep_the_output_on_its_host() {
    let w = World::new();
    policy(&w, "host-b", &format!("{POLICY}{}", FROM_A.replace("can: any", "can: any, return_output: false")));
    let asked = on_b(&w, &["--", "sh", "-c", "echo hidden; exit 4"]);
    w.approve(&asked.id);
    let end = asked.end();
    assert_eq!((end.code, end.stdout.as_str()), (4, ""));
    assert!(end.stderr.contains("keeps the output there") && !end.stderr.contains("hidden"), "{}", end.stderr);
}

#[test]
fn a_lot_of_output_is_cut_and_the_exit_code_still_arrives() {
    let w = world();
    let asked = on_b(&w, &["--", "sh", "-c", "seq 1 400000; exit 6"]);
    w.approve(&asked.id);
    let end = asked.end();
    assert_eq!(end.code, 6);
    assert!(end.stdout.starts_with("1\n2\n3\n") && end.stdout.len() > 500_000 && end.stdout.len() < 1_100_000);
    assert!(end.stderr.contains("does not fit"), "{}", end.stderr);
}

#[test]
fn many_requests_at_once_do_not_mix() {
    let w = world();
    let all: Vec<_> = (0..8).map(|n| (n, on_b(&w, &["--", "echo", &format!("number {n}")]))).collect();
    for (_, asked) in all.iter().rev() {
        w.approve(&asked.id);
    }
    for (n, asked) in all {
        assert_eq!(asked.end().stdout, format!("number {n}\n"));
    }
}

/// `nedry status` of a `bot` of host B says nothing of the one of host A.
#[test]
fn each_one_sees_only_its_own_requests() {
    let w = world();
    let asked = on_b(&w, &["--", "true"]);
    let mut status = Command::new(binary("nedry"));
    status.args(["status", "--json"]).env("NEDRY_SOCKET", w.socket("host-b", "bot")).uid(BOT).gid(BOT);
    let shown: serde_json::Value = serde_json::from_slice(&status.output().unwrap().stdout).unwrap();
    assert_eq!(shown["waiting"], serde_json::json!([]));
    let mut root = Command::new(binary("nedry"));
    root.args(["status", "--json"]).env("NEDRY_SOCKET", w.dir.join("run-host-b/root.sock"));
    let shown: serde_json::Value = serde_json::from_slice(&root.output().unwrap().stdout).unwrap();
    assert_eq!(shown["waiting"][0]["requester"], "bot@host-a");
    w.deny(&asked.id);
}

/// A call as one of the hosts, with its token.
fn call(w: &World, host: &str, method: &str, path: &str, body: &impl serde::Serialize, says: Option<&str>) -> u16 {
    let mut client = w.client(Some(w.token(host)));
    client.says = Some((PROTOCOL_HEADER, says.unwrap_or("2 0 0.4.0").to_owned()));
    let mut conn = client.connect(Duration::from_secs(5)).unwrap();
    client.send(&mut conn, method, path, &serde_json::to_vec(body).unwrap(), 4 << 20).unwrap().status
}

fn far(id: &str, on: &str, who: &str) -> FarAsk {
    let ask = serde_json::from_str(r#"{"steps":[{"argv":["true"],"cwd":"/"}]}"#).unwrap();
    FarAsk { id: id.into(), on: on.into(), who: who.into(), ask }
}

#[test]
fn a_host_cannot_touch_what_is_between_others() {
    let mut w = world();
    // So that nothing attends it, and the calls of this test are the only ones.
    w.stop_host("host-a");
    let id = random_id().unwrap();
    assert_eq!(call(&w, "host-a", "POST", "/api/v1/asks", &far(&id, "host-b", "bot"), None), 200);
    assert_eq!(call(&w, "host-a", "POST", "/api/v1/asks", &far(&id, "host-b", "bot"), None), 200, "the same call again");
    assert_eq!(call(&w, "host-b", "POST", "/api/v1/asks", &far(&id, "host-a", "bot"), None), 409, "its id is taken");
    let at = |what: &str| format!("/api/v1/asks/{id}{what}");
    let done = |from: &str| FarEvents { from: from.into(), first: 0, events: vec![CliEvent::Done { exit: 0 }] };
    // Whoever asked cannot answer itself, and only it can read or close.
    assert_eq!(call(&w, "host-a", "GET", &at(""), &(), None), 404);
    assert_eq!(call(&w, "host-a", "POST", &at("/events"), &done("host-a"), None), 403);
    assert_eq!(call(&w, "host-b", "GET", &at("/events/0"), &(), None), 404);
    assert_eq!(call(&w, "host-b", "POST", &at("/close"), &(), None), 404);
    assert_eq!(call(&w, "host-b", "POST", &at("/events"), &done("host-c"), None), 403);
    for (method, path) in [("POST", "/api/v1/asks".into()), ("GET", at("")), ("GET", at("/events/0")), ("POST", at("/close"))] {
        let body = serde_json::to_vec(&far(&id, "host-b", "bot")).unwrap();
        assert_eq!(w.call(None, method, &path, &body).0, 401, "{method} {path}");
        assert_eq!(w.call(Some("wrong".into()), method, &path, &body).0, 401, "{method} {path}");
    }
    // A result for a request that nobody made: only between hosts that exist, and with an id that looks like one.
    let other = format!("/api/v1/asks/{}/events", random_id().unwrap());
    assert_eq!(call(&w, "host-b", "POST", &other, &done("host-z"), None), 400);
    assert_eq!(call(&w, "host-b", "POST", "/api/v1/asks/short/events", &done("host-a"), None), 400);
    for bad in [
        far("short", "host-b", "bot"),
        far(&random_id().unwrap(), "host-a", "bot"),
        far(&random_id().unwrap(), "host-b", "bot@x"),
    ] {
        assert_eq!(call(&w, "host-a", "POST", "/api/v1/asks", &bad, None), 400, "{bad:?}");
    }
    let mut twice = far(&random_id().unwrap(), "host-b", "bot");
    twice.ask.on = Some("host-c".into());
    assert_eq!(call(&w, "host-a", "POST", "/api/v1/asks", &twice, None), 400);
}

/// An older host would never answer.
#[test]
fn a_host_that_is_too_old_is_said() {
    let w = world();
    assert_eq!(call(&w, "host-b", "POST", "/api/v1/ping", &(), Some("1 0 0.3.1")), 200);
    let (code, text) = refused(&w, "host-a", ME, &["--on", "host-b", "--", "true"]);
    assert!(code == 123 && text.contains("too old"), "{text}");
    // It does not know the message, and skips it.
    #[derive(serde::Deserialize)]
    #[serde(tag = "answer", rename_all = "snake_case")]
    enum Old {
        Denied,
    }
    let line = serde_json::to_string(&HubMessage::Ask { id: "x".into() }).unwrap();
    assert!(
        serde_json::from_str::<Old>(&line).is_err() && matches!(serde_json::from_str(r#"{"answer":"denied"}"#), Ok(Old::Denied))
    );
}

/// What Nedry adds, without the person, compared with asking on the host itself.
#[test]
fn asking_from_another_host_is_fast() {
    let w = world();
    let mut best = Duration::MAX;
    for _ in 0..5 {
        let start = Instant::now();
        let asked = on_b(&w, &["--", "true"]);
        let until_the_link = start.elapsed();
        let signature = w.sign(&asked.id);
        let start = Instant::now();
        assert_eq!(w.answer(&asked.id, &signature), 200);
        assert_eq!(asked.end().code, 0);
        best = best.min(until_the_link + start.elapsed());
    }
    eprintln!("from one host for another: {best:?}");
    assert!(best < Duration::from_millis(250), "{best:?}");
}

/// The policy changes while somebody decides: the one in force when it is approved counts.
#[test]
fn output_that_is_closed_while_it_waits_does_not_leave() {
    let w = world();
    let asked = on_b(&w, &["--", "echo", "hidden"]);
    policy(&w, "host-b", &format!("{POLICY}{}", FROM_A.replace("can: any", "can: any, return_output: false")));
    w.approve(&asked.id);
    let end = asked.end();
    assert_eq!((end.code, end.stdout.as_str()), (0, ""), "{}", end.stderr);
}

/// Each letter arrives as one event, which weighs much more than the letter.
#[test]
fn output_in_many_short_pieces_does_not_lose_the_exit_code() {
    let w = world();
    let asked = on_b(&w, &["--", "dd", "if=/dev/zero", "bs=1", "count=150000", "status=none"]);
    w.approve(&asked.id);
    let end = asked.end();
    assert_eq!(end.code, 0, "{}", end.stderr);
    assert!(end.stdout.len() > 1000);
}

/// More than fit at once, one after another: what is over makes room at once, for this host and for the hub.
#[test]
fn finished_requests_make_room_for_the_next_ones() {
    let w = World::new();
    for n in 0..70 {
        let (code, text) = refused(&w, "host-a", ME, &["--on", "host-b", "--", "true"]);
        assert!(code == 122 && text.contains("the policy does not allow it"), "{n}: {text}");
    }
}

#[test]
fn neither_a_requester_nor_a_host_fills_the_hub() {
    let mut w = world();
    w.stop_host("host-a");
    let ask = |who: &str| call(&w, "host-a", "POST", "/api/v1/asks", &far(&random_id().unwrap(), "host-b", who), None);
    let taken = (0..30).filter(|_| ask("bot") == 200).count();
    assert_eq!(taken, 16);
    assert_eq!((0..30).filter(|_| ask("reviewer") == 200).count(), 8);
    // Results for requests that the hub does not know: they count for the host that says so.
    let known = |host: &str, from: &str| {
        let body = FarEvents { from: from.into(), first: 0, events: Vec::new() };
        call(&w, host, "POST", &format!("/api/v1/asks/{}/events", random_id().unwrap()), &body, None)
    };
    assert_eq!((0..50).filter(|_| known("host-a", "host-b") == 200).count(), 32);
    assert_eq!(known("host-a", "host-b"), 503);
    // And the other host still has its own room.
    assert_eq!(known("host-b", "host-a"), 200);
}
