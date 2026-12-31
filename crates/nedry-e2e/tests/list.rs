//! The live list and push: who may see them, and what leaves the hub.

mod common;

use std::os::unix::fs::MetadataExt;
use std::time::Duration;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use common::*;
use nedry_core::{ENROLL_CONTEXT, unb64};
use nedry_testkey::SoftKey;

fn world() -> World {
    World::with(Setup { list: true, ..Setup::default() })
}

fn subscribe(w: &World, origin: &str, endpoint: &str) -> u16 {
    push(w, "on", origin, endpoint)
}

fn push(w: &World, action: &str, origin: &str, endpoint: &str) -> u16 {
    push_with(w, action, origin, &serde_json::json!({ "endpoint": endpoint }))
}

fn push_with(w: &World, action: &str, origin: &str, body: &serde_json::Value) -> u16 {
    let client = w.client(None);
    let mut conn = client.connect(Duration::from_secs(5)).unwrap();
    let body = body.to_string();
    client
        .send_with(&mut conn, "POST", &format!("/api/v1/push/{action}"), &[("Origin", origin)], body.as_bytes(), 1 << 20)
        .unwrap()
        .status
}

fn home(w: &World) -> (u16, String) {
    let (status, body) = w.call(None, "GET", "/", b"");
    (status, String::from_utf8(body).unwrap())
}

#[test]
fn only_the_devices_of_the_configuration_see_the_list() {
    let w = world();
    let asked = w.ask("host-a", &["--", "echo", "SECRETCOMMAND"]);
    assert!(home(&w).1.contains("SECRETCOMMAND"));
    let endpoint = format!("https://localhost:{}/x", w.push.as_ref().unwrap().port);
    for device in [Some("another-id"), Some("phone-id2"), Some(""), None] {
        *w.device.lock().unwrap() = device;
        let (status, page) = home(&w);
        assert!(status == 403 && !page.contains("SECRETCOMMAND"), "{device:?}");
        assert_eq!(w.call(None, "GET", "/api/v1/list/stream", b"").0, 403);
        for action in ["on", "off", "test"] {
            assert_eq!(push(&w, action, ORIGIN, &endpoint), 403);
        }
        assert_eq!((w.call(None, "GET", "/settings", b"").0, w.call(None, "GET", "/api/v1/waiting", b"").0), (403, 403));
    }
    // The link to one request still works for everybody.
    assert_eq!(w.look(&asked.id).0, "pending");
    // Without an answer from the identity provider there is no access either.
    *w.device.lock().unwrap() = Some("phone-id");
    assert_eq!(home(&w).0, 200);
    std::fs::remove_file(w.dir.join("tailscaled.sock")).unwrap();
    assert_eq!(home(&w).0, 403);
    w.deny(&asked.id);
    asked.end();
}

#[test]
fn without_an_identity_provider_nobody_sees_the_list() {
    let w = World::new();
    assert_eq!(home(&w).0, 403);
    assert_eq!(w.call(None, "GET", "/api/v1/list/stream", b"").0, 403);
}

#[test]
fn push_says_nothing_and_goes_only_to_known_services() {
    let w = world();
    let push = w.push.as_ref().unwrap();
    let good = format!("https://localhost:{}/sub", push.port);
    assert_eq!(subscribe(&w, "https://evil.example", &good), 403);
    for bad in [
        "https://evil.example/x",
        "https://localhost.evil.example/x",
        "http://localhost/x",
        "https://localhost@evil.example/",
        "https://10.0.0.1/",
    ] {
        assert_eq!(subscribe(&w, ORIGIN, bad), 400, "{bad}");
    }
    assert_eq!(subscribe(&w, ORIGIN, &good), 200);
    let file = std::fs::metadata(w.dir.join("data/push-key.pk8")).unwrap();
    assert_eq!(file.mode() & 0o777, 0o600);

    let asked = w.ask("host-a", &["--reason", "SECRET", "--", "echo", "SECRET"]);
    let (head, body) = push.wait(1).remove(0);
    assert!(head.starts_with("POST /sub HTTP/1.1") && head.contains("Content-Length: 0\r\n") && body.is_null(), "{head}");
    assert!(!head.contains("SECRET") && !head.contains(&asked.id) && !head.contains("host-a") && !head.contains(NAME), "{head}");
    // The push service can check that it is always the same hub.
    let line = head.lines().find_map(|l| l.strip_prefix("Authorization: vapid t=")).unwrap();
    let (token, key) = line.split_once(", k=").unwrap();
    assert!(home(&w).1.contains(key));
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let check = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, unb64(key).unwrap());
    check.verify(signed.as_bytes(), &unb64(signature).unwrap()).unwrap();
    let claims: serde_json::Value = serde_json::from_slice(&unb64(signed.split_once('.').unwrap().1).unwrap()).unwrap();
    assert_eq!(claims["aud"], format!("https://localhost:{}", push.port));
    w.deny(&asked.id);
    asked.end();
    push.wait(2);

    // The person removed the page: the service says so, and the hub forgets the address.
    push.answers.lock().unwrap().push_back((410, String::new()));
    for calls in [3, 3] {
        let asked = w.ask("host-a", &["--", "true"]);
        push.wait(calls);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(push.calls.lock().unwrap().len(), calls);
        w.deny(&asked.id);
        asked.end();
    }
}

/// Safari on a phone cannot remove a notification in its first 30 seconds, and on a Mac it never can.
#[test]
fn a_push_to_remove_a_notification_waits_until_the_browser_can() {
    let w = world();
    let service = w.push.as_ref().unwrap();
    for closes in ["now", "later", "never"] {
        let body = serde_json::json!({ "endpoint": format!("https://localhost:{}/{closes}", service.port), "closes": closes });
        assert_eq!(push_with(&w, "on", ORIGIN, &body), 200);
    }
    let odd = serde_json::json!({ "endpoint": format!("https://localhost:{}/odd", service.port), "closes": "sometimes" });
    assert!((400..500).contains(&push_with(&w, "on", ORIGIN, &odd)));
    let sent = |count: usize| -> Vec<String> {
        let calls = service.wait(count);
        let mut to: Vec<String> = calls.iter().map(|(head, _)| head.split(' ').nth(1).unwrap().to_owned()).collect();
        to[..3].sort();
        to
    };
    let start = std::time::Instant::now();
    let asked = w.ask("host-a", &["--", "true"]);
    assert_eq!(sent(3), ["/later", "/never", "/now"], "a request is for everybody");
    w.deny(&asked.id);
    asked.end();
    assert_eq!(sent(4)[3..], ["/now"]);
    std::thread::sleep(Duration::from_secs(30).saturating_sub(start.elapsed()));
    assert_eq!(service.calls.lock().unwrap().len(), 4, "too early for an iPhone");
    assert_eq!(sent(5)[4..], ["/later"]);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(service.calls.lock().unwrap().len(), 5, "a Mac gets nothing, and the others only once");
}

/// The approved command may be the one that updates the hub.
#[test]
fn a_push_that_waits_for_an_iphone_survives_a_restart_of_the_hub() {
    let mut w = world();
    let port = w.push.as_ref().unwrap().port;
    let body = serde_json::json!({ "endpoint": format!("https://localhost:{port}/later"), "closes": "later" });
    assert_eq!(push_with(&w, "on", ORIGIN, &body), 200);
    let asked = w.ask("host-a", &["--", "true"]);
    w.push.as_ref().unwrap().wait(1);
    w.deny(&asked.id);
    asked.end();
    let kept = w.dir.join("data/push-late.json");
    let start = std::time::Instant::now();
    while !kept.exists() {
        assert!(start.elapsed() < PATIENCE, "it is not on the disk");
        std::thread::sleep(Duration::from_millis(20));
    }
    w.stop_hub();
    w.start_hub();
    std::thread::sleep(Duration::from_secs(33).saturating_sub(start.elapsed()));
    assert_eq!(w.push.as_ref().unwrap().calls.lock().unwrap().len(), 1, "too early for an iPhone");
    assert!(w.push.as_ref().unwrap().wait(2)[1].0.starts_with("POST /later "));
    std::thread::sleep(Duration::from_millis(300));
    assert!(!kept.exists(), "only once");
}

#[test]
fn a_policy_that_is_not_the_one_of_its_folder_is_told_once() {
    let mut w = world();
    let platform_port = w.push.as_ref().unwrap().port;
    assert_eq!(subscribe(&w, ORIGIN, &format!("https://localhost:{platform_port}/sub")), 200);
    for (host, after) in [("host-a", ", after_minutes: 0"), ("host-b", "")] {
        let folder = w.dir.join(format!("folder-{host}"));
        std::fs::create_dir(&folder).unwrap();
        for file in ["policy.yaml", "requesters.yaml"] {
            std::fs::copy(w.dir.join(host).join(file), folder.join(file)).unwrap();
        }
        let line = format!("policy_folder: {{path: {}{after}}}\n", folder.display());
        w.restart_with(host, "nedryd.yaml", |t| t + &line);
    }
    w.connected();
    let status = |host: &str| {
        let mut c = std::process::Command::new(binary("nedry"));
        let out = c.arg("status").env("NEDRY_SOCKET", w.dir.join(format!("run-{host}/root.sock"))).output().unwrap();
        // It is no failure: an update looks at this to know if Nedry works.
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let shown = |host: &str| {
        let page = String::from_utf8(w.call(None, "GET", "/settings", b"").1).unwrap();
        let row = page.split_once(&format!(r#"{{"name":"{host}","#)).unwrap().1;
        row.split_once(r#""differs":"#).unwrap().1.starts_with("true")
    };
    assert!(!status("host-a").contains("NOTE") && !shown("host-a"));

    for host in ["host-a", "host-b"] {
        std::fs::write(w.dir.join(format!("folder-{host}/policy.yaml")), "secret: 1\n").unwrap();
        assert!(status(host).contains("NOTE: policy.yaml is not the one of "), "{}", status(host));
    }
    soon("the hub does not know it", || shown("host-a"));
    let calls = w.push.as_ref().unwrap().wait(1);
    assert!(calls[0].0.starts_with("POST /sub ") && calls[0].0.contains("TTL: 86400\r\n"));
    let page = String::from_utf8(w.call(None, "GET", "/", b"").1).unwrap();
    assert_eq!(page.matches(r#""what":"policy-differs","name":"host-a""#).count(), 1);
    // The usual hour has not passed on the other one. What is not a policy may be any file, so it never leaves the host.
    let policy = || String::from_utf8(w.call(None, "GET", "/policy/host-a", b"").1).unwrap();
    assert!(!shown("host-b") && policy().contains(r#""differs":true,"folder":null"#), "{}", policy());
    let kept = std::fs::read_to_string(w.dir.join("data/policies.json")).unwrap();
    for (place, text) in [("the list", page), ("the policy", policy()), ("the disk of the hub", kept)] {
        let found = text.split_once("secret: 1").map(|(_, after)| after.chars().take(80).collect::<String>());
        assert_eq!(found, None, "{place}");
    }
    // A real one is shown.
    let other = POLICY.replace("bot-any", "bot-other");
    std::fs::write(w.dir.join("folder-host-a/policy.yaml"), &other).unwrap();
    soon("the phone cannot see it", || policy().contains(r#""folder":{"policy":"#) && policy().contains("bot-other"));

    // Something that is not a file does not stop the host. After the next heartbeats, it was told once.
    let file = w.dir.join("folder-host-a/policy.yaml");
    std::fs::remove_file(&file).unwrap();
    assert!(std::process::Command::new("mkfifo").arg(&file).status().unwrap().success());
    assert!(status("host-a").contains("NOTE: the policy cannot be compared with its folder"), "{}", status("host-a"));
    std::thread::sleep(Duration::from_secs(11));
    assert_eq!(w.push.as_ref().unwrap().calls.lock().unwrap().len(), 1);
    std::fs::remove_file(&file).unwrap();
    std::fs::copy(w.dir.join("host-a/policy.yaml"), &file).unwrap();
    soon("the hub still says it", || !shown("host-a"));
    assert!(policy().contains(r#""differs":false,"folder":null"#) && !policy().contains("bot-other"));
    assert!(!status("host-a").contains("NOTE"));

    // A host that starts again goes on saying it, and it is not news.
    std::fs::write(&file, &other).unwrap();
    soon("the hub does not know it", || shown("host-a"));
    let calls = w.push.as_ref().unwrap().wait(2).len();
    w.stop_host("host-a");
    w.start_host("host-a");
    w.connected();
    std::thread::sleep(Duration::from_secs(6));
    assert!(String::from_utf8(w.call(None, "GET", "/policy/host-a", b"").1).unwrap().contains(r#""differs":true"#));
    assert_eq!(w.push.as_ref().unwrap().calls.lock().unwrap().len(), calls);

    // The other one has been different for two hours, and its nedryd started now.
    w.stop_host("host-b");
    let mark = std::fs::File::options().write(true).open(w.dir.join("run-host-b/policy-differs")).unwrap();
    mark.set_modified(std::time::SystemTime::now() - Duration::from_secs(7200)).unwrap();
    w.start_host("host-b");
    w.connected();
    let page = || String::from_utf8(w.call(None, "GET", "/policy/host-b", b"").1).unwrap();
    soon("it forgot since when", || page().contains(r#""differs":true"#));
    // When they are the same again, the next time counts from zero.
    std::fs::copy(w.dir.join("host-b/policy.yaml"), w.dir.join("folder-host-b/policy.yaml")).unwrap();
    soon("the mark is still there", || !w.dir.join("run-host-b/policy-differs").exists());
}

#[test]
fn a_push_tells_that_somebody_came_in_and_is_kept_longer() {
    let w = world();
    let platform = w.push.as_ref().unwrap();
    assert_eq!(subscribe(&w, ORIGIN, &format!("https://localhost:{}/sub", platform.port)), 200);
    let bad = SoftKey::new().prove(ENROLL_CONTEXT, NAME.as_bytes(), "https://evil.example", NAME);
    assert_eq!(w.post(ORIGIN, "/api/v1/passkeys", &bad), 400);
    assert_eq!(w.register(&w.key), 200);
    let (head, body) = platform.wait(1).remove(0);
    assert!(head.contains("TTL: 86400\r\n") && head.contains("Content-Length: 0\r\n") && body.is_null(), "{head}");
    let news = || w.call(None, "GET", "/api/v1/news", b"");
    let (status, text) = news();
    assert!(status == 200 && String::from_utf8(text).unwrap().contains(r#""what":"passkey-created","name":"my-phone""#));
    let asked = w.ask("host-a", &["--", "true"]);
    assert!(platform.wait(2).remove(1).0.contains("TTL: 300\r\n"));
    w.deny(&asked.id);
    asked.end();
    platform.wait(3);
    // A host that shows its QR code rings too, and the secret of the link is nowhere in the hub.
    std::fs::write(w.dir.join("host-a/approvers.yaml"), "{}\n").unwrap();
    let terminal = Terminal::add(&w, "host-a");
    assert!(platform.wait(4).remove(3).0.contains("TTL: 900\r\n"));
    let joining = || w.call(None, "GET", "/api/v1/joining", b"");
    let text = String::from_utf8(joining().1).unwrap();
    assert!(text.contains(r#""host":"host-a""#) && !text.contains(&terminal.secret), "{text}");
    assert_eq!(w.pair(&terminal.secret, &w.key), 200);
    assert_eq!(joining().1, b"[]");
    assert!(terminal.end().0);
    *w.device.lock().unwrap() = Some("another-id");
    assert_eq!((news().0, joining().0), (403, 403));
}

/// The other devices remove the notification of a request that does not wait any more.
#[test]
fn a_push_tells_that_a_request_does_not_wait_any_more() {
    let w = world();
    let platform = w.push.as_ref().unwrap();
    let address = |device: &str| format!("https://localhost:{}/{device}", platform.port);
    assert_eq!((subscribe(&w, ORIGIN, &address("phone")), subscribe(&w, ORIGIN, &address("tablet"))), (200, 200));
    let mut before = 0;
    let mut next = |count: usize| {
        let calls = platform.wait(before + count);
        // And no more than those.
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(platform.calls.lock().unwrap().len(), before + count);
        let heads: Vec<String> = calls
            .into_iter()
            .skip(before)
            .map(|(head, body)| {
                assert!(head.contains("Content-Length: 0\r\n") && body.is_null(), "{head}");
                head
            })
            .collect();
        before += count;
        heads
    };
    let waiting = || String::from_utf8(w.call(None, "GET", "/api/v1/waiting", b"").1).unwrap();

    let asked = w.ask("host-a", &["--", "true"]);
    assert!(next(2).iter().all(|h| h.contains("TTL: 300\r\n") && h.contains("Urgency: high\r\n")));
    assert_eq!(waiting(), format!(r#"[{{"id":"{}","host":"host-a"}}]"#, asked.id));
    // The page that answers says its address, and only the other device gets the push.
    let deny = |id: &str, from: &str| {
        let client = w.client(None);
        let mut conn = client.connect(Duration::from_secs(5)).unwrap();
        let path = format!("/api/v1/requests/{id}/deny");
        client.send_with(&mut conn, "POST", &path, &[("Nedry-Push", from)], b"", 1 << 20).unwrap().status
    };
    assert_eq!(deny(&asked.id, &address("phone")), 200);
    asked.end();
    let heads = next(1);
    assert!(
        heads[0].starts_with("POST /tablet ") && heads[0].contains("TTL: 86400\r\n") && heads[0].contains("Urgency: normal\r\n")
    );
    assert_eq!(waiting(), "[]");

    // An address that nobody turned on changes nothing: it is told to all, and nothing is sent there.
    let asked = w.ask("host-a", &["--", "true"]);
    next(2);
    assert_eq!(deny(&asked.id, &address("stranger")), 200);
    asked.end();
    assert!(next(2).iter().all(|h| !h.contains("stranger")));

    // An approval is told once, not again when the command starts and ends.
    let asked = w.ask("host-a", &["--", "true"]);
    next(2);
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
    next(2);

    // The program that asked leaves.
    let mut asked = w.ask("host-a", &["--", "true"]);
    next(2);
    asked.child.kill().unwrap();
    asked.child.wait().unwrap();
    next(2);
    assert_eq!(waiting(), "[]");
}

#[test]
fn subscriptions_and_the_key_survive_a_restart() {
    let mut w = world();
    let port = w.push.as_ref().unwrap().port;
    assert_eq!(subscribe(&w, ORIGIN, &format!("https://localhost:{port}/sub")), 200);
    let key = |page: String| page.split_once("\"push_key\":\"").unwrap().1[..87].to_owned();
    let before = key(home(&w).1);
    w.stop_hub();
    w.start_hub();
    assert_eq!(key(home(&w).1), before);
    w.has_stream("host-a");
    let asked = w.ask("host-a", &["--", "true"]);
    w.push.as_ref().unwrap().wait(1);
    w.deny(&asked.id);
    asked.end();
}

#[test]
fn a_test_only_goes_to_an_address_that_is_on() {
    let w = world();
    let platform = w.push.as_ref().unwrap();
    let endpoint = format!("https://localhost:{}/sub", platform.port);
    assert_eq!(push(&w, "test", ORIGIN, &endpoint), 404);
    assert_eq!(subscribe(&w, ORIGIN, &endpoint), 200);
    assert_eq!(push(&w, "test", "https://evil.example", &endpoint), 403);
    assert_eq!(push(&w, "test", ORIGIN, &endpoint), 200);
    platform.wait(1);
    assert_eq!(push(&w, "off", "https://evil.example", &endpoint), 403);
    assert_eq!(push(&w, "off", ORIGIN, &endpoint), 200);
    assert_eq!(push(&w, "test", ORIGIN, &endpoint), 404);
    assert_eq!(platform.calls.lock().unwrap().len(), 1);
}

#[test]
fn the_certificate_comes_from_tailscale_and_is_renewed() {
    let mut w = world();
    let pair = w.dir.join("tailscale.pem");
    let old = w.client(None);
    let connects = |c: &nedry_http::Client| {
        c.connect(Duration::from_secs(3)).and_then(|mut io| c.send(&mut io, "GET", "/manifest.webmanifest", b"", 10_000)).is_ok()
    };
    assert!(connects(&old));

    // The hub starts before its node has joined: it waits, and does not exit.
    w.stop_hub();
    let first = std::fs::read(&pair).unwrap();
    std::fs::remove_file(&pair).unwrap();
    let late = std::thread::spawn({
        let pair = pair.clone();
        move || {
            std::thread::sleep(Duration::from_millis(1200));
            std::fs::write(pair, first).unwrap();
        }
    });
    let start = std::time::Instant::now();
    w.start_hub();
    late.join().unwrap();
    assert!(start.elapsed() > Duration::from_millis(1200) && connects(&old));

    let new = rcgen::generate_simple_self_signed(vec![NAME.into()]).unwrap();
    std::fs::write(&pair, new.signing_key.serialize_pem() + &new.cert.pem()).unwrap();
    std::fs::write(w.dir.join("cert.pem"), new.cert.pem()).unwrap();
    let start = std::time::Instant::now();
    while !connects(&w.client(None)) {
        assert!(start.elapsed() < PATIENCE, "the new certificate is not in use");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!connects(&old));
}

/// An answer that was lost with the hub: the host publishes the request again, and says again which passkeys may answer.
#[test]
fn a_request_from_the_disk_waits_again_with_its_passkeys() {
    let mut w = world();
    let asked = w.ask("host-a", &["--", "echo", "still here"]);
    let view = |w: &World| -> serde_json::Value {
        serde_json::from_slice(&w.call(None, "GET", &format!("/api/v1/requests/{}", asked.id), b"").1).unwrap_or_default()
    };
    let before = view(&w);
    assert!(!before["credentials"].as_array().unwrap().is_empty());
    w.stop_hub();
    let kept = serde_json::json!({
        "host": "host-a", "expires_at": 0, "request": before["request"], "status": { "phase": "answered", "exit": null },
        "summary": { "host": "host-a", "requester": "bot", "run_as": "root", "code": "", "command": [], "more_steps": 0,
            "reason": "", "expires_at": 0, "created_at": 0, "policy": false },
    });
    let folder = w.dir.join("data/requests");
    std::fs::write(folder.join(format!("{}.json", asked.id)), kept.to_string()).unwrap();
    w.start_hub();
    let deadline = std::time::Instant::now() + PATIENCE;
    while view(&w)["phase"] != "pending" {
        assert!(std::time::Instant::now() < deadline, "{}", view(&w));
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(view(&w)["credentials"], before["credentials"]);
    w.approve(&asked.id);
    assert_eq!(asked.end().stdout, "still here\n");
}

/// As when the command is the one that updates the hub.
#[test]
fn a_command_that_ends_without_the_hub_is_not_running_for_ever() {
    let mut w = world();
    let go = w.dir.join("go");
    let asked = w.ask("host-a", &["--", "sh", "-c", &format!("while [ ! -e {} ]; do sleep 0.1; done", go.display())]);
    let phase = |w: &World| -> String {
        let (_, body) = w.call(None, "GET", &format!("/api/v1/requests/{}", asked.id), b"");
        serde_json::from_slice::<serde_json::Value>(&body).map_or(String::new(), |v| v["phase"].as_str().unwrap_or("").into())
    };
    let until = |w: &World, wanted: &str| {
        let deadline = std::time::Instant::now() + PATIENCE;
        while phase(w) != wanted {
            assert!(std::time::Instant::now() < deadline, "{} and not {wanted}", phase(w));
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    w.approve(&asked.id);
    until(&w, "running");
    w.stop_hub();
    std::fs::write(&go, "").unwrap();
    soon("it did not end", || w.log("host-a").contains("\"audit\":\"done\""));
    w.start_hub();
    until(&w, "succeeded");
    assert_eq!(asked.end().code, 0);
}
