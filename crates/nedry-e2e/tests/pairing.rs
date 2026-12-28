//! One passkey for every host, and hosts that the admin adds from the phone.

mod common;

use std::time::Duration;

use common::*;
use nedry_core::{ENROLL_CONTEXT, NewPasskey, Paired, Pairing, b64, hex, sha256, unb64};
use nedry_testkey::SoftKey;

fn world() -> World {
    let w = World::with(Setup { list: true, ..Setup::default() });
    for host in ["host-a", "host-b"] {
        std::fs::write(w.dir.join(host).join("approvers.yaml"), "{}\n").unwrap();
    }
    w
}

fn pinned(w: &World, host: &str) -> String {
    std::fs::read_to_string(w.dir.join(host).join("approvers.yaml")).unwrap()
}

fn runs(w: &World, host: &str) -> bool {
    let asked = w.ask(host, &["--", "true"]);
    w.approve(&asked.id);
    asked.end().code == 0
}

#[test]
fn one_passkey_is_added_to_each_host_with_one_yes() {
    let mut w = world();
    assert_eq!(w.register(&w.key), 200);
    for host in ["host-a", "host-b"] {
        let terminal = Terminal::add(&w, host);
        assert_eq!(w.pair(&terminal.secret, &w.key), 200);
        assert_eq!(w.pair(&terminal.secret, &w.key), 404, "the link works once");
        let (good, text) = terminal.end();
        assert!(good && text.contains("my-phone"), "{text}");
        assert!(runs(&w, host));
    }
    // Again: it says so and changes nothing.
    let before = pinned(&w, "host-a");
    let terminal = Terminal::add(&w, "host-a");
    assert_eq!(w.pair(&terminal.secret, &w.key), 200);
    assert!(terminal.end().1.contains("already"));
    assert_eq!(pinned(&w, "host-a"), before);

    // Another person, or another device, after the hub starts again.
    w.stop_hub();
    w.start_hub();
    let other = SoftKey::new();
    assert_eq!(w.register(&other), 200);
    let terminal = Terminal::add(&w, "host-a");
    assert_eq!(w.pair(&terminal.secret, &other), 200);
    assert!(terminal.end().1.contains("my-phone-2"));
}

#[test]
fn a_new_host_gets_into_the_hub_with_the_same_yes() {
    let mut w = world();
    assert!(
        std::process::Command::new("cp").arg("-a").args([w.dir.join("host-a"), w.dir.join("host-c")]).status().unwrap().success()
    );
    let etc = w.dir.join("host-c");
    std::fs::remove_file(etc.join("hub-token")).unwrap();
    let text = std::fs::read_to_string(etc.join("nedryd.yaml")).unwrap().replace("host-a", "host-c");
    std::fs::write(etc.join("nedryd.yaml"), text).unwrap();
    w.start_host("host-c");
    assert_eq!(w.register(&w.key), 200);

    let ping = |w: &World| w.call(Some(w.token("host-c")), "POST", "/api/v1/ping", b"").0;
    let terminal = Terminal::add(&w, "host-c");
    assert_eq!(ping(&w), 401, "showing the link is not enough");
    assert_eq!(w.pair(&terminal.secret, &w.key), 200);
    assert!(terminal.end().0);
    assert_eq!(ping(&w), 200);
    std::thread::sleep(Duration::from_millis(2500)); // The daemon asks again every two seconds.
    assert!(runs(&w, "host-c"));

    // Only from its own device, like any other.
    *w.device.lock().unwrap() = Some("another-id");
    assert_eq!(ping(&w), 401);
    *w.device.lock().unwrap() = Some("phone-id");

    // Somebody else with the name of a host that is in.
    std::fs::remove_file(etc.join("hub-token")).unwrap();
    let terminal = Terminal::add(&w, "host-c");
    assert_eq!(w.pair(&terminal.secret, &w.key), 409);
    drop(terminal);
}

#[test]
fn the_history_says_who_came_in_and_from_where() {
    let mut w = world();
    let page = |w: &World, path: &str| String::from_utf8(w.call(None, "GET", path, b"").1).unwrap();
    assert_eq!(w.register(&w.key), 200);
    let terminal = Terminal::add(&w, "host-a");
    assert_eq!(w.pair(&terminal.secret, &SoftKey::new()), 403);
    assert!(!page(&w, "/").contains(r#""what":"host-trusts""#), "one that was refused is not there");
    assert_eq!(w.pair(&terminal.secret, &w.key), 200);
    assert!(terminal.end().0);
    assert_eq!(w.post(ORIGIN, "/api/v1/passkeys/remove", &serde_json::json!({ "id": w.key.id })), 200);
    let whole = |w: &World| {
        let text = page(w, "/");
        let at = |what: &str| text.find(&format!(r#""what":"{what}""#)).unwrap_or_else(|| panic!("{what}: {text}"));
        assert!(at("passkey-removed") < at("host-trusts") && at("host-trusts") < at("passkey-created"), "newest first");
        assert!(text.contains(r#""what":"host-trusts","name":"host-a","from":"my-phone""#), "{text}");
    };
    whole(&w);
    assert!(page(&w, "/settings").contains(r#"{"name":"host-a","connected":true}"#));
    w.stop_host("host-b");
    // It survives a restart, and a broken file does not stop the hub.
    w.stop_hub();
    w.start_hub();
    whole(&w);
    w.stop_hub();
    std::fs::write(w.dir.join("data/history.json"), "{").unwrap();
    w.start_hub();
    assert!(!page(&w, "/").contains(r#""what":"host-trusts""#));
    *w.device.lock().unwrap() = Some("another-id");
    assert!(!page(&w, "/settings").contains(r#""name":"host-a""#));
}

#[test]
fn only_a_registered_passkey_on_an_allowed_device_adds_a_host() {
    let w = world();
    let (key, other) = (&w.key, SoftKey::new());
    let terminal = Terminal::add(&w, "host-a");
    assert_eq!(w.pair(&terminal.secret, key), 403, "it was not created on the hub");
    assert_eq!(w.register(key), 200);
    assert_eq!(w.pair(&terminal.secret, &other), 403);
    for device in [Some("another-id"), None] {
        *w.device.lock().unwrap() = device;
        assert_eq!(w.pair(&terminal.secret, key), 403);
        assert_eq!(w.register(&other), 403);
        assert_eq!((w.call(None, "GET", "/pair", b"").0, w.call(None, "GET", "/passkey", b"").0), (403, 403));
    }
    *w.device.lock().unwrap() = Some("phone-id");
    let secret = &terminal.secret;
    assert_eq!(w.pair_with(secret, key, |p| p.host = "host-b".into(), |_| ()), 403);
    assert_eq!(w.pair_with(secret, key, |p| p.approver = "guest".into(), |_| ()), 403);
    assert_eq!(w.pair_with(secret, key, |_| (), |p| p.passkey.mldsa65 = b64(&other.mldsa65_public())), 403);
    assert_eq!(w.pair_with(secret, key, |_| (), |p| p.passkey.es256 = b64(&other.es256_public())), 403);
    // The id of a registered passkey with other keys, which sign well.
    let mut fake = SoftKey::new();
    fake.id = key.id.clone();
    assert_eq!(w.pair(secret, &fake), 403);
    // Another web page, open on the phone, that sends a good answer.
    let path = format!("/api/v1/pairings/{}", Pairing::id_of(&unb64(secret).unwrap()));
    let mut good = None;
    let spoil = |p: &mut Paired| {
        good = Some(p.clone());
        p.passkey.es256.clear();
    };
    assert_eq!(w.pair_with(secret, key, |_| (), spoil), 403);
    assert_eq!(w.post("https://evil.example", &path, &good), 403);
    // The other host cannot read the answer.
    let answer = format!("{path}/answer");
    assert_eq!(w.call(Some(w.token("host-a")), "GET", &answer, b"").0, 202);
    assert_eq!(w.call(Some(w.token("host-b")), "GET", &answer, b"").0, 404);
    assert_eq!(pinned(&w, "host-a"), "{}\n");
    assert_eq!(w.pair(secret, key), 200);
    assert!(terminal.end().0);
}

#[test]
fn the_hub_only_keeps_passkeys_that_work() {
    let w = world();
    let (key, other) = (SoftKey::new(), SoftKey::new());
    let good = key.enroll(NAME.as_bytes(), ORIGIN, NAME);
    let add = |origin: &str, passkey: &NewPasskey| w.post(origin, "/api/v1/passkeys", passkey);
    assert_eq!(add("https://evil.example", &good), 403);
    assert_eq!(add(ORIGIN, &key.enroll(b"another.example", ORIGIN, NAME)), 400);
    assert_eq!(add(ORIGIN, &key.enroll(NAME.as_bytes(), "https://evil.example", NAME)), 400);
    assert_eq!(add(ORIGIN, &NewPasskey { mldsa65: b64(&other.mldsa65_public()), ..good.clone() }), 400);
    assert_eq!(add(ORIGIN, &key.prove(nedry_core::PAIR_CONTEXT, NAME.as_bytes(), ORIGIN, NAME)), 400);
    assert_eq!((add(ORIGIN, &good), add(ORIGIN, &good)), (200, 409));
    let remove = |origin: &str, id: &str| w.post(origin, "/api/v1/passkeys/remove", &serde_json::json!({ "id": id }));
    assert_eq!((remove("https://evil.example", &key.id), remove(ORIGIN, "nothing")), (403, 404));
    assert_eq!((remove(ORIGIN, &key.id), remove(ORIGIN, &key.id)), (200, 404));
    let all = (0..21).map(|_| w.register(&SoftKey::new())).collect::<Vec<_>>();
    assert_eq!((all[19], all[20]), (200, 409));
}

/// A hub that was taken over puts its own keys in the place of the ones of the phone.
#[test]
fn a_host_does_not_believe_the_hub_about_the_passkey() {
    let w = world();
    let hub = Platform::new();
    let (etc, origin) = (w.dir.join("host-a"), format!("https://localhost:{}", hub.port));
    std::fs::write(w.dir.join("evil.pem"), &hub.ca).unwrap();
    let text = std::fs::read_to_string(etc.join("nedryd.yaml")).unwrap();
    let mut text: String =
        text.lines().filter(|l| !l.starts_with("hub_") && !l.starts_with("origin")).map(|l| format!("{l}\n")).collect();
    text += &format!("hub_name: localhost\nhub_address: localhost:{}\norigin: {origin}\n", hub.port);
    text += &format!("hub_ca: {}/evil.pem\n", w.dir.display());
    std::fs::write(etc.join("nedryd.yaml"), text).unwrap();

    let (good, evil) = (SoftKey::new(), SoftKey::new());
    let token = hex(&sha256(&[w.token("host-a").as_bytes()]));
    type Spoil<'a> = &'a dyn Fn(&[u8], &Pairing, &mut Paired);
    let guess = |key: &SoftKey, p: &Pairing| answer_pairing(key, b"a guess", p, "localhost", &origin, &token);
    let cases: [(&str, &str, Spoil); 5] = [
        ("its own passkey", "ALERT", &|_, p, sent| *sent = guess(&evil, p)),
        ("its own post-quantum key", "ALERT", &|_, _, sent| sent.passkey.mldsa65 = b64(&evil.mldsa65_public())),
        ("no proof", "ALERT", &|_, _, sent| sent.mac.clear()),
        ("signed for another host", "did not verify", &|secret, p, sent| {
            let p = Pairing { host: "host-b".into(), ..p.clone() };
            *sent = answer_pairing(&good, secret, &p, "localhost", &origin, &token);
        }),
        ("signed for something else", "did not verify", &|secret, _, sent| {
            sent.passkey = good.prove(ENROLL_CONTEXT, b"localhost", "https://localhost", "localhost");
            sent.mac = Paired::mac_of(secret, &sent.passkey);
        }),
    ];
    let answer = |spoil: Spoil| {
        hub.answers.lock().unwrap().push_back((202, String::new()));
        let terminal = Terminal::add(&w, "host-a");
        let secret = unb64(&terminal.secret).unwrap();
        let pairing = Pairing { id: Pairing::id_of(&secret), host: "host-a".into(), approver: "admin".into() };
        let mut sent = answer_pairing(&good, &secret, &pairing, "localhost", &origin, &token);
        spoil(&secret, &pairing, &mut sent);
        hub.answers.lock().unwrap().push_back((200, serde_json::to_string(&sent).unwrap()));
        terminal.end()
    };
    for (name, why, spoil) in cases {
        let (added, text) = answer(spoil);
        assert!(!added && text.contains(why), "{name}: {text}");
        assert_eq!(pinned(&w, "host-a"), "{}\n", "{name}");
    }
    // What the hub got never had the secret.
    let calls = format!("{:?}", hub.calls.lock().unwrap());
    let (added, text) = answer(&|secret, _, sent| {
        assert!(!calls.contains(&b64(secret)));
        sent.device = "evil\n\u{1b}[2Jadmin: []".into();
    });
    assert!(added && !text.contains('\u{1b}'), "{text}");
    assert_eq!(pinned(&w, "host-a").matches("admin:").count(), 1);
}

fn screen(w: &World, path: &str) -> String {
    String::from_utf8(w.call(None, "GET", path, b"").1).unwrap()
}

/// The terminal was closed, and the page is still open on the phone. Nothing may look added.
#[test]
fn nothing_is_added_if_nobody_waits_at_the_terminal() {
    let w = world();
    assert_eq!(w.register(&w.key), 200);
    let terminal = Terminal::add(&w, "host-a");
    let secret = terminal.secret.clone();
    drop(terminal);
    assert_eq!(w.pair(&secret, &w.key), 504, "the hub cannot say yes for the host");
    assert_eq!(w.pair(&secret, &w.key), 404);
    assert_eq!(pinned(&w, "host-a"), "{}\n");
    assert!(!screen(&w, "/").contains(r#""what":"host-trusts""#));
    assert_eq!(screen(&w, "/api/v1/joining"), "[]");
    // Another try works.
    let terminal = Terminal::add(&w, "host-a");
    assert_eq!(w.pair(&terminal.secret, &w.key), 200);
    assert!(terminal.end().0 && runs(&w, "host-a"));
}

#[test]
fn a_qr_code_survives_a_restart_of_the_hub() {
    let mut w = world();
    assert_eq!(w.register(&w.key), 200);
    // So fast that the terminal does not notice, and slow enough to see that there is no hub.
    for (host, pause) in [("host-a", 0), ("host-b", 2500)] {
        let terminal = Terminal::add(&w, host);
        w.stop_hub();
        std::thread::sleep(Duration::from_millis(pause));
        w.start_hub();
        let start = std::time::Instant::now();
        while !screen(&w, "/api/v1/joining").contains(host) {
            assert!(start.elapsed() < Duration::from_secs(8), "the terminal did not come back");
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(w.pair(&terminal.secret, &w.key), 200);
        let (good, text) = terminal.end();
        assert!(good && text.contains("The hub is back"), "{text}");
        assert!(runs(&w, host));
    }
}

#[test]
fn a_newer_code_of_the_same_host_ends_the_old_one() {
    let w = world();
    assert_eq!(w.register(&w.key), 200);
    let old = Terminal::add(&w, "host-a");
    let old_secret = old.secret.clone();
    let new = Terminal::add(&w, "host-a");
    let (good, text) = old.end();
    assert!(!good && text.contains("took its place"), "{text}");
    assert_eq!(w.pair(&old_secret, &w.key), 404);
    assert_eq!(w.pair(&new.secret, &w.key), 200);
    assert!(new.end().0 && runs(&w, "host-a"));
}

/// What a camera reads from the terminal, and not only that there is something that looks like a QR code.
#[test]
fn the_qr_code_on_the_terminal_is_the_link() {
    let w = world();
    let terminal = Terminal::add(&w, "host-a");
    let rows: Vec<Vec<char>> = terminal
        .screen
        .lines()
        .filter_map(|l| l.strip_prefix("\x1b[38;5;16;48;5;231m")?.strip_suffix("\x1b[0m"))
        .map(|l| l.chars().collect())
        .collect();
    // Each character is two modules, one over the other, and each module is 8 x 8 points here.
    let dark = |x: usize, y: usize| match rows[y / 2][x] {
        '█' => true,
        '▀' => y.is_multiple_of(2),
        '▄' => !y.is_multiple_of(2),
        _ => false,
    };
    let mut image =
        rqrr::PreparedImage::prepare_from_greyscale(
            rows[0].len() * 8,
            rows.len() * 16,
            |x, y| {
                if dark(x / 8, y / 8) { 0 } else { 255 }
            },
        );
    let grids = image.detect_grids();
    assert_eq!(grids.len(), 1);
    assert_eq!(grids[0].decode().unwrap().1, format!("{ORIGIN}/pair#{}", terminal.secret));
}
