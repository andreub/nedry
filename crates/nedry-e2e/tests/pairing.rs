//! One passkey for every host, and hosts that the admin adds from the phone.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::time::Duration;

use common::*;
use nedry_core::{ENROLL_CONTEXT, NewPasskey, Paired, Pairing, b64, hex, sha256, unb64};
use nedry_testkey::{Forge, SoftKey};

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
    let terminal = Terminal::another(&w, "host-a");
    assert_eq!(w.pair(&terminal.secret, &w.key), 208);
    assert!(terminal.end().1.contains("already"));
    assert_eq!(pinned(&w, "host-a"), before);

    // Another person, or another device, after the hub starts again.
    w.stop_hub();
    w.start_hub();
    let other = SoftKey::new();
    assert_eq!(w.register(&other), 200);
    let terminal = Terminal::another(&w, "host-a");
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
    w.has_stream("host-c");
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
    let second = SoftKey::new();
    assert_eq!((w.register(&second), w.endorse(&second, &w.key)), (200, (200, vec!["host-a".to_owned()])));
    assert_eq!(w.forget(&w.key.id, &w.key), 200);
    let whole = |w: &World| {
        let text = page(w, "/");
        let at = |what: &str| text.find(&format!(r#""what":"{what}""#)).unwrap_or_else(|| panic!("{what}: {text}"));
        assert!(at("passkey-removed") < at("host-trusts") && at("host-trusts") < at("passkey-created"), "newest first");
        assert!(text.contains(r#""what":"host-trusts","name":"host-a","from":"my-phone""#), "{text}");
    };
    whole(&w);
    assert!(page(&w, "/settings").contains(r#"{"name":"host-a","connected":true,"passkeys":["#));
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
    assert_eq!((w.forget_as(&key.id, &key, 0, "https://evil.example"), w.forget("nothing", &key)), (403, 404));
    assert_eq!((w.forget(&key.id, &key), w.forget(&key.id, &key)), (200, 404));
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
    let secrets = std::cell::RefCell::new(Vec::new());
    let answer = |spoil: Spoil| {
        hub.answers.lock().unwrap().push_back((202, String::new()));
        let terminal = Terminal::add(&w, "host-a");
        secrets.borrow_mut().push(terminal.secret.clone());
        let secret = unb64(&terminal.secret).unwrap();
        let pairing = Pairing { id: Pairing::id_of(&secret), host: "host-a".into(), approver: "admin".into(), page: false };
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
    let (added, text) = answer(&|_, _, sent| {
        sent.device = "evil\n\u{1b}[2Jadmin: []".into();
    });
    assert!(added && !text.contains('\u{1b}'), "{text}");
    assert_eq!(pinned(&w, "host-a").matches("admin:").count(), 1);
    // The hub got the id of each link, and never its secret.
    let calls = format!("{:?}", hub.calls.lock().unwrap());
    for secret in secrets.borrow().iter() {
        assert!(calls.contains(&Pairing::id_of(&unb64(secret).unwrap())) && !calls.contains(secret.as_str()), "{calls}");
    }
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
            assert!(start.elapsed() < PATIENCE, "the terminal did not come back");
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

/// The same host again: the terminal says no, without a code. Nothing is told as if it had changed.
#[test]
fn a_host_is_added_only_once() {
    let w = world();
    let add = |options: &[&str]| {
        let etc = w.dir.join("host-a");
        let mut command = std::process::Command::new(binary("nedry"));
        command.args(["approver", "add", "admin", "--config", etc.to_str().unwrap()]).args(options).output().unwrap()
    };
    let times = |what: &str| screen(&w, "/").matches(&format!(r#""what":"{what}""#)).count();
    assert_eq!(w.register(&w.key), 200);
    let terminal = Terminal::add(&w, "host-a");
    assert_eq!(w.pair(&terminal.secret, &w.key), 200);
    assert!(terminal.end().0);
    let before = pinned(&w, "host-a");
    let end = add(&[]);
    let text = String::from_utf8_lossy(&end.stderr).into_owned();
    assert!(!end.status.success() && end.stdout.is_empty(), "no code is shown");
    assert!(text.contains("host-a is added already") && text.contains("my-phone") && text.contains("--another"), "{text}");
    assert_eq!(screen(&w, "/api/v1/joining"), "[]");
    // Asking for another one and using the same.
    let terminal = Terminal::another(&w, "host-a");
    assert_eq!(w.pair(&terminal.secret, &w.key), 208);
    assert!(terminal.end().1.contains("Nothing changed"));
    assert_eq!((pinned(&w, "host-a"), times("host-trusts")), (before, 1));
}

/// Only the host that shows the code says what happened, and once.
#[test]
fn nobody_else_says_that_a_host_was_added() {
    let w = world();
    assert_eq!(w.register(&w.key), 200);
    let terminal = Terminal::add(&w, "host-a");
    let path = format!("/api/v1/pairings/{}/outcome", Pairing::id_of(&unb64(&terminal.secret).unwrap()));
    let say = |token: Option<String>| w.call(token, "POST", &path, br#"{"outcome":"added"}"#).0;
    assert_eq!(say(None), 401);
    assert_eq!(say(Some(w.token("host-b"))), 404);
    assert_eq!(say(Some(w.token("host-a"))), 404, "not before the phone says yes");
    assert!(!screen(&w, "/").contains(r#""what":"host-trusts""#));
}

/// An unlocked phone in other hands is not enough to remove a passkey.
#[test]
fn removing_a_passkey_needs_that_one_or_an_older_one() {
    let w = world();
    let (first, second, thief) = (SoftKey::new(), SoftKey::new(), SoftKey::new());
    assert_eq!((w.register(&first), w.register(&second)), (200, 200));
    let bare = |body: serde_json::Value| w.post(ORIGIN, "/api/v1/passkeys/remove", &body);
    assert_eq!(bare(serde_json::json!({ "id": first.id })), 422, "without a signature");
    assert_eq!(w.forget(&first.id, &thief), 403, "with one that is not here");
    assert_eq!(w.register(&thief), 200);
    assert_eq!((w.forget(&first.id, &thief), w.forget(&second.id, &thief)), (403, 403), "with a newer one");
    // Everything is right but the signature: for something else, for another passkey, from another time, or of the thief
    // with the public keys of the good one.
    let file = std::fs::read(w.dir.join("data/passkeys.json")).unwrap();
    let created = serde_json::from_slice::<serde_json::Value>(&file).unwrap()[0]["created_at"].as_u64().unwrap();
    let order = |key: &SoftKey| removal(&first.id, created, key, ORIGIN, NAME);
    let mut other_use = order(&first);
    other_use.by = first.prove(ENROLL_CONTEXT, NAME.as_bytes(), ORIGIN, NAME);
    let mut other_target = order(&first);
    other_target.by = removal(&second.id, created, &first, ORIGIN, NAME).by;
    let mut other_time = order(&first);
    other_time.by = removal(&first.id, created + 1, &first, ORIGIN, NAME).by;
    let mut lie = order(&thief);
    lie.by.assertion.credential_id = first.id.clone();
    (lie.by.es256, lie.by.mldsa65) = (b64(&first.es256_public()), b64(&first.mldsa65_public()));
    for forged in [&other_use, &other_target, &other_time, &lie] {
        assert_eq!(w.post(ORIGIN, "/api/v1/passkeys/remove", forged), 403);
    }
    assert_eq!(w.forget_as(&first.id, &first, 1, ORIGIN), 403);
    assert_eq!(screen(&w, "/settings").matches("\"fingerprint\"").count(), 3, "they are all there");
    assert_eq!((w.forget(&thief.id, &second), w.forget(&second.id, &second), w.forget(&first.id, &first)), (200, 200, 200));
}

/// A lost one: from the terminal of the hub, and only its admin.
#[test]
fn the_admin_of_the_hub_removes_a_lost_passkey() {
    use std::os::unix::process::CommandExt;
    let w = world();
    assert_eq!(w.register(&w.key), 200);
    let run = |uid: u32, words: &[&str]| {
        let mut c = std::process::Command::new(binary("nedry-hub"));
        c.arg("passkey").args(words).env("NEDRY_HUB_CONFIG", w.dir.join("hub.yaml")).uid(uid).gid(uid);
        let out = c.output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned())
    };
    assert!(!run(BOT, &["remove", &w.key.id]).0);
    assert!(run(0, &["list"]).1.contains(&w.key.id));
    assert!(!run(0, &["remove", "nothing"]).0);
    assert!(run(0, &["remove", &w.key.id]).0);
    assert!(run(0, &["list"]).1.contains("no passkeys"));
    assert!(screen(&w, "/").contains(r#""what":"passkey-removed","name":"my-phone""#));
}

/// One signature takes a passkey away from the hub and from every host, also from the ones that are off at that moment.
#[test]
fn a_removed_passkey_stops_working_on_every_host() {
    let mut w = world();
    let second = SoftKey::new();
    assert_eq!((w.register(&w.key), w.register(&second)), (200, 200));
    for host in ["host-a", "host-b"] {
        for key in [&w.key, &second] {
            let terminal = Terminal::another(&w, host);
            assert_eq!(w.pair(&terminal.secret, key), 200);
            assert!(terminal.end().0);
        }
    }
    let waiting = w.ask("host-a", &["--", "touch", &w.dir.join("mark").display().to_string()]);
    let late = w.sign(&waiting.id);
    w.stop_host("host-b");
    assert_eq!(w.forget(&w.key.id, &second), 403, "the newer one cannot");
    assert_eq!(w.forget(&w.key.id, &w.key), 200);
    assert!(!pinned(&w, "host-a").contains(&w.key.id) && pinned(&w, "host-a").contains(&second.id));
    assert!(pinned(&w, "host-b").contains(&w.key.id));
    assert!(screen(&w, "/settings").contains(r#""waiting":["host-b"],"refused":[]"#));
    // What was waiting cannot be approved with it any more.
    assert_eq!(w.answer(&waiting.id, &late), 200);
    assert_ne!(waiting.end().code, 0);
    assert!(!w.dir.join("mark").exists());

    // The hub remembers it, and the host does it when it comes back.
    w.stop_hub();
    w.start_hub();
    w.start_host("host-b");
    let start = std::time::Instant::now();
    while pinned(&w, "host-b").contains(&w.key.id) || !screen(&w, "/settings").contains(r#""removals":[]"#) {
        assert!(start.elapsed() < PATIENCE, "host-b did not forget it");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(pinned(&w, "host-b").contains(&second.id));
    assert!(runs_with(&w, "host-b", &second));
}

/// More orders than fit in the stream of a host at once. The hub sends again the ones that did not get there.
#[test]
fn a_host_that_was_off_gets_every_removal() {
    let mut w = world();
    let others: Vec<SoftKey> = (0..19).map(|_| SoftKey::new()).collect();
    assert_eq!(w.register(&w.key), 200);
    let terminal = Terminal::add(&w, "host-a");
    assert_eq!(w.pair(&terminal.secret, &w.key), 200);
    assert!(terminal.end().0);
    for key in &others {
        assert_eq!((w.register(key), w.endorse(key, &w.key).0), (200, 200));
    }
    assert_eq!(w.passkeys_on("host-a").lines().count(), 20);
    w.stop_host("host-a");
    for key in &others {
        assert_eq!(w.forget(&key.id, key), 200);
    }
    w.start_host("host-a");
    wait_until("host-a forgets them all", || w.passkeys_on("host-a").lines().count() == 1);
    assert!(pinned(&w, "host-a").contains(&w.key.id));
}

/// Two people, or two taps, remove the two passkeys of a host at once. One of them has to stay, also on the hub.
#[test]
fn two_removals_at_once_do_not_take_the_last_two() {
    let mut w = world();
    let mut keys = vec![SoftKey::new()];
    assert_eq!(w.register(&keys[0]), 200);
    let terminal = Terminal::add(&w, "host-a");
    assert_eq!(w.pair(&terminal.secret, &keys[0]), 200);
    assert!(terminal.end().0);
    for round in 0..4 {
        let new = SoftKey::new();
        assert_eq!((w.register(&new), w.endorse(&new, &keys[0]).1.len()), (200, 1), "round {round}");
        keys.push(new);
        w.stop_host("host-a");
        // Signed and connected before, so that they really arrive together.
        let file: serde_json::Value = serde_json::from_slice(&std::fs::read(w.dir.join("data/passkeys.json")).unwrap()).unwrap();
        let created = |key: &SoftKey| {
            let mine = |p: &&serde_json::Value| p["passkey"]["assertion"]["credential_id"] == key.id.as_str();
            file.as_array().unwrap().iter().find(mine).unwrap()["created_at"].as_u64().unwrap()
        };
        let start = std::sync::Barrier::new(2);
        let both = |key: &SoftKey| {
            let body = serde_json::to_vec(&removal(&key.id, created(key), key, ORIGIN, NAME)).unwrap();
            let client = w.client(None);
            let mut conn = client.connect(Duration::from_secs(5)).unwrap();
            start.wait();
            let headers = [("Origin", ORIGIN)];
            client.send_with(&mut conn, "POST", "/api/v1/passkeys/remove", &headers, &body, 1 << 20).unwrap().status
        };
        let codes: Vec<u16> = std::thread::scope(|s| {
            let all: Vec<_> = keys.iter().map(|k| s.spawn(|| both(k))).collect();
            all.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let left = keys.remove(if codes[0] == 409 { 0 } else { 1 });
        assert_eq!(codes.iter().filter(|c| **c == 200).count(), 1, "round {round}: {codes:?}");
        w.start_host("host-a");
        wait_until("the other one goes", || w.passkeys_on("host-a").lines().count() == 1);
        assert!(pinned(&w, "host-a").contains(&left.id));
        wait_until("the hub knows", || screen(&w, "/settings").contains(r#""removals":[]"#));
        keys = vec![left];
    }
}

/// If the order for the hosts cannot be saved, the passkey stays, and removing it again works.
#[test]
fn a_removal_that_cannot_be_saved_changes_nothing() {
    let (w, key) = (world(), SoftKey::new());
    assert_eq!(w.register(&key), 200);
    // A folder in the place of the file: it cannot be replaced.
    let file = w.dir.join("data/removals.json");
    std::fs::create_dir_all(file.join("x")).unwrap();
    assert_eq!(w.forget(&key.id, &key), 500);
    assert_eq!(screen(&w, "/settings").matches("\"fingerprint\"").count(), 1);
    std::fs::remove_dir_all(&file).unwrap();
    assert_eq!(w.forget(&key.id, &key), 200);
}

/// The host took the answer and is slow to say what it did. The phone stops waiting, and the host gets in all the same.
#[test]
fn a_host_that_answers_late_gets_in() {
    let w = world();
    assert_eq!(w.register(&w.key), 200);
    let secret = [7u8; 32];
    let pairing = Pairing { id: Pairing::id_of(&secret), host: "slow".into(), approver: "admin".into(), page: false };
    let path = format!("/api/v1/pairings/{}", pairing.id);
    let host = |method: &str, path: &str, body: &[u8]| w.call(Some("s".repeat(43)), method, path, body).0;
    assert_eq!(host("POST", "/api/v1/pairings", &serde_json::to_vec(&pairing).unwrap()), 202);
    std::thread::scope(|s| {
        let phone = s.spawn(|| w.pair(&b64(&secret), &w.key));
        wait_until("the answer", || host("GET", &format!("{path}/answer"), b"") == 200);
        assert_eq!(phone.join().unwrap(), 202, "the phone does not say that nothing was added");
    });
    assert!(!screen(&w, "/settings").contains(r#""name":"slow""#));
    let outcome = format!("{path}/outcome");
    assert_eq!(host("POST", &outcome, br#"{"outcome":"added"}"#), 200);
    assert_eq!(host("POST", &outcome, br#"{"outcome":"added"}"#), 409, "only once");
    assert!(screen(&w, "/settings").contains(r#""name":"slow""#));
}

/// Nobody is left out: the last passkey of a host only goes after another one is there. The terminal can always do it.
#[test]
fn the_last_passkey_of_a_host_cannot_be_removed() {
    let mut w = world();
    let second = SoftKey::new();
    assert_eq!((w.register(&w.key), w.register(&second)), (200, 200));
    for host in ["host-a", "host-b"] {
        let terminal = Terminal::add(&w, host);
        assert_eq!(w.pair(&terminal.secret, &w.key), 200);
        assert!(terminal.end().0);
    }
    assert_eq!(w.forget(&w.key.id, &w.key), 409, "the only one on both");
    w.stop_host("host-b");
    assert_eq!(w.endorse(&second, &w.key), (200, vec!["host-a".to_owned()]));
    assert_eq!(w.forget(&w.key.id, &w.key), 409, "still the only one on the host that is off");
    w.start_host("host-b");
    wait_until("host-b is back", || screen(&w, "/settings").matches(r#""connected":true"#).count() == 2);
    assert_eq!(w.endorse(&second, &w.key), (200, vec!["host-b".to_owned()]));
    assert_eq!(w.forget(&w.key.id, &w.key), 200);
    assert!(runs_with(&w, "host-a", &second) && runs_with(&w, "host-b", &second));
    assert_eq!(w.forget(&second.id, &second), 409);

    // Two orders in a row for a host that is off: the second one would leave it without any.
    let third = SoftKey::new();
    assert_eq!((w.register(&third), w.endorse(&third, &second).1.len()), (200, 2));
    // One more on host-a, so that only host-b is in danger.
    let fourth = SoftKey::new();
    assert_eq!(w.register(&fourth), 200);
    let terminal = Terminal::another(&w, "host-a");
    assert_eq!(w.pair(&terminal.secret, &fourth), 200);
    assert!(terminal.end().0);
    w.stop_host("host-b");
    assert_eq!(w.forget(&third.id, &third), 200);
    assert_eq!(w.forget(&second.id, &second), 409);
    w.start_host("host-b");
    wait_until("host-b forgets the third", || !pinned(&w, "host-b").contains(&third.id));

    // Root, on the terminal, can. The page says that nobody can approve there, and the terminal adds one again.
    let etc = w.dir.join("host-a");
    let mut said = String::new();
    for line in w.passkeys_on("host-a").lines() {
        let device = line.split('\t').nth(1).unwrap();
        let words = ["approver", "remove", "admin", device, "--config", etc.to_str().unwrap()];
        said = String::from_utf8(std::process::Command::new(binary("nedry")).args(words).output().unwrap().stdout).unwrap();
    }
    assert!(said.contains("nobody can approve"), "{said}");
    let start = std::time::Instant::now();
    while !screen(&w, "/settings").contains(r#"{"name":"host-a","connected":true,"passkeys":[],"#) {
        assert!(start.elapsed() < PATIENCE, "the hub does not know: {}", screen(&w, "/settings"));
        std::thread::sleep(Duration::from_millis(100));
    }
    let terminal = Terminal::add(&w, "host-a");
    assert_eq!(w.pair(&terminal.secret, &second), 200);
    assert!(terminal.end().0 && runs_with(&w, "host-a", &second));
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let start = std::time::Instant::now();
    while !done() {
        assert!(start.elapsed() < PATIENCE, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn runs_with(w: &World, host: &str, key: &SoftKey) -> bool {
    let asked = w.ask(host, &["--", "true"]);
    let said_yes = w.answer(&asked.id, &key.sign(&w.look(&asked.id).1, ORIGIN, NAME, &Forge::default())) == 200;
    asked.end().code == 0 && said_yes
}

/// One more passkey, accepted with one that the hosts trust.
#[test]
fn a_new_passkey_needs_one_that_the_host_trusts() {
    let w = world();
    let (second, thief) = (SoftKey::new(), SoftKey::new());
    assert_eq!((w.register(&w.key), w.register(&thief)), (200, 200));
    let terminal = Terminal::add(&w, "host-a");
    assert_eq!(w.pair(&terminal.secret, &w.key), 200);
    assert!(terminal.end().0);
    let send = |order: &nedry_core::Endorsement| w.post(ORIGIN, "/api/v1/passkeys/trust", order);
    let before = pinned(&w, "host-a");

    assert_eq!(w.endorse(&second, &w.key).0, 404, "it was not created on the hub");
    assert_eq!(w.register(&second), 200);
    assert_eq!(w.endorse(&thief, &thief), (200, vec![]), "it accepts itself");
    let good = endorsement(&second, &w.key, now());
    let evil = w.post("https://evil.example", "/api/v1/passkeys/trust", &good);
    let mut other = good.clone();
    other.passkey = endorsement(&thief, &thief, now()).passkey;
    let mut later = good.clone();
    later.at += 1;
    let mut lie = endorsement(&thief, &thief, now());
    lie.by.assertion.credential_id = w.key.id.clone();
    (lie.by.es256, lie.by.mldsa65) = (b64(&w.key.es256_public()), b64(&w.key.mldsa65_public()));
    let old = endorsement(&second, &w.key, now() - 400);
    assert_eq!((evil, send(&other), send(&later), send(&lie), send(&old)), (403, 403, 403, 403, 403));
    assert_eq!(pinned(&w, "host-a"), before);

    assert_eq!(w.endorse(&second, &w.key), (200, vec!["host-a".to_owned()]));
    assert!(pinned(&w, "host-a").contains(&second.id) && runs_with(&w, "host-a", &second));
    assert_eq!(w.endorse(&second, &w.key), (200, vec![]), "it is there already");
    assert!(!pinned(&w, "host-b").contains(&second.id), "that host trusts nobody, so it needs its terminal");
}

/// A host goes away with a passkey that it trusts, and comes back from its terminal.
#[test]
fn removing_a_host_and_adding_it_again() {
    let w = world();
    let thief = SoftKey::new();
    assert_eq!((w.register(&w.key), w.register(&thief)), (200, 200));
    let terminal = Terminal::add(&w, "host-a");
    assert_eq!(w.pair(&terminal.secret, &w.key), 200);
    assert!(terminal.end().0);
    let send = |origin: &str, order: &nedry_core::HostRemoval| w.post(origin, "/api/v1/hosts/remove", order);
    let good = host_removal("host-a", &w.key, now());
    let mut other = good.clone();
    other.host = "host-b".into();
    let mut lie = host_removal("host-a", &thief, now());
    lie.by.assertion.credential_id = w.key.id.clone();
    (lie.by.es256, lie.by.mldsa65) = (b64(&w.key.es256_public()), b64(&w.key.mldsa65_public()));
    let old = host_removal("host-a", &w.key, now() - 400);
    for order in [&host_removal("host-a", &thief, now()), &host_removal("host-a", &SoftKey::new(), now()), &other, &lie, &old] {
        assert_eq!(send(ORIGIN, order), 403);
    }
    assert_eq!(send("https://evil.example", &good), 403);
    assert_eq!(w.remove_host("nothing", &w.key), 404);
    assert!(runs(&w, "host-a"));

    let waiting = w.ask("host-a", &["--", "true"]);
    let yes = w.sign(&waiting.id);
    assert_eq!(w.remove_host("host-a", &w.key), 200);
    let settings = screen(&w, "/settings");
    assert!(!settings.contains(r#""name":"host-a""#) && settings.contains(r#""name":"host-b""#));
    assert!(screen(&w, "/").contains(r#""what":"host-removed","name":"host-a","from":"my-phone""#));
    assert_ne!(w.answer(&waiting.id, &yes), 200, "nothing can be approved there any more");
    // It still trusts the passkey, so the same one brings it back.
    let terminal = Terminal::add(&w, "host-a");
    assert!([200, 208].contains(&w.pair(&terminal.secret, &w.key)));
    assert!(terminal.end().0);
    wait_until("it is connected", || screen(&w, "/settings").contains(r#"{"name":"host-a","connected":true,"passkeys":["#));
    assert!(runs(&w, "host-a"));
    // What was waiting on its terminal all this time goes on.
    assert_eq!(w.answer(&waiting.id, &yes), 200);
    assert_eq!(waiting.end().code, 0);

    // Nobody can approve on host-b, so any passkey of the hub removes it.
    assert_eq!(w.remove_host("host-b", &thief), 200);
}

/// A hacked hub sends orders to remove passkeys. The host only obeys the signature of a key that it has.
#[test]
fn a_host_does_not_believe_the_hub_about_removals() {
    let mut w = world();
    let (second, thief) = (SoftKey::new(), SoftKey::new());
    assert_eq!((w.register(&w.key), w.register(&second)), (200, 200));
    for key in [&w.key, &second] {
        let terminal = Terminal::another(&w, "host-a");
        assert_eq!(w.pair(&terminal.secret, key), 200);
        assert!(terminal.end().0);
    }
    let good = |id: &str, key: &SoftKey| removal(id, 7, key, ORIGIN, NAME);
    let mut lie = good(&w.key.id, &thief);
    lie.by.assertion.credential_id = w.key.id.clone();
    let mut keys_too = lie.clone();
    (keys_too.by.es256, keys_too.by.mldsa65) = (b64(&w.key.es256_public()), b64(&w.key.mldsa65_public()));
    let mut other_target = good(&second.id, &second);
    other_target.id = w.key.id.clone();
    let mut other_time = good(&w.key.id, &w.key);
    other_time.created_at = 8;
    let cases = [
        ("a key that is not here", good(&w.key.id, &thief)),
        ("the ID of the good one", lie),
        ("its public keys too", keys_too),
        ("a newer one", good(&w.key.id, &second)),
        ("signed for another passkey", other_target),
        ("signed with another time", other_time),
        ("signed for another hub", removal(&w.key.id, 7, &w.key, "https://evil.example", "evil.example")),
    ];
    let before = pinned(&w, "host-a");
    let send = |w: &mut World, removal: &nedry_core::Removal| {
        w.stop_hub();
        let all = serde_json::json!([{ "removal": removal, "device": "x", "hosts": { "host-a": false } }]);
        std::fs::write(w.dir.join("data/removals.json"), all.to_string()).unwrap();
        w.start_hub();
        let start = std::time::Instant::now();
        while screen(w, "/settings").contains(r#""waiting":["host-a"]"#) {
            assert!(start.elapsed() < PATIENCE, "no answer from the host");
            std::thread::sleep(Duration::from_millis(30));
        }
    };
    for (name, removal) in &cases {
        send(&mut w, removal);
        assert_eq!(pinned(&w, "host-a"), before, "{name}");
        assert!(screen(&w, "/settings").contains(r#""refused":["host-a"]"#), "{name}");
    }
    // And the same way with a good one, to know that the others arrived.
    let order = good(&second.id, &w.key);
    send(&mut w, &order);
    assert!(!pinned(&w, "host-a").contains(&second.id) && pinned(&w, "host-a").contains(&w.key.id));
    // Now it is the last one. Its signature is good, and even so the host keeps it.
    let order = good(&w.key.id, &w.key);
    send(&mut w, &order);
    assert!(screen(&w, "/settings").contains(r#""refused":["host-a"]"#) && pinned(&w, "host-a").contains(&w.key.id));
}

/// The page that gives access to repositories is not of the hub, and its passkey is another one.
#[test]
fn the_passkey_of_the_access_page_joins_with_the_link_of_a_terminal() {
    let mut w = World::with(Setup { list: true, ..Setup::default() });
    let run = |w: &World, args: &[&str]| {
        let out = Command::new(binary("nedry")).arg("approver").args(args).arg("--config").arg(w.dir.join("host-a")).output();
        let out = out.unwrap();
        (out.status.success(), String::from_utf8(if out.status.success() { out.stdout } else { out.stderr }).unwrap())
    };
    let file = w.dir.join("host-a/access.yaml");
    let refused = |w: &World, why: &str| {
        let (done, said) = run(w, &["access", "admin"]);
        assert!(!done && said.contains(why), "{said}");
    };
    refused(&w, "no `access_page`");
    w.restart_with("host-a", "nedryd.yaml", |t| t + "access_page: https://access.example.com/nedry\n");
    refused(&w, "`policy: signed`");
    w.sign_policies("host-a");
    assert!(run(&w, &["access", "guest"]).1.contains("guest does not approve here yet"));

    // Somebody else who approves here: a rule may name them, so the page has to know their passkey too.
    let guest = SoftKey::new();
    let (old, new) = ([w.key.id.clone(), b64(&w.key.es256_public())], [guest.id.clone(), b64(&guest.es256_public())]);
    w.restart_with("host-a", "approvers.yaml", |t| {
        let theirs =
            t.split_once("admin:").unwrap_or_else(|| panic!("{t}")).1.replace(&old[0], &new[0]).replace(&old[1], &new[1]);
        format!("{}\nguest:{theirs}", t.trim_end())
    });
    let good = SoftKey::new();
    let terminal = Terminal::access(&w, "host-a", &[]);
    let (path, sent, tells) = answer_access(&good, &terminal.secret, |_| ());
    // Everything that the page has to know to not believe the hub later.
    assert_eq!((tells["host"].as_str(), tells["hub"].as_str()), (Some("host-a"), Some(ORIGIN)));
    let mut both = [b64(&w.key.es256_public()), b64(&guest.es256_public())];
    both.sort();
    assert_eq!(tells["keys"], serde_json::json!(both));
    // The list does not offer to scan it, because the page of the hub is not the one for it.
    let home = String::from_utf8(w.call(None, "GET", "/", b"").1).unwrap();
    assert!(home.contains(r#""joining":[]"#), "{home}");
    assert_eq!(w.post(ORIGIN, &path, &sent), 200);
    let (added, said) = terminal.end();
    assert!(added && said.contains("admin can give access to repositories on host-a"), "{said}");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains(&good.id) && text.contains("policy: true"), "{text}");
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    // It approves nothing else.
    assert!(!std::fs::read_to_string(w.dir.join("host-a/approvers.yaml")).unwrap().contains(&good.id));
    assert!(run(&w, &["list"]).1.lines().any(|l| l.starts_with("admin\t") && l.ends_with("\taccess")));
    refused(&w, "already");

    // The hub in the middle: other keys, a passkey of the hub, or signed for another host or by another page.
    let before = std::fs::read_to_string(&file).unwrap();
    let thief = SoftKey::new();
    for bad in 0..4 {
        let terminal = Terminal::access(&w, "host-a", &["--another"]);
        let (path, mut sent, tells) = answer_access(&thief, &terminal.secret, |p| {
            if bad == 0 {
                p.host = "host-b".into();
            }
        });
        let secret = unb64(terminal.secret.split_once('.').unwrap().0).unwrap();
        let pairing = Pairing { id: Pairing::id_of(&secret), host: "host-a".into(), approver: "admin".into(), page: true };
        let id = tells["host_key"].as_str().unwrap();
        match bad {
            1 => sent.mac = Paired::mac_of(b"a guess", &sent.passkey),
            2 => sent = answer_pairing(&thief, &secret, &pairing, NAME, ORIGIN, id),
            3 => sent = answer_pairing(&thief, &secret, &pairing, "access.example.com", "https://evil.example.com", id),
            _ => {}
        }
        assert_eq!(w.post(ORIGIN, &path, &sent), 422, "{bad}");
        let (added, said) = terminal.end();
        assert!(!added && said.contains("Nothing was added"), "{bad}: {said}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before, "{bad}");
    }

    let device = run(&w, &["list"]).1.lines().find(|l| l.ends_with("access")).unwrap().split('\t').nth(1).unwrap().to_owned();
    let (done, said) = run(&w, &["remove", "admin", &device, "--access"]);
    assert!(done && !said.contains("the last one"), "{said}");
    assert!(!std::fs::read_to_string(&file).unwrap().contains(&good.id));
}

/// The hub cannot check the passkey of another page, so a stranger cannot start one of those.
#[test]
fn a_host_that_is_not_in_cannot_ask_for_the_access_page() {
    let w = World::with(Setup { list: true, ..Setup::default() });
    let pairing = Pairing { id: Pairing::id_of(b"x"), host: "host-a".into(), approver: "admin".into(), page: true };
    let body = serde_json::to_vec(&pairing).unwrap();
    let start = |token: String| w.call(Some(token), "POST", "/api/v1/pairings", &body).0;
    assert_eq!(start("a token that the hub does not know, long enough".into()), 403);
    assert_eq!(start(w.token("host-b")), 403);
    assert_eq!(start(w.token("host-a")), 202);
}
