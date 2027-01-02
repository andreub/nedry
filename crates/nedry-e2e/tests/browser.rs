//! The approval page in a real browser with a virtual passkey. It needs the browser image:
//!   ./dev.sh --browser cargo test -p nedry-e2e --test browser -- --ignored

mod common;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use common::*;
use nedry_testkey::SoftKey;
use serde_json::{Value, json};

struct Browser {
    process: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Browser {
    fn new(w: &World, language: &str, prf: bool) -> Browser {
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../web/test/browser.mjs");
        let prf = if prf { "prf" } else { "no-prf" };
        let mut process = Command::new("node")
            .args([script, &w.hub_port.to_string(), language, prf])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (input, mut output) = (process.stdin.take().unwrap(), BufReader::new(process.stdout.take().unwrap()));
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        assert_eq!(line, "ready\n");
        Browser { process, input, output }
    }

    fn act(&mut self, command: Value) -> Value {
        writeln!(self.input, "{command}").unwrap();
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        let mut answer: Value = serde_json::from_str(&line).unwrap();
        assert!(answer["error"].is_null(), "{}", answer["error"]);
        answer["ok"].take()
    }
    fn open(&mut self, path: &str) -> Value {
        self.act(json!({ "op": "goto", "url": format!("{ORIGIN}{path}") }))
    }
    fn click(&mut self, at: &str) {
        self.act(json!({ "op": "click", "at": at }));
    }
    fn text(&mut self, at: &str) -> String {
        self.act(json!({ "op": "text", "at": at })).as_str().unwrap().into()
    }
    fn phase(&mut self, is: &str) {
        self.act(json!({ "op": "phase", "is": is }));
    }
    fn shot(&mut self, name: &str) {
        if let Ok(dir) = std::env::var("NEDRY_SHOTS") {
            self.act(json!({ "op": "shot", "path": format!("{dir}/{name}.png") }));
        }
    }
    /// Script errors, blocked resources or dialogs.
    fn no_problems(&mut self) {
        assert_eq!(self.act(json!({ "op": "problems" })), json!([]));
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[test]
#[ignore = "needs node"]
fn a_notification_that_failed_is_told_later() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../web/test/sw.mjs");
    let out = Command::new("node").arg(script).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

/// Some Android phones only offer NFC, USB or another device, and the browser does not say why.
#[test]
#[ignore = "needs the browser image"]
fn an_android_phone_without_a_place_for_the_passkey_gets_help() {
    let w = with_list();
    let mut b = Browser::new(&w, "es-ES", true);
    b.open("/passkey");
    b.act(json!({ "op": "refuseCreateOnce" }));
    b.click("button.go");
    b.act(json!({ "op": "status", "has": "No se ha usado la passkey" }));
    assert_eq!(b.act(json!({ "op": "elements", "at": ".help" })), 0, "only on Android");

    b.act(json!({ "op": "android" }));
    b.open("/passkey");
    assert_eq!(b.act(json!({ "op": "hidden", "at": ".help" })), true, "not before it is needed");
    b.act(json!({ "op": "refuseCreateOnce" }));
    b.click("button.go");
    b.act(json!({ "op": "has", "at": ".help:not([hidden])", "text": "NFC, USB u otro dispositivo" }));
    assert!(b.text(".help").contains("bloqueo de pantalla"));
    b.shot("10-android");
    // With the phone ready, the same button works.
    b.click("button.go");
    b.act(json!({ "op": "has", "at": "h1", "text": "Falta un paso" }));
    assert_eq!(b.act(json!({ "op": "hidden", "at": ".help" })), true);
}

/// The brake for dangerous commands: held by default, and each device can change it.
#[test]
#[ignore = "needs the browser image"]
fn approving_something_dangerous_takes_more_than_a_tap() {
    let w = with_list();
    let mut b = Browser::new(&w, "es-ES", true);
    enroll(&w, &mut b);
    let go = "button.go";
    let open = |b: &mut Browser, args: &[&str]| {
        let asked = w.ask("host-a", args);
        b.open(&format!("/r/{}", asked.id));
        b.phase("pending");
        asked
    };
    let still = |b: &mut Browser| {
        b.act(json!({ "op": "wait", "ms": 300 }));
        assert_eq!(b.act(json!({ "op": "phaseNow" })), "pending");
    };

    // Held: a tap, or lifting the finger outside, does nothing.
    let asked = open(&mut b, &["--", "true"]);
    assert!(b.text(go).contains("mantén pulsado"));
    b.act(json!({ "op": "tap", "at": go }));
    b.act(json!({ "op": "status", "has": "Mantenlo pulsado un segundo" }));
    b.act(json!({ "op": "finger", "at": go, "ms": 500 }));
    still(&mut b);
    b.act(json!({ "op": "finger", "at": go, "ms": 1200, "away": true }));
    still(&mut b);
    b.act(json!({ "op": "drag", "at": go }));
    still(&mut b);
    b.shot("C-hold");
    b.act(json!({ "op": "finger", "at": go, "ms": 1200, "large": true }));
    b.phase("succeeded");
    assert_eq!(asked.end().code, 0);
    // Whoever uses the keyboard presses twice.
    let asked = open(&mut b, &["--", "true"]);
    b.act(json!({ "op": "key", "at": go, "key": "Enter" }));
    still(&mut b);
    b.act(json!({ "op": "wait", "ms": 200 }));
    b.act(json!({ "op": "key", "at": go, "key": "Enter" }));
    b.phase("succeeded");
    assert_eq!(asked.end().code, 0);
    // Another user has the brake too, if the warning is serious.
    let asked = open(&mut b, &["--as", "www-data", "--dir", "/", "--", "ls", "/etc/passwd"]);
    b.act(json!({ "op": "tap", "at": go }));
    b.act(json!({ "op": "status", "has": "Mantenlo pulsado un segundo" }));
    still(&mut b);
    b.click(go);
    b.phase("succeeded");
    assert_eq!(asked.end().code, 0);
    // Anything else needs one tap.
    let asked = open(&mut b, &["--as", "www-data", "--dir", "/", "--", "true"]);
    b.act(json!({ "op": "tap", "at": go }));
    b.phase("succeeded");
    assert_eq!(asked.end().code, 0);

    b.open("/settings");
    b.shot("C-settings");
    b.act(json!({ "op": "tap", "at": "input[value=twice]" }));
    let asked = open(&mut b, &["--", "true"]);
    b.act(json!({ "op": "tap", "at": go }));
    b.act(json!({ "op": "tap", "at": go }));
    still(&mut b);
    b.act(json!({ "op": "status", "has": "Pulsa otra vez" }));
    b.shot("C-twice");
    b.act(json!({ "op": "wait", "ms": 6100 }));
    b.act(json!({ "op": "held", "at": go }));
    still(&mut b);
    b.act(json!({ "op": "wait", "ms": 400 }));
    b.act(json!({ "op": "tap", "at": go }));
    b.phase("succeeded");
    assert_eq!(asked.end().code, 0);

    b.open("/settings");
    let asked = open(&mut b, &["--", "true"]);
    b.act(json!({ "op": "tap", "at": go }));
    b.click("button.no");
    b.phase("denied");
    b.act(json!({ "op": "wait", "ms": 6300 }));
    b.act(json!({ "op": "status", "has": "Rechazada" }));
    asked.end();

    b.open("/settings");
    b.act(json!({ "op": "tap", "at": "input[value=once]" }));
    let asked = open(&mut b, &["--", "true"]);
    b.act(json!({ "op": "tap", "at": go }));
    b.phase("succeeded");
    assert_eq!(asked.end().code, 0);
    b.no_problems();
}

#[test]
#[ignore = "needs node"]
fn no_message_is_only_for_apple_and_the_lines_that_differ_are_right() {
    for script in ["texts", "diff"] {
        let script = format!("{}/../../web/test/{script}.mjs", env!("CARGO_MANIFEST_DIR"));
        let out = Command::new("node").arg(script).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
}

/// From the link of a host to a passkey that the host trusts.
fn enroll(w: &World, b: &mut Browser) {
    let terminal = Terminal::another(w, "host-a");
    b.open(&format!("/pair#{}", terminal.secret));
    b.shot("1-pair-first");
    b.click("a.go");
    b.click("button.go");
    b.shot("2-check");
    b.click("button.go");
    b.phase("created");
    b.shot("3-created");
    b.click("a.go");
    b.shot("4-pair");
    b.click("button.go");
    b.phase("added");
    b.shot("5-added");
    let (good, text) = terminal.end();
    assert!(good && text.contains("Added. admin can approve on host-a with the passkey of my-phone."), "{text}");
}

fn with_list() -> World {
    World::with(Setup { list: true, ..Setup::default() })
}

#[test]
#[ignore = "needs the browser image"]
fn from_a_new_passkey_to_an_approved_command() {
    let w = with_list();
    let mut b = Browser::new(&w, "es-ES", true);
    enroll(&w, &mut b);

    std::fs::write(w.home(BOT).join("deploy.sh"), "#!/bin/bash\nset -eu\necho \"Desplegando $1\"\n").unwrap();
    let asked = w.ask("host-a", &["--reason", "Publicar la corrección", "--", "bash", "deploy.sh", "web app"]);
    let page = b.open(&format!("/r/{}", asked.id));
    assert!(page["bytes"].as_u64().unwrap() < 130_000, "{page}");
    assert_eq!(b.text("h1"), "Petición");
    let seen = b.text("main");
    for part in [
        "Espera tu respuesta",
        "Ejecutar un comando",
        "bot@host-a",
        "root@host-a",
        "/usr/bin/bash {deploy.sh} 'web app'",
        "echo \"Desplegando $1\"",
        "Publicar la corrección",
    ] {
        assert!(seen.contains(part), "{part:?} is not in {seen}");
    }
    b.shot("3-request");
    b.click("button.go");
    b.phase("succeeded");
    b.shot("4-done");
    b.no_problems();
    assert_eq!(asked.end().stdout, "Desplegando web app\n");
}

#[test]
#[ignore = "needs the browser image"]
fn denying_and_failing_are_shown_in_english() {
    let w = with_list();
    let mut b = Browser::new(&w, "en-GB", true);
    b.act(json!({ "op": "dark" }));
    enroll(&w, &mut b);
    let asked = w.ask("host-a", &["--", "sh", "-c", "./touch /etc/sudoers.d/x"]);
    b.open(&format!("/r/{}", asked.id));
    assert!(b.text("main").contains("It touches the security of the machine"));
    let main = b.text("main");
    let warnings = b.text(".warn");
    assert!(
        warnings.contains("can still change this after you approve") && warnings.contains(w.home(BOT).to_str().unwrap()),
        "{warnings}"
    );
    assert!(!main.contains("mutable-input"), "{main}");
    assert!(main.find("It touches").unwrap() < main.find("Why").unwrap(), "the warnings go first");
    b.shot("5-warning-dark");
    b.click("button.no");
    b.phase("denied");
    assert!(b.text(".status").contains("Nothing ran"));
    assert_eq!(asked.end().code, 120);
    let asked = w.ask("host-a", &["--", "sh", "-c", "exit 3"]);
    b.open(&format!("/r/{}", asked.id));
    b.click("button.go");
    b.phase("failed");
    assert!(b.text(".status").contains("with code 3"));
    b.open(&format!("/r/{}", "x".repeat(43)));
    assert!(b.text("main").contains("does not exist"));
    b.no_problems();
}

#[test]
#[ignore = "needs the browser image"]
fn the_list_is_live() {
    let w = World::with(Setup { list: true, ..Setup::default() });
    let mut b = Browser::new(&w, "es-ES", true);
    let endpoint = format!("https://localhost:{}/sub", w.push.as_ref().unwrap().port);
    b.act(json!({ "op": "pretendPush", "endpoint": endpoint }));
    b.open("/");
    assert!(b.text("main").contains("No hay nada pendiente"));
    b.click(".gear");
    b.act(json!({ "op": "text", "at": "#push[aria-checked=false]" }));
    assert!(b.text("main").contains("my-phone"));
    b.click("#push");
    b.act(json!({ "op": "text", "at": "#push[aria-checked=true]" }));
    b.shot("9-settings");
    let push = w.push.as_ref().unwrap();
    b.click("#test");
    push.wait(1);
    b.click("#push");
    b.act(json!({ "op": "text", "at": "#push[aria-checked=false]" }));
    // Off: the next request does not reach the push service.
    let quiet = w.ask("host-a", &["--", "true"]);
    w.deny(&quiet.id);
    quiet.end();
    assert_eq!(push.calls.lock().unwrap().len(), 1);
    b.click("#push");
    b.act(json!({ "op": "text", "at": "#push[aria-checked=true]" }));
    b.click(".brand");

    let one = w.ask("host-a", &["--", "echo", "uno<img src=x>"]);
    b.act(json!({ "op": "waiting", "is": 1 }));
    // What a notification opens: the only request, or the list if there are more.
    b.open("/?next");
    b.click("button.no:not([hidden])[type=button]");
    b.phase("denied");
    one.end();
    // The page said its address with the answer, so the hub does not send it a push about it.
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(push.calls.lock().unwrap().len(), 2);
    let one = w.ask("host-a", &["--", "echo", "uno<img src=x>"]);
    b.open("/");
    let two = w.ask("host-b", &["--step", "echo dos \u{202e}", "--step", "true"]);
    b.act(json!({ "op": "waiting", "is": 2 }));
    push.wait(3);
    b.open("/?next");
    b.act(json!({ "op": "waiting", "is": 2 }));
    let seen = b.text("main");
    for part in ["host-a", "'uno<img src=x>'", "host-b", "U+202E", "y 1 paso más", "Espera tu respuesta", "Ejecutar 2 comandos"]
    {
        assert!(seen.contains(part), "{part:?} is not in {seen}");
    }
    assert_eq!(b.act(json!({ "op": "elements", "at": ".item img" })), 0);
    b.shot("7-list");
    b.click(&format!("a[href='/r/{}']", one.id));
    b.click("button.no");
    b.phase("denied");
    b.click(".brand");
    b.act(json!({ "op": "waiting", "is": 1 }));
    assert!(b.text(".recent .no").contains("Rechazada") && b.text(".recent").contains("Historial"));
    w.deny(&two.id);
    b.act(json!({ "op": "waiting", "is": 0 }));
    b.shot("8-list-empty");
    b.no_problems();
    one.end();
    two.end();
}

#[test]
#[ignore = "needs the browser image"]
fn a_device_without_access_sees_its_own_id() {
    let w = World::with(Setup { list: true, ..Setup::default() });
    *w.device.lock().unwrap() = Some("tablet-id");
    let mut b = Browser::new(&w, "en-GB", true);
    let asked = w.ask("host-a", &["--", "echo", "SECRET"]);
    assert_eq!(b.open("/")["status"], 403);
    let seen = b.text("main");
    assert!(seen.contains("tablet-id") && !seen.contains("SECRET"), "{seen}");
    w.deny(&asked.id);
    asked.end();
}

/// Some apps open links in their own browser, without passkeys.
#[test]
#[ignore = "needs the browser image"]
fn a_browser_without_passkeys_says_what_to_do() {
    let w = World::new();
    let mut b = Browser::new(&w, "es-ES", true);
    let asked = w.ask("host-a", &["--", "true"]);
    b.open(&format!("/r/{}", asked.id));
    assert!(!b.text("main").contains("dentro de otra app"));
    b.act(json!({ "op": "noPasskeys" }));
    b.open(&format!("/r/{}", asked.id));
    assert!(b.text("main").contains("dentro de otra app"));
    b.click("button.no");
    b.phase("denied");
    assert_eq!(asked.end().code, 120);
}

/// Everything in the request is text written by someone who may want to deceive.
#[test]
#[ignore = "needs the browser image"]
fn a_hostile_request_is_shown_as_it_is() {
    let w = World::new();
    let mut b = Browser::new(&w, "en-GB", true);
    let script = "echo safe\u{202e}\n#\u{200b}</script><script>alert(1)</script>\n";
    std::fs::write(w.home(BOT).join("x.sh"), script).unwrap();
    let html = "<img src=x onerror=alert(1)></script><h1>host-b</h1>";
    let asked = w.ask("host-a", &["--reason", html, "--step", "bash x.sh", "--step", "echo 'rm -rf /' \u{202e}abc a\u{a0}b"]);
    b.open(&format!("/r/{}", asked.id));
    let seen = b.text("main");
    for part in
        [html, "echo safeU+202E", "#U+200B</script>", "'rm -rf /'", "U+202Eabc", "aU+00A0b", "invisible or unusual characters"]
    {
        assert!(seen.contains(part), "{part:?} is not in {seen}");
    }
    assert_eq!(b.act(json!({ "op": "elements", "at": "h1" })), 1);
    assert_eq!(b.act(json!({ "op": "elements", "at": "section img, section script" })), 0);
    b.shot("6-hostile");
    b.no_problems();
}

#[test]
#[ignore = "needs the browser image"]
fn a_passkey_without_the_second_signature_cannot_be_added() {
    let w = with_list();
    let mut b = Browser::new(&w, "es-ES", false);
    b.open("/passkey");
    b.click("button.go");
    b.click("button.go");
    b.act(json!({ "op": "status", "has": "no pueden hacer la firma post-cuántica" }));
    assert!(!w.dir.join("data/passkeys.json").exists());
}

const HANDLED: &str = "pending: Already handled | Nothing is waiting any more.";

/// A request that was answered on another device does not stay in the notifications of this one.
#[test]
#[ignore = "needs the browser image"]
fn a_notification_goes_when_another_device_answers() {
    let w = with_list();
    let mut b = Browser::new(&w, "en-GB", true);
    let push = w.push.as_ref().unwrap();
    b.act(json!({ "op": "pretendPush", "endpoint": format!("https://localhost:{}/sub", push.port) }));
    b.open("/settings");
    b.click("#push");
    b.act(json!({ "op": "text", "at": "#push[aria-checked=true]" }));
    let ring = |b: &mut Browser| b.act(json!({ "op": "ring", "keep": true }));
    let gone = |b: &mut Browser| b.act(json!({ "op": "notifications", "are": 0 }));
    let one_waits = "pending: host-a asks for permission | It is waiting for your answer.";

    let one = w.ask("host-a", &["--", "true"]);
    assert_eq!(ring(&mut b), json!([one_waits]));
    let two = w.ask("host-b", &["--", "true"]);
    assert_eq!(ring(&mut b), json!(["pending: 2 requests | They are waiting for your answer."]));
    // One is left, and then none.
    w.deny(&two.id);
    two.end();
    assert_eq!(ring(&mut b), json!([one_waits]));
    w.deny(&one.id);
    one.end();
    assert_eq!(ring(&mut b), json!([HANDLED]));
    gone(&mut b);

    // With the list open, the page does it, and no push has to arrive.
    let one = w.ask("host-a", &["--", "true"]);
    assert_eq!(ring(&mut b), json!([one_waits]));
    b.open("/");
    b.act(json!({ "op": "waiting", "is": 1 }));
    b.act(json!({ "op": "notifications", "are": 1 }));
    w.deny(&one.id);
    one.end();
    gone(&mut b);

    // The page that answers removes its own.
    let one = w.ask("host-a", &["--", "true"]);
    b.open("/settings");
    assert_eq!(ring(&mut b), json!([one_waits]));
    b.open(&format!("/r/{}", one.id));
    b.click("button.no:not([hidden])[type=button]");
    b.phase("denied");
    one.end();
    gone(&mut b);
    b.no_problems();
}

/// The push is empty: what it says comes from the hub.
#[test]
#[ignore = "needs the browser image"]
fn a_notification_says_who_came_in() {
    let w = with_list();
    let mut b = Browser::new(&w, "en-GB", true);
    let ring = |b: &mut Browser| b.act(json!({ "op": "ring" }));
    assert_eq!(w.register(&w.key), 200);
    let push = w.push.as_ref().unwrap();
    b.act(json!({ "op": "pretendPush", "endpoint": format!("https://localhost:{}/sub", push.port) }));
    b.open("/settings");
    b.click("#push");
    b.act(json!({ "op": "text", "at": "#push[aria-checked=true]" }));
    assert_eq!(ring(&mut b), json!([HANDLED]), "before turning them on");
    b.click("#test");
    push.wait(1);
    assert_eq!(ring(&mut b), json!(["pending: Nothing is waiting | Notifications work."]));
    assert_eq!(ring(&mut b), json!([HANDLED]), "the test is told once");

    std::fs::write(w.dir.join("host-a/approvers.yaml"), "{}\n").unwrap();
    let terminal = Terminal::add(&w, "host-a");
    push.wait(2);
    assert_eq!(ring(&mut b), json!(["join: Add host-a? | Scan the QR code in its terminal. It is not added until then."]));
    b.open("/");
    b.act(json!({ "op": "waiting", "is": 1 }));
    assert!(b.text(".item.ask").contains("Scan the QR code"));
    b.shot("8-joining");
    assert_eq!(w.pair(&terminal.secret, &w.key), 200);
    b.act(json!({ "op": "waiting", "is": 0 }));
    assert!(terminal.end().0);
    push.wait(3);
    let asked = w.ask("host-b", &["--", "true"]);
    let waiting = "pending: host-b asks for permission | It is waiting for your answer.";
    let mut told = ring(&mut b);
    // The worker waits 2.5 seconds for the news and then tells them with the next push. They are never lost.
    if told == json!([waiting]) {
        told = ring(&mut b);
    }
    assert_eq!(told, json!(["news: host-a: passkey added | From my-phone, TIME. Was it not you? Check it now.", waiting]));
    assert_eq!(ring(&mut b), json!(["pending: host-b asks for permission | It is waiting for your answer."]), "only once");
    w.deny(&asked.id);
    asked.end();

    let second = SoftKey::new();
    assert_eq!(w.register(&second), 200);
    assert_eq!(w.forget(&second.id, &second), 200);
    assert_eq!(ring(&mut b), json!(["news: 2 changes | In the hosts or passkeys. Open it to see them."]));

    // A device that turned them on with an older version has no mark: what is old is not told as new.
    b.act(json!({ "op": "forgetNews" }));
    assert_eq!(ring(&mut b), json!([HANDLED]));
    assert_eq!(w.register(&SoftKey::new()), 200);
    assert_eq!(ring(&mut b), json!(["news: my-phone: passkey created | From my-phone, TIME. Was it not you? Check it now."]));
}

/// The notification leads to the page of that host, which says what is different and can take it.
#[test]
#[ignore = "needs the browser image"]
fn a_policy_that_is_not_the_one_of_its_folder_is_explained() {
    let mut w = with_list();
    let mut b = Browser::new(&w, "es-ES", true);
    enroll(&w, &mut b);
    w.sign_policies("host-a");
    let args = ["approver", "policy", "admin", "my-phone", "on", "--config"];
    assert!(Command::new(binary("nedry")).args(args).arg(w.dir.join("host-a")).output().unwrap().status.success());
    let folder = w.dir.join("folder");
    std::fs::create_dir(&folder).unwrap();
    for file in ["policy.yaml", "requesters.yaml"] {
        std::fs::copy(w.dir.join("host-a").join(file), folder.join(file)).unwrap();
    }
    let line = format!("policy_folder: {{path: {}, after_minutes: 0}}\n", folder.display());
    w.restart_with("host-a", "nedryd.yaml", |t| t + &line);
    w.connected();
    let port = w.push.as_ref().unwrap().port;
    // Another device: the pretend passkey of a test browser does not get along with pretend notifications.
    let mut other_device = Browser::new(&w, "es-ES", true);
    other_device.act(json!({ "op": "pretendPush", "endpoint": format!("https://localhost:{port}/sub") }));
    other_device.open("/settings");
    other_device.click("#push");
    other_device.act(json!({ "op": "text", "at": "#push[aria-checked=true]" }));
    other_device.act(json!({ "op": "ring" }));

    let other = POLICY.replace(", www-data", "") + "# <b>last</b>\n";
    std::fs::write(folder.join("policy.yaml"), &other).unwrap();
    w.push.as_ref().unwrap().wait(1);
    let told = "news: host-a: the policy is not the one of its folder | Open it to see what is different.";
    assert_eq!(other_device.act(json!({ "op": "ring" })), json!([told]));
    assert_eq!(other_device.act(json!({ "op": "leads" })), json!(["news: /policy/host-a"]));
    // The history and the settings lead there too.
    b.open("/");
    assert_eq!(b.act(json!({ "op": "attribute", "at": "a.item.event", "name": "href" })), json!("/policy/host-a"));
    b.open("/settings");
    assert!(b.text(".host[data-name=host-a]").contains("Ver qué es distinto"));
    b.click(".host[data-name=host-a] a.button");

    let text = b.text("#differs");
    for part in ["solo en el servidor", "solo en la carpeta", "policy.yaml", "run_as: [root, www-data]", "# <b>last</b>"] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert!(!text.contains("requesters.yaml") && !text.contains("version: 1"), "only what is different: {text}");
    assert_eq!(b.act(json!({ "op": "elements", "at": "#differs .diff .here" })), json!(1));
    assert_eq!(b.act(json!({ "op": "elements", "at": "#differs .diff .there" })), json!(2));
    b.shot("P6-folder");
    b.click("#folder");
    assert_eq!(b.act(json!({ "op": "value", "at": "#policy" })), json!(other));
    b.click("#propose");
    b.act(json!({ "op": "has", "at": ".losses", "text": "www-data" }));
    b.act(json!({ "op": "tap", "at": ".actions button.go" }));
    b.phase("succeeded");
    assert_eq!(std::fs::read_to_string(w.dir.join("host-a/policy.yaml")).unwrap(), other);
    soon("it still says that it is different", || {
        b.open("/policy/host-a");
        b.act(json!({ "op": "elements", "at": "#differs" })) == json!(0)
    });
    // Only the ends of the lines, in many lines: a box would lose them, and the page does not show them all.
    let ends = format!("{other}{}", "# x\n".repeat(200)).replace('\n', "\r\n");
    std::fs::write(folder.join("policy.yaml"), &ends).unwrap();
    soon("it does not say that it is different", || {
        b.open("/policy/host-a");
        b.act(json!({ "op": "elements", "at": "#differs" })) == json!(1)
    });
    b.click("#folder");
    b.click("#propose");
    b.act(json!({ "op": "tap", "at": ".actions button.go" }));
    b.phase("succeeded");
    assert_eq!(std::fs::read_to_string(w.dir.join("host-a/policy.yaml")).unwrap(), ends);
    std::fs::write(folder.join("policy.yaml"), format!("{other}{}", "# y\n".repeat(400))).unwrap();
    soon("it does not count the lines that it leaves out", || {
        b.open("/policy/host-a");
        b.act(json!({ "op": "elements", "at": "#differs .diff div" })) == json!(300) && b.text("#differs").contains("líneas más")
    });
    // What is not a policy is not shown.
    std::fs::write(folder.join("policy.yaml"), "secret: 1\n").unwrap();
    soon("it does not say that it is not a policy", || {
        b.open("/policy/host-a");
        b.text("#differs").contains("no es una política válida")
    });
    assert!(!b.text("#differs").contains("secret"));
    b.no_problems();
}

/// The hub may not know the device of a host, and the page says so in the language of the person.
#[test]
#[ignore = "needs the browser image"]
fn the_page_says_that_the_device_is_not_known() {
    let w = with_list();
    let mut b = Browser::new(&w, "es-ES", true);
    // The host has no device that Tailscale knows, and the phone has.
    *w.device.lock().unwrap() = None;
    let terminal = Terminal::another(&w, "host-a");
    *w.device.lock().unwrap() = Some("phone-id");
    b.open(&format!("/pair#{}", terminal.secret));
    let seen = b.text("main");
    assert!(seen.contains("El hub no sabe desde qué dispositivo lo pide") && !seen.contains("unknown device"), "{seen}");
    b.no_problems();
}

/// Everything about passkeys, with one that already exists and a second host.
#[test]
#[ignore = "needs the browser image"]
fn one_passkey_for_every_host() {
    let w = with_list();
    let mut b = Browser::new(&w, "en-GB", true);
    b.open("/");
    assert!(b.text("main").contains("Create your passkey first"));
    b.shot("6-first-visit");
    enroll(&w, &mut b);
    b.open("/");
    assert!(!b.text("main").contains("Create your passkey first"));

    // The same one on another host, without creating anything.
    let terminal = Terminal::another(&w, "host-b");
    b.open(&format!("/pair#{}", terminal.secret));
    assert!(b.text("h1").contains("Trust your passkey on host-b?"));
    b.click("button.go");
    b.phase("added");
    assert!(terminal.end().0);

    // It cannot be created twice on the same phone.
    b.open("/passkey");
    b.click("button.go");
    b.act(json!({ "op": "status", "has": "You already have a passkey" }));
    b.open("/pair#nothing");
    assert!(b.text("h1").contains("no longer works"));

    b.open("/");
    assert!(b.text(".recent .yes").contains("host-b"));
    let history = b.text(".recent");
    assert!(history.contains("host-b") && history.contains("From my-phone") && history.contains("Passkey created"), "{history}");
    b.shot("8-history");
    b.open("/settings");
    assert!(b.text("main").contains("Connected"));
    assert!(b.text(".passkey").contains("my-phone"));
    b.shot("7-settings");
    b.click(".passkey button");
    b.act(json!({ "op": "text", "at": ".passkey [role=status]:not(:empty)" }));
    assert!(b.text(".passkey").contains("every host") && b.text(".passkey").contains("Works on host-a, host-b"));
    b.shot("7-remove");
    // Without the face or the finger, nothing happens.
    b.act(json!({ "op": "refuseOnce" }));
    b.click(".passkey button");
    b.act(json!({ "op": "has", "at": ".passkey [role=status]", "text": "was not used" }));
    assert!(w.passkeys_on("host-b").contains("my-phone"));
    b.click(".passkey button");
    b.act(json!({ "op": "gone", "at": ".passkey" }));
    assert!(b.text(".gone").contains("No host accepts it any more"));
    b.shot("7-removed");
    assert!(!w.passkeys_on("host-a").contains("my-phone") && !w.passkeys_on("host-b").contains("my-phone"));
}

/// Somebody creates a passkey and leaves before checking it. It is not lost.
#[test]
#[ignore = "needs the browser image"]
fn a_passkey_that_was_not_checked_can_be_finished_later() {
    let w = with_list();
    let mut b = Browser::new(&w, "en-GB", true);
    let saved =
        |w: &World| std::fs::read_to_string(w.dir.join("data/passkeys.json")).unwrap_or_default().matches("created_at").count();
    b.open("/passkey");
    b.click("button.go");
    b.phase("unfinished");
    assert!(b.text("main").contains("does not work yet"));
    b.shot("A-unfinished");
    b.open("/");
    assert_eq!(saved(&w), 0);

    // The settings remember it, and it goes on where it was.
    b.open("/settings");
    assert!(b.text(".half").contains("Unfinished passkey"));
    assert!(b.text(".source").contains("Source code"));
    assert_eq!(b.act(json!({ "op": "elements", "at": ".source a[href='https://github.com/andreub/nedry']" })), 1);
    b.shot("A-settings");
    b.click(".half a.go");
    b.phase("unfinished");
    b.act(json!({ "op": "refuseOnce" }));
    b.click("button.go");
    b.act(json!({ "op": "status", "has": "was not used" }));
    b.click("button.go");
    b.phase("created");
    assert_eq!(saved(&w), 1);
    b.open("/settings");
    assert!(b.text(".passkey").contains("my-phone"));
    assert_eq!(b.act(json!({ "op": "elements", "at": ".half" })), 0);

    // Or it is discarded, from any of both pages.
    for (page, button) in [("/settings", ".half button"), ("/passkey", ".actions a.button")] {
        b.open("/passkey?another");
        b.click("button.go");
        b.phase("unfinished");
        b.open(page);
        b.click(button);
        b.open("/settings");
        assert_eq!(b.act(json!({ "op": "elements", "at": ".half" })), 0, "{page}");
    }
    assert_eq!(saved(&w), 1);
    b.no_problems();
}

/// Changing the passkey without the terminals, and never being left out.
#[test]
#[ignore = "needs the browser image"]
fn the_settings_say_where_nobody_can_approve() {
    let w = with_list();
    for host in ["host-a", "host-b"] {
        std::fs::write(w.dir.join(host).join("approvers.yaml"), "{}\n").unwrap();
    }
    let mut b = Browser::new(&w, "en-GB", true);
    enroll(&w, &mut b);
    let start = std::time::Instant::now();
    while !String::from_utf8(w.call(None, "GET", "/settings", b"").1).unwrap().contains(r#""passkeys":[],"policy""#) {
        assert!(start.elapsed() < PATIENCE);
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    b.open("/settings");
    let nobody = b.text(".host.nobody");
    assert!(nobody.contains("host-b") && nobody.contains("No passkey"), "{nobody}");
    assert!(nobody.contains("sudo nedry approver add admin"), "{nobody}");
    // The only one of host-a has no button to remove it, and says why.
    assert!(b.text(".passkey").contains("You cannot remove it: it is the only one on host-a"));
    assert_eq!(b.act(json!({ "op": "elements", "at": ".passkey button" })), 0);
    b.shot("9-nobody");

    // Another one on the same phone, that the first one accepts.
    b.click("a.more");
    b.click("button.go");
    b.act(json!({ "op": "has", "at": "button.go", "text": "Check it and use it on all" }));
    assert!(b.text("main").contains("able to approve on host-a."));
    b.shot("9-check-and-use");
    // One tap and two signatures. Without the second one it is saved, but no host takes it, and the page offers it again.
    b.act(json!({ "op": "refuseOnce", "after": 1 }));
    b.click("button.go");
    b.phase("spread");
    assert!(!w.passkeys_on("host-a").contains("my-phone-2"));
    b.click("button.go");
    b.phase("created");
    assert!(b.text("main").contains("Works on host-a."));
    assert!(w.passkeys_on("host-a").contains("my-phone-2"));
    // And with both, it is all done.
    b.open("/passkey?another");
    b.click("button.go");
    b.act(json!({ "op": "has", "at": "button.go", "text": "Check it and use it on all" }));
    b.click("button.go");
    b.phase("created");
    b.shot("9-spread-done");
    let print = w.passkeys_on("host-a").lines().last().unwrap().split('\t').nth(2).unwrap().to_owned();
    assert!(w.passkeys_on("host-a").contains("my-phone-3"));
    b.open("/settings");
    assert!(b.text(".passkey:nth-of-type(3)").contains(&print));
    b.click(".passkey:nth-of-type(3) button");
    b.act(json!({ "op": "has", "at": ".passkey:nth-of-type(3)", "text": "stops working" }));
    b.click(".passkey:nth-of-type(3) button");
    b.act(json!({ "op": "gone", "at": ".passkey:nth-of-type(3)" }));
    assert_eq!(b.act(json!({ "op": "elements", "at": ".passkey button" })), 2, "both can go");

    // Whoever leaves it for later has it in the settings.
    let third = SoftKey::new();
    assert_eq!(w.register(&third), 200);
    let new = ".passkey:nth-of-type(3)";
    b.act(json!({ "op": "has", "at": new, "text": "No host accepts it yet" }));
    b.click(&format!("{new} button"));
    b.act(json!({ "op": "has", "at": new, "text": "able to approve on host-a" }));
    b.click(&format!("{new} button"));
    b.act(json!({ "op": "has", "at": new, "text": "Works on host-a" }));
    assert!(w.passkeys_on("host-a").contains("my-phone-3"));
    assert_eq!(w.forget(&third.id, &third), 200);
    b.act(json!({ "op": "gone", "at": new }));

    // Without host-b, only host-a is there.
    b.click(".host.nobody button");
    b.act(json!({ "op": "has", "at": ".host.nobody", "text": "until you add it again" }));
    b.click(".host.nobody button");
    b.act(json!({ "op": "gone", "at": ".host.nobody" }));
    assert_eq!(b.act(json!({ "op": "elements", "at": ".host" })), 1);
    b.click(".host summary");
    b.act(json!({ "op": "has", "at": ".host[open]", "text": "Approved with the passkey of my-phone, my-phone" }));
    b.shot("9-host");

    b.click(".passkey button");
    b.act(json!({ "op": "text", "at": ".passkey [role=status]:not(:empty)" }));
    b.click(".passkey button");
    b.act(json!({ "op": "has", "at": ".gone", "text": "No host accepts it any more" }));
    // Without loading the page again, the one that is left says that it cannot go, and has no button.
    assert!(b.text(".passkey").contains("You cannot remove it: it is the only one on host-a"));
    assert_eq!(b.act(json!({ "op": "elements", "at": ".passkey button" })), 0);
    b.shot("9-last");
    assert_eq!(w.passkeys_on("host-a").lines().count(), 1);
    b.no_problems();
}

/// A phone keeps a page open for days, also while the hub is updated.
#[test]
#[ignore = "needs the browser image"]
fn an_open_list_of_an_older_hub_loads_itself_again() {
    let w = with_list();
    let mut b = Browser::new(&w, "en-GB", true);
    b.open("/");
    assert_eq!(b.act(json!({ "op": "oldPage" })), 2, "the old one, the new one, and no more");
    assert!(b.text("main").contains("Nothing is waiting"));
    b.no_problems();
}

/// Any page loads again when it is pulled down, and never in the middle of an answer.
#[test]
#[ignore = "needs the browser image"]
fn pulling_down_loads_the_page_again() {
    let mut w = with_list();
    let mut b = Browser::new(&w, "es-ES", true);
    let pull = |b: &mut Browser, by: i32| b.act(json!({ "op": "pull", "by": by }));
    enroll(&w, &mut b);
    let asked = w.ask("host-a", &["--", "echo", "hello"]);
    let request = format!("/r/{}", asked.id);
    for path in ["/", "/settings", "/policy/host-a", "/passkey", "/pair", &request, "/r/nothing"] {
        b.open(path);
        let seen = pull(&mut b, 300);
        assert_eq!((&seen["state"], &seen["says"]), (&json!("loading"), &json!("Cargando…")), "{path}");
        assert_eq!(seen["pulled"], 1, "{path}");
        b.act(json!({ "op": "loadedAgain" }));
    }

    // Not enough, to the other side, on the buttons of a request, or when it is not at the top.
    b.open(&request);
    let seen = pull(&mut b, 80);
    assert!(seen["pulled"].as_f64().is_some_and(|p| p > 0.0 && p < 1.0), "{seen}");
    assert_eq!(seen["state"], "");
    assert_eq!(pull(&mut b, -100)["pulled"], 0);
    assert_eq!(b.act(json!({ "op": "pull", "at": ".dock .no", "by": 300 }))["state"], json!(""));
    assert_eq!(b.act(json!({ "op": "stayed" })), true);
    b.act(json!({ "op": "height", "is": 300 }));
    assert!(b.act(json!({ "op": "scroll", "to": 60 })).as_f64().is_some_and(|y| y > 0.0));
    assert_eq!(b.act(json!({ "op": "pull", "at": ".bar", "by": 50 }))["pulled"], 0);
    b.act(json!({ "op": "height", "is": 852 }));
    b.act(json!({ "op": "scroll", "to": 0 }));

    // While the phone asks for the passkey it does nothing, and after that it works again.
    b.act(json!({ "op": "openQuestion" }));
    b.click("button.go");
    b.act(json!({ "op": "has", "at": ".status", "text": "" }));
    assert_eq!(pull(&mut b, 300)["pulled"], 0);
    assert_eq!(b.act(json!({ "op": "stayed" })), true);
    b.act(json!({ "op": "closeQuestion" }));
    b.act(json!({ "op": "text", "at": "button.go:not([disabled])" }));
    assert_eq!(pull(&mut b, 300)["state"], "loading");
    b.act(json!({ "op": "loadedAgain" }));
    b.click("button.go");
    b.phase("succeeded");
    asked.end();
    b.no_problems();

    // Without the hub, the page stays and says it.
    b.open("/settings");
    w.stop_hub();
    pull(&mut b, 300);
    b.act(json!({ "op": "has", "at": ".pull", "text": "El hub no responde" }));
    b.shot("pull-lost");
    assert_eq!(b.act(json!({ "op": "stayed" })), true);
    w.start_hub();
}

/// The hub restarts while the pages are open on the phone.
#[test]
#[ignore = "needs the browser image"]
fn open_pages_survive_a_restart_of_the_hub() {
    let mut w = with_list();
    let mut b = Browser::new(&w, "en-GB", true);
    enroll(&w, &mut b);
    b.open("/");
    b.act(json!({ "op": "waiting", "is": 0 }));
    w.stop_hub();
    b.act(json!({ "op": "status", "has": "No connection" }));
    w.start_hub();
    let asked = w.ask_when_ready("host-a", &["--", "echo", "after"]);
    b.act(json!({ "op": "waiting", "is": 1 }));
    b.click(".item.ask");
    b.act(json!({ "op": "text", "at": ".dock" }));
    w.stop_hub();
    w.start_hub();
    w.published(&asked.id);
    b.click("button.go");
    b.phase("succeeded");
    assert_eq!(asked.end().stdout, "after\n");
}

/// What the page says when the other side goes away before the tap.
#[test]
#[ignore = "needs the browser image"]
fn the_page_says_when_nobody_waits_any_more() {
    let w = with_list();
    let mut b = Browser::new(&w, "es-ES", true);
    enroll(&w, &mut b);
    let mut asked = w.ask("host-a", &["--", "true"]);
    b.open(&format!("/r/{}", asked.id));
    asked.child.kill().unwrap();
    asked.child.wait().unwrap();
    b.phase("cancelled");
    assert!(b.text(".lamp").contains("Cancelada"));
    assert_eq!(b.act(json!({ "op": "elements", "at": ".actions button:not([hidden])" })), 0);

    let terminal = Terminal::another(&w, "host-b");
    b.open(&format!("/pair#{}", terminal.secret));
    drop(terminal);
    b.click("button.go");
    b.act(json!({ "op": "slowStatus", "has": "Nadie contesta" }));
    assert_eq!(b.act(json!({ "op": "elements", "at": "button.go:not([hidden])" })), 0);
    b.open("/");
    assert!(!b.text("main").contains("host-b"));
    // The logo leads to the list from every page, and the title of the page is not the name of the app again.
    for path in ["/settings", "/passkey", "/pair"] {
        b.open(path);
        assert!(!b.text(".bar").contains("Nedry"));
        b.click(".brand");
        b.act(json!({ "op": "waiting", "is": 0 }));
    }
}

/// The page of the host has the time of the device that shows it, and no script but its own.
#[test]
#[ignore = "needs the browser image"]
fn the_page_of_the_host_has_the_time_of_the_device() {
    let mut w = with_list();
    w.stop_host("host-a");
    let (view, config) = (w.dir.join("view"), w.dir.join("host-a/nedryd.yaml"));
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, format!("{text}view_dir: \"{}\"\n", view.display())).unwrap();
    w.start_host("host-a");
    let asked = w.ask("host-a", &["--", "true"]);
    let page = std::fs::read_to_string(view.join(format!("{}.html", asked.id))).unwrap();
    w.deny(&asked.id);
    asked.end();
    let mut b = Browser::new(&w, "es-ES", true);
    let (from, to) = (page.find("<time").unwrap(), page.find("</time>").unwrap());
    let at = |utc: &str| {
        let iso = utc.replace(' ', "T");
        format!("{}<time datetime=\"{iso}Z\">{utc} UTC{}", &page[..from], &page[to..])
    };
    let mut shown = |html: &str, zone: &str| b.act(json!({ "op": "hostPage", "html": html, "zone": zone }));
    for (utc, zone, local) in [
        ("2027-01-02 10:54:59", "America/New_York", "5:54:59"),
        ("2027-07-02 10:54:59", "America/New_York", "6:54:59"),
        ("2027-01-02 10:54:59", "Asia/Tokyo", "7:54:59"),
    ] {
        let seen = shown(&at(utc), zone);
        let text = seen["text"].as_str().unwrap();
        assert!(text.contains(&format!("{utc} UTC (")) && text.contains(local), "{zone}: {text}");
    }
    // Something that got in does not run, and the time still does.
    let bad = "<script>document.title = 'bad'</script><img src=x onerror=\"document.title = 'bad'\"></dl>";
    let seen = shown(&page.replacen("</dl>", bad, 1), "Asia/Tokyo");
    assert!(seen["title"].as_str().unwrap().starts_with("host-a") && seen["text"].as_str().unwrap().contains("UTC ("), "{seen}");
}

/// Adding again a host that has the passkey: the page says that nothing changed, and nothing is notified.
#[test]
#[ignore = "needs the browser image"]
fn adding_the_same_host_again_changes_nothing() {
    let w = with_list();
    let mut b = Browser::new(&w, "es-ES", true);
    enroll(&w, &mut b);
    let events = |b: &mut Browser| {
        b.open("/");
        b.act(json!({ "op": "elements", "at": ".event" }))
    };
    let before = events(&mut b);
    let terminal = Terminal::another(&w, "host-a");
    b.open(&format!("/pair#{}", terminal.secret));
    b.click("button.go");
    b.phase("known");
    assert!(b.text("main").contains("no ha cambiado nada") && b.text(".title").contains("ya se fiaba de ti"));
    assert!(terminal.end().1.contains("Nothing changed"));
    assert_eq!(events(&mut b), before);
    b.no_problems();
}

/// The colour says the state: the same in the list and on the page of the request, from the start to the end.
#[test]
#[ignore = "needs the browser image"]
fn the_colour_is_the_state_on_every_page() {
    let w = with_list();
    let mut b = Browser::new(&w, "es-ES", true);
    let colour = |b: &mut Browser, at: &str| b.act(json!({ "op": "colour", "at": at })).as_str().unwrap().to_owned();
    let mut seen = std::collections::BTreeSet::new();
    let ends: [(&str, &[&str]); 4] =
        [("denied", &["true"]), ("failed", &["false"]), ("succeeded", &["true"]), ("cancelled", &["true"])];
    for (phase, command) in ends {
        let mut asked = w.ask("host-a", &[&["--"], command].concat());
        b.open("/");
        let list = colour(&mut b, ".item.ask .lamp");
        b.open(&format!("/r/{}", asked.id));
        assert_eq!(colour(&mut b, "main > .lamp"), list, "waiting");
        seen.insert(list);
        match phase {
            "denied" => w.deny(&asked.id),
            "cancelled" => asked.child.kill().unwrap(),
            _ => w.approve(&asked.id),
        }
        b.phase(phase);
        b.shot(&format!("a-{phase}"));
        assert!(seen.insert(colour(&mut b, "main > .lamp")), "{phase} looks like another state");
        asked.child.wait().unwrap();
    }
    b.no_problems();
}

/// An update says from which version to which one, but only the updater itself is called an update, and its command is there too.
#[test]
#[ignore = "needs the browser image"]
fn each_kind_of_request_says_what_it_is() {
    let updater = std::path::Path::new("/usr/local/sbin/nedry-update");
    if !updater.exists() {
        std::fs::write(updater, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(updater, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    }
    let w = with_list();
    let fake = w.home(BOT).join("nedry-update");
    std::fs::copy(updater, &fake).unwrap();
    let mut b = Browser::new(&w, "es-ES", true);
    let update = w.ask("host-a", &["--reason", "Versión nueva", "--", "/usr/local/sbin/nedry-update", "9.8.7"]);
    b.open("/");
    let now = env!("CARGO_PKG_VERSION");
    for at in [".item.ask", "main"] {
        let seen = b.text(at);
        for part in ["Actualizar Nedry", now, "9.8.7", "Versión nueva", "bot@host-a", "root@host-a"] {
            assert!(seen.contains(part), "{part:?} is not in {seen}");
        }
        b.shot("k-update-list");
        b.open(&format!("/r/{}", update.id));
    }
    assert!(b.text(".what .cmd").ends_with("/nedry-update 9.8.7"));
    assert_eq!(b.act(json!({ "op": "elements", "at": ".below:not([hidden])" })), json!(0), "everything is in view");
    b.shot("k-update");
    b.click(".fold summary");
    let details = b.text(".facts");
    for part in ["Carpeta:", w.home(BOT).to_str().unwrap(), "quien lo pide puede cambiarla", "Variables:", "ninguna", "Regla:"] {
        assert!(details.contains(part), "{part:?} is not in {details}");
    }
    assert!(!b.text(".warn").contains("Quien lo pide"), "nothing reads that folder");
    b.shot("k-details");
    w.deny(&update.id);
    update.end();
    for other in [&[fake.to_str().unwrap(), "9.8.7"][..], &["/usr/local/sbin/nedry-update", "9.8.7", "--undo"]] {
        let asked = w.ask("host-a", &[&["--"], other].concat());
        b.open(&format!("/r/{}", asked.id));
        assert_eq!(b.text(".kind h2"), "Ejecutar un comando");
        w.deny(&asked.id);
        asked.end();
    }

    // Variables are open, and the page says when they do not fit. A strange folder is a warning too.
    let odd = w.home(BOT).join("a\u{202e}b");
    std::fs::create_dir(&odd).unwrap();
    let long = |name: &str| format!("{name}={}", "x".repeat(200 - name.len()));
    let (a, z, l, d) = (long("LC_ALL"), long("TZ"), long("LANG"), long("DEBIAN_FRONTEND"));
    let asked = w.ask(
        "host-a",
        &["--dir", odd.to_str().unwrap(), "--env", &a, "--env", &z, "--env", &l, "--env", &d, "--step", "true", "--step", "true"],
    );
    b.open(&format!("/r/{}", asked.id));
    assert!(b.text(".warn").contains("caracteres invisibles"));
    b.shot("k-variables");
    assert_eq!(b.text(".below"), "Hay más abajo");
    // As many times as it takes, and it never stays in the same place.
    for _ in 0..4 {
        if b.act(json!({ "op": "elements", "at": ".below:not([hidden])" })) == json!(1) {
            b.click(".below");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    b.act(json!({ "op": "gone", "at": ".below:not([hidden])" }));
    // In a very low window it goes on in small steps, and each one starts before the last one ended.
    for height in [420, 330] {
        b.act(json!({ "op": "height", "is": height }));
        b.open(&format!("/r/{}", asked.id));
        let mut steps = 0;
        while b.act(json!({ "op": "elements", "at": ".below:not([hidden])" })) == json!(1) {
            let step = b.act(json!({ "op": "further" }));
            let (moved, view) = (step["moved"].as_f64().unwrap(), step["view"].as_f64().unwrap());
            assert!(moved > 0.0, "it stays in the same place: {step}");
            assert!(step["red"] == json!(true) || moved < view.max(2.0), "it skips a part: {step}");
            steps += 1;
            assert!(steps < 300, "it never ends");
        }
        assert!(steps > 1, "the window is not low enough to try it");
    }
    b.act(json!({ "op": "height", "is": 852 }));
    w.deny(&asked.id);
    asked.end();

    // With a long command the warning is still in view, because it goes first.
    let long = "palabra ".repeat(120);
    let asked = w.ask("host-a", &["--", "sh", "-c", &format!("echo {long}")]);
    b.open(&format!("/r/{}", asked.id));
    assert_eq!(b.text(".below"), "Hay más abajo");
    b.shot("k-long");
    // In a window so low that it does not fit, the buttons say that there is a warning.
    b.act(json!({ "op": "height", "is": 330 }));
    b.open(&format!("/r/{}", asked.id));
    assert_eq!(b.text(".below"), "Hay un aviso más abajo");
    b.click(".below");
    b.act(json!({ "op": "gone", "at": ".below.red:not([hidden])" }));
    b.act(json!({ "op": "height", "is": 852 }));
    w.deny(&asked.id);
    b.phase("denied");
    asked.end();
    b.no_problems();
}

/// The numbers above the history choose what it shows, and every row opens its request.
#[test]
#[ignore = "needs the browser image"]
fn the_history_can_be_filtered_and_opened() {
    let mut w = with_list();
    let mut b = Browser::new(&w, "es-ES", true);
    // So that there is a host and a passkey in the history.
    enroll(&w, &mut b);
    let run = |command: &str, reason: &str, yes: bool| {
        let asked = w.ask("host-a", &["--reason", reason, "--", command]);
        if yes {
            w.approve(&asked.id)
        } else {
            w.deny(&asked.id)
        }
        asked.end();
    };
    run("true", "sale bien", true);
    run("false", "sale mal", true);
    run("true", "no la quiero", false);
    b.open("/");
    let rows = |b: &mut Browser| b.act(json!({ "op": "elements", "at": "a.old" }));
    assert_eq!(rows(&mut b), 3);
    for (filter, reason) in [("yes", "sale bien"), ("other", "sale mal"), ("no", "no la quiero")] {
        b.click(&format!("[data-filter={filter}]"));
        assert_eq!(rows(&mut b), 1, "{filter}");
        assert!(b.text("a.old").contains(reason));
        assert!(b.text(&format!("[data-filter={filter}]")).starts_with('1'));
    }
    // Hosts and passkeys have their own, so the numbers add up, also on a narrow phone.
    let number = |b: &mut Browser, filter: &str| -> u32 {
        b.text(&format!("[data-filter={filter}]")).split_whitespace().next().unwrap().parse().unwrap()
    };
    let parts: u32 = ["yes", "no", "other", "event"].iter().map(|f| number(&mut b, f)).sum();
    assert_eq!(number(&mut b, "all"), parts);
    b.click("[data-filter=event]");
    assert_eq!(rows(&mut b), 0);
    assert_eq!(b.act(json!({ "op": "elements", "at": ".event" })), json!(number(&mut b, "event")));
    b.act(json!({ "op": "width", "is": 320 }));
    b.text(".filters");
    b.shot("k-filter");
    b.act(json!({ "op": "width", "is": 393 }));
    // A change of the list keeps the keyboard where it was, and does not move the page.
    b.click("[data-filter=all]");
    for at in ["[data-filter=no]", "a.old:last-of-type"] {
        b.act(json!({ "op": "focus", "at": at }));
        let was = b.act(json!({ "op": "focused" }));
        let mut asked = w.ask("host-b", &["--", "true"]);
        b.act(json!({ "op": "waiting", "is": 1 }));
        let kept = b.act(json!({ "op": "focused" }));
        assert_eq!(kept, was);
        asked.child.kill().unwrap();
        asked.child.wait().unwrap();
        b.act(json!({ "op": "waiting", "is": 0 }));
    }
    b.click("[data-filter=no]");
    b.no_problems();
    // It is still there after the hub restarts, for its owner only, and a broken file does not stop it.
    let folder = w.dir.join("data/requests");
    // A thread of the hub writes them, so the last one may come after the page shows it.
    let limit = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::fs::read_dir(&folder).unwrap().flatten().filter(|f| f.path().extension().is_some_and(|e| e == "json")).count() < 5
    {
        assert!(std::time::Instant::now() < limit, "the hub did not write every request");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    w.stop_hub();
    let mode =
        |p: &std::path::Path| std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(p).unwrap().permissions()) & 0o777;
    let files: Vec<_> = std::fs::read_dir(&folder).unwrap().map(|f| f.unwrap().path()).collect();
    assert_eq!((mode(&folder), files.len()), (0o700, 5));
    assert!(files.iter().all(|f| mode(f) == 0o600));
    std::fs::write(folder.join(format!("{}.json", "A".repeat(43))), "{").unwrap();
    w.start_hub();
    w.connected();
    b.open("/");
    assert_eq!(rows(&mut b), 5);
    b.click("[data-filter=no]");
    b.click("a.old");
    b.phase("denied");
    assert!(b.text("main").contains("no la quiero") && b.text(".lamp").contains("Rechazada"));
    assert_eq!(b.act(json!({ "op": "elements", "at": ".dock:not([hidden])" })), json!(0), "nothing to press");
    assert!(b.text("footer").contains("Código") && !b.text("footer").contains("Caduca"), "it is over");
    b.click(".brand");
    b.act(json!({ "op": "text", "at": ".filters" }));
}

/// The page says where it runs, and where somebody asked for it.
#[test]
#[ignore = "needs the browser image"]
fn a_request_from_another_host_says_so() {
    let w = with_list();
    let rule = "  - {id: a, who: bot, from: host-a, can: any, run_as: [root], approval: required, approvers: [admin]}\n";
    std::fs::write(w.dir.join("host-b/policy.yaml"), format!("{POLICY}{rule}")).unwrap();
    let here = w.ask("host-b", &["--", "true"]);
    let mut b = Browser::new(&w, "es-ES", true);
    b.open(&format!("/r/{}", here.id));
    assert!(!b.text(".panel").contains("Según el hub"));
    w.deny(&here.id);
    here.end();
    let asked = w.ask("host-a", &["--on", "host-b", "--reason", "Actualizar", "--", "true"]);
    b.open("/");
    assert!(b.text(".item.ask").contains("bot@host-a"));
    b.open(&format!("/r/{}", asked.id));
    let text = b.text(".panel");
    assert!(text.contains("host-b") && text.contains("bot@host-a"), "{text}");
    assert_eq!(b.text("#from"), "Según el hub");
    b.shot("from-another-host");
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
    b.no_problems();
}

/// It ends tomorrow, so the page has to say the day too.
#[test]
#[ignore = "needs the browser image"]
fn a_request_that_waits_a_day_can_be_opened_and_approved() {
    let w = with_list();
    let slow = POLICY.replacen("approval: required", "wait_hours: 24\n    approval: required", 1);
    assert_ne!(slow, POLICY);
    std::fs::write(w.dir.join("host-a/policy.yaml"), slow).unwrap();
    for (language, end) in [("es-ES", "Caduca el "), ("en-US", "Expires on ")] {
        let asked = w.ask("host-a", &["--", "true"]);
        let mut b = Browser::new(&w, language, true);
        b.open(&format!("/r/{}", asked.id));
        let foot = b.text("footer");
        // A date and a time: 1/1/27, 12:30
        assert!(foot.contains(end) && foot.matches('/').count() == 2 && foot.contains(':'), "{foot}");
        w.approve(&asked.id);
        b.phase("succeeded");
        assert_eq!(asked.end().code, 0);
        b.no_problems();
    }
}

/// The whole way of a policy: written on the phone, compared by the host, signed, and used.
#[test]
#[ignore = "needs the browser image"]
fn a_policy_is_changed_from_the_phone() {
    let mut w = with_list();
    let mut b = Browser::new(&w, "es-ES", true);
    enroll(&w, &mut b);
    b.open("/policy/host-a");
    assert!(b.text("main").contains("policy: signed") && b.act(json!({ "op": "elements", "at": "textarea" })) == json!(0));
    w.sign_policies("host-a");
    let etc = w.dir.join("host-a");
    let args = ["approver", "policy", "admin", "my-phone", "on", "--config"];
    assert!(Command::new(binary("nedry")).args(args).arg(&etc).output().unwrap().status.success());

    b.open("/settings");
    b.click(".host[data-name=host-a] summary");
    b.click(".host[data-name=host-a] a.button");
    assert_eq!(b.act(json!({ "op": "value", "at": "#policy" })), json!(POLICY));
    assert_eq!(b.act(json!({ "op": "elements", "at": "#propose:disabled" })), json!(1), "nothing to propose yet");

    // The host explains what is wrong, and the draft is still there after leaving the page.
    let wanted = POLICY.replace("who: reviewer", "who: stranger").replace("reviewer-any", "stranger-any")
        + "  - {id: up, who: bot-2, can: updates, wait_hours: 24, run_as: [root], approval: required, approvers: [admin]}\n";
    b.act(json!({ "op": "fill", "at": "#policy", "text": wanted.replace("approval: required", "approval: never") }));
    b.click("#propose");
    b.act(json!({ "op": "has", "at": ".status", "text": "El servidor dice que no" }));
    assert!(b.text(".status pre").starts_with("policy.yaml: "));
    b.shot("P1-refused");
    b.act(json!({ "op": "fill", "at": "#policy", "text": wanted }));
    b.open("/policy/host-a");
    assert_eq!(b.act(json!({ "op": "value", "at": "#policy" })), json!(wanted));
    b.shot("P2-edit");
    b.click("#propose");
    b.act(json!({ "op": "has", "at": ".warn.gains", "text": "stranger pide ejecutar cualquier cosa como root" }));
    for text in ["bot-2 pide actualizar Nedry, y nada más", "bot-2 pide como root y espera tu respuesta hasta 24 h"] {
        b.act(json!({ "op": "has", "at": ".warn.gains", "text": text }));
    }
    assert!(b.text(".losses").contains("reviewer pide ejecutar cualquier cosa como root"));
    let view = b.act(json!({ "op": "attribute", "at": "#view", "name": "href" }));
    let file = view.as_str().unwrap().strip_prefix("https://view.example.com/").unwrap().to_owned();
    assert!(std::fs::read_to_string(w.dir.join("view-host-a").join(file)).unwrap().contains("<b>stranger</b>"));
    b.shot("P3-sign");
    // It gives permissions, so a tap is not enough.
    b.act(json!({ "op": "tap", "at": ".actions button.go" }));
    b.act(json!({ "op": "status", "has": "Mantenlo pulsado un segundo" }));
    assert_eq!(b.act(json!({ "op": "phaseNow" })), "pending");
    assert_eq!(std::fs::read_to_string(etc.join("policy.yaml")).unwrap(), POLICY);
    b.click(".actions button.go");
    b.phase("succeeded");
    b.act(json!({ "op": "has", "at": ".status", "text": "El servidor ya la usa" }));
    b.shot("P4-done");
    assert_eq!(std::fs::read_to_string(etc.join("policy.yaml")).unwrap(), wanted);

    // It is in the history as what it is, the draft is gone, and the earlier one can be loaded.
    b.open("/");
    b.act(json!({ "op": "has", "at": ".recent", "text": "Política nueva" }));
    b.shot("P5-home");
    b.open("/policy/host-a");
    assert_eq!(b.act(json!({ "op": "elements", "at": "#propose:disabled" })), json!(1));
    b.click("section:last-of-type button");
    assert_eq!(b.act(json!({ "op": "value", "at": "#policy" })), json!(POLICY));
    b.click("#discard");
    assert_eq!(b.act(json!({ "op": "value", "at": "#policy" })), json!(wanted));
    // One that only takes away needs one tap.
    let less = wanted.replace(", www-data", "");
    b.act(json!({ "op": "fill", "at": "#policy", "text": less }));
    b.click("#propose");
    b.act(json!({ "op": "has", "at": ".losses", "text": "www-data" }));
    b.act(json!({ "op": "tap", "at": ".actions button.go" }));
    b.phase("succeeded");
    assert_eq!(std::fs::read_to_string(etc.join("policy.yaml")).unwrap(), less);
    // The browser writes down the "no" of the host as an error, and nothing else.
    let problems = b.act(json!({ "op": "problems" }));
    assert!(problems.as_array().unwrap().len() == 1 && problems[0].as_str().unwrap().contains("422"), "{problems}");
}

/// With the requesters in the policy there is no box for `requesters.yaml`, and the phone sends none.
#[test]
#[ignore = "needs the browser image"]
fn a_policy_with_its_requesters_in_it_is_changed_from_the_phone() {
    let mut w = with_list();
    // The host starts with one file, so that the hub has this version.
    w.stop_host("host-a");
    let etc = w.dir.join("host-a");
    let one = POLICY.replacen(
        "rules:\n",
        "requesters:\n  bot:\n    user: \"1002\"\n  reviewer:\n    user: \"1003\"\n  stranger:\n    user: \"1004\"\nrules:\n",
        1,
    );
    std::fs::write(etc.join("policy.yaml"), &one).unwrap();
    std::fs::remove_file(etc.join("requesters.yaml")).unwrap();
    w.start_host("host-a");
    w.connected();

    let mut b = Browser::new(&w, "es-ES", true);
    enroll(&w, &mut b);
    w.sign_policies("host-a");
    let args = ["approver", "policy", "admin", "my-phone", "on", "--config"];
    assert!(Command::new(binary("nedry")).args(args).arg(&etc).output().unwrap().status.success());
    b.open("/policy/host-a");
    assert_eq!(b.act(json!({ "op": "elements", "at": "section[hidden] #requesters" })), json!(1), "no file, no box");
    assert_eq!(b.act(json!({ "op": "value", "at": "#policy" })), json!(one));
    let wanted = one.replace("who: reviewer", "who: stranger").replace("reviewer-any", "stranger-any");
    b.act(json!({ "op": "fill", "at": "#policy", "text": wanted }));
    b.click("#propose");
    b.act(json!({ "op": "has", "at": ".warn.gains", "text": "stranger pide ejecutar cualquier cosa como root" }));
    // Only the policy is on the page that signs it.
    assert_eq!(b.act(json!({ "op": "elements", "at": ".fold" })), json!(1));
    b.click(".actions button.go");
    b.phase("succeeded");
    assert_eq!(std::fs::read_to_string(etc.join("policy.yaml")).unwrap(), wanted);
    assert!(!etc.join("requesters.yaml").exists());
}

/// An iPhone does not remove a new notification, so the page asks again. The hub hears what each browser can do.
#[test]
#[ignore = "needs the browser image"]
fn the_page_removes_the_notification_later_too() {
    let w = with_list();
    let mut b = Browser::new(&w, "en-GB", true);
    b.act(json!({ "op": "countTidy" }));
    let push = w.push.as_ref().unwrap();
    b.act(json!({ "op": "pretendPush", "endpoint": format!("https://localhost:{}/sub", push.port) }));
    b.open("/settings");
    b.click("#push");
    b.act(json!({ "op": "text", "at": "#push[aria-checked=true]" }));
    let asked = w.ask("host-a", &["--", "true"]);
    b.open(&format!("/r/{}", asked.id));
    assert_eq!(b.act(json!({ "op": "tidied" })), json!([0, 0]), "nothing was answered yet");
    b.click("button.no");
    b.phase("denied");
    asked.end();
    // Right after the answer, 31 seconds later, and each time that the page comes back.
    assert_eq!(b.act(json!({ "op": "tidied" })), json!([2, 3]));

    let mac =
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Safari/605.1.15";
    let iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148";
    let apple = "https://web.push.apple.com/x";
    for (agent, touch, endpoint, closes) in [
        (mac, 0, apple, "never"),
        (mac, 5, apple, "later"),
        (iphone, 5, apple, "later"),
        (mac, 0, "https://fcm.googleapis.com/x", "now"),
    ] {
        let said = b.act(json!({ "op": "says", "agent": agent, "touch": touch, "endpoint": endpoint }));
        assert_eq!(said, closes, "{agent} {touch} {endpoint}");
    }
}

/// The settings say which version each host has, and what to update when it does not work with the hub.
#[test]
#[ignore = "needs the browser image"]
fn the_settings_show_the_version_of_each_host() {
    let mut w = with_list();
    w.connected();
    // From now on only the test talks in the name of host-b.
    w.stop_host("host-b");
    let mut client = w.client(Some(w.token("host-b")));
    let mut say = |says: Option<&str>| {
        client.says = says.map(|s| (nedry_core::PROTOCOL_HEADER, s.to_owned()));
        let mut conn = client.connect(std::time::Duration::from_secs(5)).unwrap();
        client.send(&mut conn, "POST", "/api/v1/ping", b"", 1024).unwrap().status
    };
    let mut b = Browser::new(&w, "en-GB", true);
    assert_eq!(say(None), 200);
    b.open("/settings");
    assert!(b.text("main").contains(&format!("This hub has Nedry {}.", env!("CARGO_PKG_VERSION"))));
    assert_eq!(b.act(json!({ "op": "elements", "at": ".host.nobody" })), 0);
    b.click("[data-name=host-a] summary");
    assert!(b.text("[data-name=host-a]").contains(&format!("Nedry {}", env!("CARGO_PKG_VERSION"))));
    b.click("[data-name=host-b] summary");
    assert!(b.text("[data-name=host-b]").contains("Nedry 0.2.0 or older. Older than the hub: it works"));

    assert_eq!(say(Some("9 9 9.0.0")), 426);
    b.open("/settings");
    let broken = b.text(".host.nobody");
    assert!(broken.contains("host-b") && broken.contains("Not compatible") && broken.contains("Nedry 9.0.0"), "{broken}");
    assert!(broken.contains("Update the hub"), "{broken}");
    b.shot("B-versions");
}

/// A hub that takes pushes. The keeper is not needed to show them.
fn with_github() -> World {
    let mut w = with_list();
    w.stop_hub();
    let file = w.dir.join("hub.yaml");
    std::fs::write(&file, std::fs::read_to_string(&file).unwrap() + "keeper: {level: apart}\n").unwrap();
    w.start_hub();
    w
}

/// In the name of a host that has no systemd here: a request of a push for the page.
fn show_push(w: &World, passkey: &str, branch: &str, change: impl FnOnce(&mut Value)) -> String {
    let id = |n: &str| n.repeat(40);
    let mut push = json!({
        "v": 1, "id": nedry_core::random_id().unwrap(), "host": "host-b", "requester": { "uid": BOT, "name": "bot" },
        "repo": "github:example/web", "branch": branch, "old": id("1"), "new": id("2"), "pack_sha256": "00", "pack_bytes": 900,
        "look": {
            "commits": [{ "id": id("2"), "author": "Bot", "subject": "Corrige el acceso" }, { "id": id("3"), "author": "Bot", "subject": "Añade una prueba" }],
            "commits_total": 2,
            "files": [{ "change": "M", "path": "src/login.js" }, { "change": "A", "path": "test/login.js" }, { "change": "D", "path": "old.js" }],
            "files_total": 3, "advances": true, "older_missing": false, "workflows": false
        },
        "reason": "El acceso falla con espacios", "rule": "bot-push", "created_at": now(), "expires_at": now() + 200
    });
    change(&mut push);
    let client = w.client(Some(w.token("host-b")));
    let mut conn = client.connect(std::time::Duration::from_secs(5)).unwrap();
    let credentials = [(nedry_core::CREDENTIALS_HEADER, passkey)];
    let body = serde_json::to_vec(&push).unwrap();
    let answer = client.send_with(&mut conn, "POST", "/api/v1/pushes", &credentials, &body, 1024).unwrap();
    assert_eq!(answer.status, 200);
    push["id"].as_str().unwrap().to_owned()
}

#[test]
#[ignore = "needs the browser image"]
fn a_push_shows_its_commits_and_files() {
    let mut w = with_github();
    w.connected();
    w.stop_host("host-b");
    // What a host does all the time: without it there is nobody to give the answer to.
    let client = w.client(Some(w.token("host-b")));
    let (_, mut stream) =
        client.open_stream(client.connect(std::time::Duration::from_secs(30)).unwrap(), "/api/v1/stream?started=true").unwrap();
    let mut b = Browser::new(&w, "es-ES", true);

    let token = w.token("host-b");
    let end = |id: &str| {
        w.deny(id);
        let said =
            w.call(Some(token.clone()), "POST", &format!("/api/v1/requests/{id}/result"), br#"{"state":"denied","exit":null}"#);
        assert_eq!(said.0, 200);
    };

    let id = show_push(&w, &w.key.id, "bot/acceso", |_| {});
    b.open("/");
    let seen = b.text(".item.ask");
    for part in ["Subir a GitHub", "bot@host-b", "example/web", "bot/acceso", "El acceso falla con espacios"] {
        assert!(seen.contains(part), "{part:?} is not in {seen}");
    }
    b.shot("g-list");
    b.click(".item.ask");
    b.phase("pending");
    let seen = b.text("main");
    for part in [
        "Subir a GitHub",
        "2 commits",
        "Corrige el acceso",
        "Añade una prueba",
        "src/login.js",
        "borrado",
        "Solo se ven los nombres, no lo que cambia dentro",
        "example/web",
        "bot/acceso",
    ] {
        assert!(seen.contains(part), "{part:?} is not in {seen}");
    }
    assert!(!seen.contains("github:") && !seen.contains("La rama es nueva"), "{seen}");
    assert_eq!(b.act(json!({ "op": "elements", "at": ".warn, .hold" })), json!(0), "nothing special, so a tap is enough");
    b.shot("g-push");
    end(&id);
    b.phase("denied");
    assert!(b.text(".status").contains("No se ha subido nada"));

    // What deserves a second look is red, and has to be held.
    let id = show_push(&w, &w.key.id, "bot/acceso", |p| {
        p["look"]["advances"] = json!(false);
        p["look"]["workflows"] = json!(true);
        p["look"]["files_total"] = json!(1500);
        p["look"]["commits"][0]["subject"] = json!("<img src=x onerror=alert(1)> a\u{202e}b");
        p["reason"] = json!("");
    });
    b.open(&format!("/r/{id}"));
    let warned = b.text(".warn");
    for part in ["puede perderse parte de la rama", "workflows de GitHub", "demasiado grande", "caracteres invisibles"] {
        assert!(warned.contains(part), "{part:?} is not in {warned}");
    }
    assert!(b.text(".commits").contains("<img src=x onerror=alert(1)> aU+202Eb"));
    assert_eq!(b.act(json!({ "op": "elements", "at": "main img:not([alt])" })), json!(0));
    assert_eq!(b.act(json!({ "op": "elements", "at": ".hold" })), json!(1));
    let place = |b: &mut Browser, at: &str| b.act(json!({ "op": "top", "at": at })).as_f64().unwrap();
    assert!(place(&mut b, ".warn") < place(&mut b, ".who"), "the warnings go first");
    b.shot("g-warnings");
    end(&id);
    b.phase("denied");

    let id = show_push(&w, &w.key.id, "bot/nueva", |p| {
        p["old"] = Value::Null;
        p["look"]["advances"] = json!(false);
    });
    b.open(&format!("/r/{id}"));
    assert!(b.text(".target").contains("La rama es nueva") && b.text(".warn").contains("No parte de la rama principal"));
    end(&id);
    b.phase("denied");
    // A branch that goes away, and a tag: with a branch at that commit, and without one.
    let id = show_push(&w, &w.key.id, "bot/acceso", |p| {
        p["new"] = Value::Null;
        p["look"]["advances"] = json!(false);
        p["look"]["files"] = json!([]);
        p["look"]["files_total"] = json!(0);
        p["look"]["commits_total"] = json!(1);
        p["look"]["commits"].as_array_mut().unwrap().truncate(1);
    });
    b.open("/");
    assert!(b.text(".item.ask").contains("Borrar una rama en GitHub"));
    b.click(".item.ask");
    b.phase("pending");
    let seen = b.text("main");
    for part in ["Borrar una rama en GitHub", "bot/acceso", "Su último commit", "La rama desaparece"] {
        assert!(seen.contains(part), "{part:?} is not in {seen}");
    }
    assert!(!seen.contains("Archivos cambiados") && !seen.contains("No solo añade commits"), "{seen}");
    assert_eq!(b.act(json!({ "op": "elements", "at": ".hold" })), json!(1));
    b.shot("g-delete");
    end(&id);
    b.phase("denied");
    assert!(b.text(".status").contains("La rama sigue ahí"));
    for tip in [json!("main"), Value::Null] {
        let id = show_push(&w, &w.key.id, "refs/tags/v1.2.0", |p| {
            p["old"] = Value::Null;
            p["look"]["commits_total"] = json!(1);
            p["look"]["commits"].as_array_mut().unwrap().truncate(1);
            p["look"]["message"] = json!("Primera <b>versión</b>");
            if !tip.is_null() {
                p["look"]["tip"] = tip.clone();
            }
        });
        b.open(&format!("/r/{id}"));
        b.phase("pending");
        let seen = b.text("main");
        for part in ["Etiqueta nueva en GitHub", "v1.2.0", "El commit de la etiqueta", "Primera <b>versión</b>"] {
            assert!(seen.contains(part), "{part:?} is not in {seen}");
        }
        assert!(!seen.contains("refs/tags") && !seen.contains("La rama es nueva"), "{seen}");
        assert_eq!(seen.contains("Es el último commit de main"), !tip.is_null(), "{seen}");
        assert_eq!(seen.contains("No es el último commit de ninguna rama"), tip.is_null(), "{seen}");
        assert_eq!(b.act(json!({ "op": "elements", "at": ".hold" })), json!(u8::from(tip.is_null())));
        b.shot(if tip.is_null() { "g-tag-old" } else { "g-tag" });
        end(&id);
        b.phase("denied");
    }
    b.open("/");
    assert!(b.text(".recent").contains("example/web") && b.act(json!({ "op": "elements", "at": ".old.k-git" })) == json!(6));
    b.shot("g-history");

    // The signature of the page, with the passkey of this browser, is the one that the host asks for.
    enroll(&w, &mut b);
    let asked = w.ask("host-a", &["--", "id"]);
    let view: Value = serde_json::from_slice(&w.call(None, "GET", &format!("/api/v1/requests/{}", asked.id), b"").1).unwrap();
    let known: Vec<_> = view["credentials"].as_array().unwrap().iter().map(|c| c.as_str().unwrap()).collect();
    w.deny(&asked.id);
    asked.end();
    let id = show_push(&w, &known.join(","), "bot/acceso", |_| {});
    b.open(&format!("/r/{id}"));
    b.click("button.go");
    b.phase("answered");
    let answer = loop {
        let line = stream.read_line().unwrap();
        if line.contains("es256") && line.contains(&id) {
            break line;
        }
    };
    let bytes = w.look(&id).1;
    let answer: Value = serde_json::from_str(&answer).unwrap();
    let client_data = nedry_core::unb64(answer.pointer("/assertion/client_data").unwrap().as_str().unwrap()).unwrap();
    let challenge = serde_json::from_slice::<Value>(&client_data).unwrap()["challenge"].clone();
    assert_eq!(challenge, json!(nedry_core::b64(&nedry_core::challenge(nedry_core::PUSH_CONTEXT, &bytes))));
    b.no_problems();
}

/// The module of GitHub, from turning it on to a repository that the agent can use, with one approval on the usual page.
#[test]
#[ignore = "needs the browser image"]
fn the_module_of_github_from_the_phone() {
    let mut w = with_list();
    let mut b = Browser::new(&w, "es-ES", true);
    enroll(&w, &mut b);
    b.open("/settings");
    assert!(!b.text("main").contains("GitHub App"), "it is off, so nothing of it is there");

    w.sign_policies("host-a");
    let args = ["approver", "policy", "admin", "my-phone", "on", "--config"];
    assert!(Command::new(binary("nedry")).args(args).arg(w.dir.join("host-a")).output().unwrap().status.success());
    let git = w.dir.join("github");
    std::fs::create_dir_all(git.join("example/web.git")).unwrap();
    let api = nedry_testkey::github::Api::start(&w.dir.join("api"), &git, "localhost", 0);
    w.module(&api, "port: 9", false);
    b.open("/settings");
    for part in ["Nivel 1", "podría escribir sin tu aprobación", "no conoce ningún servidor", "sudo nedry keeper trust"] {
        assert!(b.text("main").contains(part), "{part:?} is not in {}", b.text("main"));
    }
    w.trust("host-a");
    b.open("/settings");
    b.act(json!({ "op": "has", "at": "main", "text": "Servidores en los que confía el keeper: host-a" }));
    b.shot("G1-settings");

    // The App: its key goes to the keeper, and the phone never sees it.
    b.act(json!({ "op": "app" }));
    b.click("a[href='/github']");
    b.phase("make");
    b.act(json!({ "op": "has", "at": "main", "text": "autor de cada push" }));
    b.shot("G2-app");
    b.click("button.go");
    b.phase("ready");
    b.shot("G3-ready");
    let asked = b.act(json!({ "op": "manifest" }));
    let wanted = json!({ "administration": "write", "pull_requests": "write", "contents": "read", "metadata": "read" });
    assert_eq!(asked["name"], "nedry-host-a-agents");
    assert_eq!((&asked["default_permissions"], &asked["public"]), (&wanted, &json!(false)));
    let to = b.act(json!({ "op": "attribute", "at": "a.go", "name": "href" }));
    assert_eq!(to, "https://github.com/apps/nedry-x/installations/new");
    // What comes back without having started here is not used.
    b.open("/github?code=the-code&state=other");
    b.phase("there");
    // Whoever left before choosing the repositories can go on.
    let to = b.act(json!({ "op": "attribute", "at": "a.go", "name": "href" }));
    assert_eq!(to, "https://github.com/apps/nedry-x/installations/new");
    assert_eq!(api.seen.lock().unwrap().iter().filter(|(what, _)| what.starts_with("POST")).count(), 1);
    // The owner gives it another name at GitHub: the button follows it, also when GitHub does not answer later.
    std::fs::write(w.dir.join("api/slug"), "nedry-other").unwrap();
    for fails in ["", "GET /app"] {
        if !fails.is_empty() {
            std::fs::write(w.dir.join("api/fails"), fails).unwrap();
        }
        b.open("/github");
        b.phase("there");
        let to = b.act(json!({ "op": "attribute", "at": "a.go", "name": "href" }));
        assert_eq!(to, "https://github.com/apps/nedry-other/installations/new", "{fails}");
    }
    std::fs::remove_file(w.dir.join("api/fails")).unwrap();
    let heard = api.seen.lock().unwrap().len();

    let ask = || {
        Command::new(binary("nedry"))
            .args(["access", "--reason", "Para arreglar el título", "github:example/web"])
            .env("NEDRY_SOCKET", w.socket("host-a", "bot"))
            .uid(BOT)
            .gid(BOT)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let open = |b: &mut Browser| {
        b.open("/");
        b.act(json!({ "op": "waiting", "is": 1 }));
        let seen = b.text(".item.ask");
        for part in ["Acceso a un repositorio", "example/web", "bot@host-a", "arreglar el título"] {
            assert!(seen.contains(part), "{part:?} is not in {seen}");
        }
        b.click(".item.ask");
        b.phase("pending");
    };
    let asked = ask();
    open(&mut b);
    let seen = b.text("main");
    for part in
        ["example/web", "bot@host-a", "arreglar el título", "bot/*", "Nunca podrá subir a la rama principal", "solo podrán leer"]
    {
        assert!(seen.contains(part), "{part:?} is not in {seen}");
    }
    assert!(b.text("button.go").contains("mantén pulsado"), "it gives something that stays");
    b.shot("G4-access");
    b.click("button.no");
    b.phase("denied");
    assert_eq!(asked.wait_with_output().unwrap().status.code(), Some(120));
    assert_eq!(api.seen.lock().unwrap().len(), heard, "GitHub heard nothing");

    let asked = ask();
    open(&mut b);
    b.click("button.go");
    b.phase("succeeded");
    b.shot("G5-done");
    let out = asked.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(std::fs::read_to_string(w.dir.join("host-a/policy.yaml")).unwrap().contains("github:example/web"));
    b.open("/");
    assert!(b.text(".recent").contains("arreglar el título"));
    b.no_problems();
}
