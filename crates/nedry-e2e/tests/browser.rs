//! The approval page in a real browser with a virtual passkey. It needs the browser image:
//!   ./dev.sh --browser cargo test -p nedry-e2e --test browser -- --ignored

mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use common::*;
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

/// `nedry approver add`, with the admin at the terminal.
struct Terminal {
    process: Child,
    output: BufReader<ChildStdout>,
    id: String,
}

impl Terminal {
    fn invite(w: &World, device: &str) -> Terminal {
        let mut process = Command::new(binary("nedry"))
            .args(["approver", "add", "admin", device, "--config", w.dir.join("host-a").to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = BufReader::new(process.stdout.take().unwrap());
        let id = line_with(&mut output, "/enroll/").rsplit('/').next().unwrap().to_owned();
        Terminal { process, output, id }
    }
    fn fingerprint(&mut self) -> String {
        line_with(&mut self.output, "exactly");
        self.output.read_line(&mut String::new()).unwrap();
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        line.trim().to_owned()
    }
    fn answer(mut self, text: &str) -> bool {
        writeln!(self.process.stdin.take().unwrap(), "{text}").unwrap();
        self.process.wait().unwrap().success()
    }
}

fn line_with(from: &mut impl BufRead, what: &str) -> String {
    loop {
        let mut line = String::new();
        assert!(from.read_line(&mut line).unwrap() > 0, "{what:?} not found");
        if line.contains(what) {
            return line.trim().to_owned();
        }
    }
}

fn enroll(w: &World, b: &mut Browser) {
    let mut terminal = Terminal::invite(w, "browser");
    b.open(&format!("/enroll/{}", terminal.id));
    b.shot("1-enroll");
    b.click("button.go");
    b.click("button.go");
    assert_eq!(b.text(".print"), terminal.fingerprint());
    b.shot("2-fingerprint");
    assert!(terminal.answer("yes"));
    b.phase("succeeded");
}

#[test]
#[ignore = "needs the browser image"]
fn from_a_new_passkey_to_an_approved_command() {
    let w = World::new();
    let mut b = Browser::new(&w, "es-ES", true);
    enroll(&w, &mut b);

    std::fs::write(w.home(BOT).join("deploy.sh"), "#!/bin/bash\nset -eu\necho \"Desplegando $1\"\n").unwrap();
    let asked = w.ask("host-a", &["--reason", "Publicar la corrección", "--", "bash", "deploy.sh", "web app"]);
    let page = b.open(&format!("/r/{}", asked.id));
    assert!(page["bytes"].as_u64().unwrap() < 100_000, "{page}");
    assert_eq!(b.text("h1"), "host-a");
    let seen = b.text("main");
    for part in [
        "bot quiere ejecutar como root",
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
    let w = World::new();
    let mut b = Browser::new(&w, "en-GB", true);
    b.act(json!({ "op": "dark" }));
    enroll(&w, &mut b);
    let asked = w.ask("host-a", &["--", "touch", "/etc/sudoers.d/x"]);
    b.open(&format!("/r/{}", asked.id));
    assert!(b.text("main").contains("It touches the security of the machine"));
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
    b.click("button.no:not([hidden])[type=button]:last-child");
    b.phase("denied");
    one.end();
    let one = w.ask("host-a", &["--", "echo", "uno<img src=x>"]);
    b.open("/");
    let two = w.ask("host-b", &["--step", "echo dos \u{202e}", "--step", "true"]);
    b.act(json!({ "op": "waiting", "is": 2 }));
    push.wait(2);
    b.open("/?next");
    b.act(json!({ "op": "waiting", "is": 2 }));
    let seen = b.text("main");
    for part in ["host-a", "'uno<img src=x>'", "host-b", "U+202E", "y 1 paso más", "Esperan tu respuesta"] {
        assert!(seen.contains(part), "{part:?} is not in {seen}");
    }
    assert_eq!(b.act(json!({ "op": "elements", "at": ".item img" })), 0);
    b.shot("7-list");
    b.click(&format!("a[href='/r/{}']", one.id));
    b.click("button.no");
    b.phase("denied");
    b.click(".brand");
    b.act(json!({ "op": "waiting", "is": 1 }));
    assert!(b.text(".recent").contains("Rechazada") && b.text(".recent").contains("Ya terminadas"));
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
    let w = World::new();
    let mut b = Browser::new(&w, "es-ES", false);
    let before = std::fs::read_to_string(w.dir.join("host-a/approvers.yaml")).unwrap();
    let terminal = Terminal::invite(&w, "browser");
    b.open(&format!("/enroll/{}", terminal.id));
    b.click("button.go");
    b.click("button.go");
    b.act(json!({ "op": "status", "has": "no pueden hacer la firma post-cuántica" }));
    assert_eq!(std::fs::read_to_string(w.dir.join("host-a/approvers.yaml")).unwrap(), before);
    let mut terminal = terminal;
    let _ = terminal.process.kill();
    let _ = terminal.process.wait();
}

#[test]
#[ignore = "needs the browser image"]
fn an_admin_who_does_not_say_yes_adds_nothing() {
    let w = World::new();
    let mut b = Browser::new(&w, "en-GB", true);
    let mut terminal = Terminal::invite(&w, "browser");
    b.open(&format!("/enroll/{}", terminal.id));
    b.click("button.go");
    b.click("button.go");
    terminal.fingerprint();
    assert!(!terminal.answer("no"));
    b.phase("rejected");
    assert!(!std::fs::read_to_string(w.dir.join("host-a/approvers.yaml")).unwrap().contains("browser"));
}
