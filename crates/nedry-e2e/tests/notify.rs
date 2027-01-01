//! Notifications, against a pretend platform.

mod common;

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::Duration;

use common::*;
use nedry_testkey::{Forge, SoftKey};

const TELEGRAM: &str =
    "  - {id: phone, type: telegram, language: es, chat_id: -42, thread_id: 7, secret_file: telegram-token, api: \"{api}\"}\n";

fn pause() {
    std::thread::sleep(Duration::from_millis(300));
}

#[test]
fn telegram_gets_a_link_and_later_the_result_but_never_the_command() {
    let (mut w, telegram) = (World::new(), Platform::new());
    w.start_notify(&telegram, TELEGRAM);
    let asked = w.ask("host-a", &["--reason", "SECRETREASON", "--", "sh", "-c", "echo SECRETOUTPUT # SECRETCOMMAND"]);
    let (head, body) = telegram.wait(1).remove(0);
    assert!(head.starts_with(&format!("POST /bot{BOT_TOKEN}/sendMessage HTTP/1.1")), "{head}");
    let text = body["text"].as_str().unwrap();
    assert!(text.contains("host-a") && text.contains("pide permiso"), "{text}");
    assert_eq!((body["chat_id"].as_i64(), body["message_thread_id"].as_i64()), (Some(-42), Some(7)));
    assert_eq!(body["link_preview_options"]["is_disabled"], true, "Telegram must not open the link");
    let button = &body["reply_markup"]["inline_keyboard"][0][0];
    assert_eq!(button["url"], format!("{ORIGIN}/r/{}", asked.id));
    assert!(button.get("callback_data").is_none(), "a button may only open the page");
    pause();

    w.approve(&asked.id);
    let end = asked.end();
    assert_eq!(end.code, 0);
    assert!(end.stderr.contains("notification sent through phone"), "{}", end.stderr);
    let calls = telegram.wait(2);
    let (head, body) = calls.last().unwrap();
    assert!(head.contains("/editMessageText"));
    assert_eq!(body["message_id"], 1);
    assert!(body.get("reply_markup").is_none(), "the button goes away");
    pause();
    let all = format!("{:?}{}{}", telegram.wait(2), w.notify_log(), w.log("host-a").replace("SECRETCOMMAND", ""));
    assert!(telegram.wait(2).last().unwrap().1["text"].as_str().unwrap().contains("hecho"));
    let sent = format!("{:?}", telegram.wait(2));
    assert!(!sent.contains("SECRET"), "{sent}");
    assert!(!all.replace(&format!("/bot{BOT_TOKEN}/"), "").contains(BOT_TOKEN), "the token is not in any log");
}

#[test]
fn a_failure_and_a_false_approval_send_a_new_message() {
    let (mut w, telegram) = (World::new(), Platform::new());
    w.start_notify(&telegram, TELEGRAM);
    let news = |from: usize| {
        pause();
        let calls = telegram.calls.lock().unwrap()[from..].to_vec();
        calls.into_iter().filter(|(h, _)| h.contains("/sendMessage")).map(|(_, b)| b["text"].to_string()).collect::<Vec<_>>()
    };
    let asked = w.ask("host-a", &["--", "false"]);
    telegram.wait(1);
    w.approve(&asked.id);
    asked.end();
    assert!(news(1).concat().contains("ha terminado con un error"));

    let from = telegram.calls.lock().unwrap().len();
    let asked = w.ask("host-a", &["--", "true"]);
    telegram.wait(from + 1);
    let stranger = SoftKey::new().sign(&w.look(&asked.id).1, ORIGIN, NAME, &Forge::default());
    w.answer(&asked.id, &stranger);
    assert_eq!(asked.end().code, 123);
    assert!(news(from + 1).concat().contains("no es válida"));

    let from = telegram.calls.lock().unwrap().len();
    let asked = w.ask("host-a", &["--", "true"]);
    telegram.wait(from + 1);
    w.deny(&asked.id);
    asked.end();
    assert!(news(from + 1).is_empty(), "a denial only updates the message");
    assert!(telegram.wait(from + 2).last().unwrap().1["text"].as_str().unwrap().contains("rechazada"));
}

#[test]
fn a_broken_channel_does_not_stop_the_others_nor_the_request() {
    let (mut w, good, bad) = (World::new(), Platform::new(), Platform::new());
    let refusal = r#"{"ok":false,"description":"Bad Request: chat not found"}"#;
    bad.answers.lock().unwrap().push_back((400, refusal.into()));
    let hook = format!(
        "  - {{id: hook, type: webhook, url: \"{{api}}/hook\", events: [pending, done]}}\n{}",
        TELEGRAM.replace("{api}", &format!("https://localhost:{}", bad.port))
    );
    // Both platforms have their own certificate.
    w.start_notify_with(&good, &hook, &[&bad]);
    let asked = w.ask("host-a", &["--", "true"]);
    bad.wait(1);
    let (head, body) = good.wait(1).remove(0);
    assert!(head.starts_with("POST /hook "));
    assert_eq!((body["event"]["kind"].as_str(), body["event"]["host"].as_str()), (Some("pending"), Some("host-a")));
    pause();
    w.approve(&asked.id);
    let end = asked.end();
    assert_eq!(end.code, 0);
    assert!(end.stderr.contains("sent through hook") && end.stderr.contains("no notification through phone"), "{}", end.stderr);
    assert_eq!(good.wait(2)[1].1["event"]["kind"], "done");
    pause();
    assert_eq!(bad.calls.lock().unwrap().len(), 1, "nothing to update, and nothing to repeat");
}

#[test]
fn it_tries_again_but_not_after_the_request_ends() {
    let (mut w, telegram) = (World::new(), Platform::new());
    w.start_notify(&telegram, TELEGRAM);
    let busy = r#"{"ok":false,"description":"Too Many Requests","parameters":{"retry_after":1}}"#;
    telegram.answers.lock().unwrap().push_back((429, busy.into()));
    let asked = w.ask("host-a", &["--", "true"]);
    telegram.wait(2);
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
    pause();

    let from = telegram.calls.lock().unwrap().len();
    telegram.answers.lock().unwrap().push_back((429, busy.into()));
    let asked = w.ask("host-a", &["--", "true"]);
    telegram.wait(from + 1);
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(telegram.calls.lock().unwrap().len(), from + 1, "nobody needs a link to something that ended");
}

#[test]
fn without_nedry_notify_everything_else_works() {
    let w = World::new();
    let asked = w.ask("host-a", &["--", "true"]);
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
}

#[test]
fn only_root_can_send_events_and_the_program_refuses_to_be_root() {
    let (mut w, telegram) = (World::new(), Platform::new());
    w.start_notify(&telegram, TELEGRAM);
    let socket = w.dir.join("notify-host-a/notify.sock");
    let event = r#"{"v":1,"kind":"pending","id":"x","host":"host-a","code":"0","expires_at":9999999999,"approve_url":"https://evil.example"}"#;
    // Not even its own user, who can open the socket.
    for uid in [BOT, NOTIFY] {
        let script = "use IO::Socket::UNIX; my $s = IO::Socket::UNIX->new(Peer => $ARGV[0]) or exit 9; print $s \"$ARGV[1]\\n\"; $s->flush; <$s>;";
        Command::new("perl").args(["-e", script, socket.to_str().unwrap(), event]).uid(uid).gid(uid).status().unwrap();
    }
    pause();
    assert!(telegram.calls.lock().unwrap().is_empty());
    assert!(w.notify_log().contains("only root"));
    // Root with something else than an event.
    for bad in ["{}", &event.replace("\"v\":1", "\"v\":1,\"command\":\"ls\"")] {
        writeln!(UnixStream::connect(&socket).unwrap(), "{bad}").unwrap();
    }
    pause();
    assert!(telegram.calls.lock().unwrap().is_empty());
    let etc = w.dir.join("notify-etc");
    let out = Command::new("timeout").arg("5").arg(binary("nedry-notify")).arg(&etc).arg(w.dir.join("x.sock")).output().unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("must not run as root"));
}

#[test]
fn the_admin_can_send_a_test() {
    let (mut w, telegram) = (World::new(), Platform::new());
    w.start_notify(&telegram, TELEGRAM);
    let config = w.dir.join("host-a");
    let test = |channel: &str| {
        let out = Command::new(binary("nedry"))
            .args(["notify", "test", channel, "--config", config.to_str().unwrap()])
            .output()
            .unwrap();
        (out.status.success(), String::from_utf8(out.stdout).unwrap())
    };
    assert_eq!(test("phone"), (true, "phone: sent\n".into()));
    assert!(telegram.wait(1)[0].1["text"].as_str().unwrap().contains("prueba de Nedry"));
    telegram.answers.lock().unwrap().push_back((403, r#"{"ok":false,"description":"Forbidden: bot was blocked"}"#.into()));
    let (ok, said) = test("phone");
    assert!(!ok && said.contains("bot was blocked"), "{said}");
    assert!(!test("other").0);
}
