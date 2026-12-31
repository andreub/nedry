//! `nedry-update`: an approved request changes the version of its own host, and a version that does not work is undone.
//! `./dev.sh --systemd cargo test -p nedry-e2e --test update -- --ignored`.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use common::*;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn sh(line: &str) -> (bool, String) {
    let out = Command::new("sh").args(["-c", line]).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr))
}

fn ok(line: &str) -> String {
    let (good, text) = sh(line);
    assert!(good, "{line}\n{text}");
    text
}

fn program(path: &str, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, PermissionsExt::from_mode(0o755)).unwrap();
}

/// Its images are folders: /images/VERSION/nedry.
const DOCKER: &str = r#"#!/bin/sh
case $1 in
  pull|image) for last; do :; done; test -d "/images/${last##*:}" ;;
  create) echo "${2##*:}" ;;
  cp) from=${3#*:}; cp "/images/${3%%:*}$from" "$4" ;;
  rm) ;;
esac
"#;

/// A version that installs itself and says that it went well. Its daemon ends at once.
const BROKEN: &str = r#"#!/bin/sh
case "$1 ${2:-}" in
  "version "*) echo "nedry 7.0.0" ;;
  *--dry-run) echo "changed: /usr/local/bin/nedry" ;;
  "install "*) cp "$0" /usr/local/bin/nedry.new; mv /usr/local/bin/nedry.new /usr/local/bin/nedry; echo broken > /usr/local/sbin/nedry-update; systemctl restart nedryd ;;
  *) exit 1 ;;
esac
"#;

/// Its installer refuses without touching anything, as when another command has just started.
const BUSY: &str = r#"#!/bin/sh
case "$1 ${2:-}" in
  "version "*) echo "nedry 5.0.0" ;;
  *--dry-run) echo "changed: /usr/local/bin/nedry" ;;
  *) exit 1 ;;
esac
"#;

#[test]
#[ignore = "needs systemd"]
fn a_host_updates_itself_with_an_approval_and_undoes_what_does_not_work() {
    let w = World::with(Setup { list: true, ..Setup::default() });
    w.on_443();
    let dir = w.dir.display().to_string();
    ok(&format!(
        "echo 127.0.0.1 {NAME} >> /etc/hosts; mkdir -p /etc/ssl/certs; cat {dir}/cert.pem >> /etc/ssl/certs/ca-certificates.crt"
    ));
    ok("id bot || useradd --uid 1002 bot; id reviewer || useradd --uid 1003 reviewer");
    ok(&format!("mkdir -p {dir}/mine /images/{VERSION} /images/5.0.0 /images/7.0.0 /images/8.0.0 /images/9.0.0"));
    std::fs::write(w.dir.join("mine/policy.yaml"), POLICY).unwrap();
    std::fs::write(w.dir.join("mine/requesters.yaml"), "bot:\n  user: bot\nreviewer:\n  user: reviewer\n").unwrap();
    program("/usr/local/bin/docker", DOCKER);
    ok(&format!("{} install --name host-c --hub {NAME} --config {dir}/mine", binary("nedry").display()));
    assert_eq!(w.register(&w.key), 200);
    let terminal = Terminal::start(Path::new("/usr/local/bin/nedry"), Path::new("/etc/nedry"), &[]);
    assert_eq!(w.pair(&terminal.secret, &w.key), 200);
    assert!(terminal.end().0);
    w.has_stream("host-c");

    // The same version with other bytes, one that does not work, one that says that it is another, and one that refuses.
    ok(&format!("cp {} /images/{VERSION}/nedry; printf x >> /images/{VERSION}/nedry", binary("nedry").display()));
    ok(&format!("for v in {VERSION} 5.0.0 7.0.0 8.0.0 9.0.0; do cp {} /images/$v/; done", binary("nedry-notify").display()));
    program("/images/5.0.0/nedry", BUSY);
    program("/images/7.0.0/nedry", BROKEN);
    program("/images/8.0.0/nedry", BROKEN);
    program(
        "/images/9.0.0/nedry",
        "#!/bin/sh\n[ \"$1\" = version ] && echo nedry 9.0.0 || { echo 'the policy is not valid'; exit 1; }\n",
    );

    let sums =
        || ok("sha256sum /usr/local/bin/nedry /usr/local/sbin/nedry-update /etc/systemd/system/nedryd.service /etc/nedry/*");
    let pid = || ok("systemctl show -p MainPID --value nedryd");
    let update = |version: &str| {
        let mut c = w.nedry("host-a", "bot", BOT, &["--dir", "/", "--", "nedry-update", version]);
        let asked = Asked::wait(c.env("NEDRY_SOCKET", "/run/nedry/r/bot.sock").spawn().unwrap());
        w.approve(&asked.id);
        let end = asked.end();
        (end.code, end.stdout + &end.stderr)
    };
    let ended = || {
        let start = Instant::now();
        while sh("systemctl -q is-active nedryd-update").0 {
            assert!(start.elapsed() < Duration::from_secs(60), "{}", ok("journalctl -u nedryd-update --no-pager"));
            std::thread::sleep(Duration::from_millis(200));
        }
        ok("journalctl -u nedryd-update --no-pager")
    };

    let (before, first) = (sums(), pid());
    for (version, why) in [
        ("latest", "not a version"),
        ("1.0.0;id", "not a version"),
        ("6.6.6", "cannot be downloaded"),
        ("8.0.0", "says that it is '7.0.0'"),
        ("9.0.0", "the policy is not valid"),
    ] {
        let (code, text) = update(version);
        assert!(code == 2 && text.contains(why) && text.contains("Nothing was changed"), "{version}: {text}");
    }
    assert_eq!((sums(), pid()), (before.clone(), first.clone()));

    // Two at once.
    let mut other = Command::new("sh").args(["-c", "exec 9> /run/nedry-update.lock; flock 9; exec sleep 60"]).spawn().unwrap();
    soon("nobody has the lock", || !sh("flock -n /run/nedry-update.lock true").0);
    let (code, text) = update(VERSION);
    assert!(code == 75 && text.contains("another update is running. Nothing was changed"), "{text}");
    other.kill().unwrap();
    other.wait().unwrap();

    // It cannot be installed now: nothing changes, and the daemon does not restart.
    assert_eq!(update("5.0.0").0, 0);
    let log = ended();
    assert!(log.contains("5.0.0 could not be installed. Nothing was changed"), "{log}");
    assert_eq!((sums(), pid()), (before.clone(), first.clone()));

    // It installs itself and does not work: this host goes back alone, and can ask again.
    let (code, text) = update("7.0.0");
    assert!(code == 0 && text.contains("changed: /usr/local/bin/nedry"), "{text}");
    let log = ended();
    assert!(log.contains("Going back to") && log.contains(&format!("{VERSION} works again")), "{log}");
    assert_eq!(sums(), before);
    assert_ne!(pid(), first);
    ok("nedry status");

    let second = pid();
    let (code, text) = update(VERSION);
    assert_eq!(code, 0, "{text}");
    let log = ended();
    assert!(log.contains(&format!("this host has Nedry {VERSION}")), "{log}");
    ok(&format!("cmp /usr/local/bin/nedry /images/{VERSION}/nedry"));
    ok("cmp /usr/local/bin/nedry /proc/$(systemctl show -p MainPID --value nedryd)/exe && nedry status && nedry verify");
    assert_ne!(pid(), second);
    let (code, text) = update(VERSION);
    assert!(code == 0 && text.contains("has it already"), "{text}");

    ok("nedry uninstall --yes; test ! -e /var/lib/nedry-update; rm -r /images /usr/local/bin/docker");
}
