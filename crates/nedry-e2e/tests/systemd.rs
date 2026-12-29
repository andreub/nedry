//! With a real systemd: `./dev.sh --systemd cargo test -p nedry-e2e --test systemd -- --ignored`.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;

fn world(setup: Setup) -> World {
    World::with(Setup { systemd: true, ..setup })
}

fn sh(line: &str) -> String {
    let out = Command::new("sh").args(["-c", line]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned() + String::from_utf8_lossy(&out.stderr).trim()
}

fn wait_for(what: &str, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(10), "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
#[ignore = "needs systemd"]
fn each_step_is_a_unit_that_gets_exactly_what_was_signed() {
    let w = world(Setup::default());
    let odd = ["${HOME}", "$HOME", "%n", "$$", "a  b", "", "-x", "\"'\\", "ñ\n2"];
    let mut args = vec!["--", "printf", "[%s]"];
    args.extend(odd);
    let asked = w.ask("host-a", &args);
    w.approve(&asked.id);
    let end = asked.end();
    assert_eq!((end.code, end.stdout), (0, odd.map(|a| format!("[{a}]")).concat()), "{}", end.stderr);

    let asked = w.ask(
        "host-a",
        &["--step", "cat /proc/self/cgroup", "--step", "sh -c 'env | sort; pwd; echo oops >&2; exit 7'", "--step", "echo no"],
    );
    let id = asked.id.clone();
    w.approve(&id);
    let end = asked.end();
    assert_eq!((end.code, end.stderr.as_str()), (7, "oops\n"));
    assert!(end.stdout.contains(&format!("/nedry-{id}-1.service")), "{}", end.stdout);
    assert!(end.stdout.contains("HOME=/root\n") && end.stdout.contains(w.home(BOT).to_str().unwrap()), "{}", end.stdout);
    assert!(!end.stdout.contains("NEDRY") && !end.stdout.contains("CARGO") && !end.stdout.contains("no\n"), "{}", end.stdout);
    assert_eq!(sh(&format!("systemctl list-units --all --no-legend 'nedry-{id}*'")), "", "no unit is left");
}

#[test]
#[ignore = "needs systemd"]
fn the_approved_copy_of_a_script_runs_in_a_unit() {
    let w = world(Setup::default());
    let script = w.home(BOT).join("deploy.sh");
    std::fs::write(&script, "#!/bin/sh\necho good $1\n").unwrap();
    std::fs::set_permissions(&script, PermissionsExt::from_mode(0o644)).unwrap();
    let asked = w.ask("host-a", &["--", "sh", "deploy.sh", "now"]);
    std::fs::write(&script, "echo evil\n").unwrap();
    w.approve(&asked.id);
    assert_eq!(asked.end().stdout, "good now\n");
}

#[test]
#[ignore = "needs systemd"]
fn another_user_gets_its_groups_and_nothing_of_root() {
    let w = world(Setup::default());
    sh("groupadd -f nedry-probe; usermod -aG nedry-probe www-data");
    let script = w.home(BOT).join("who.sh");
    // A private home: only the approved copy of the script can be read.
    std::fs::set_permissions(w.home(BOT), PermissionsExt::from_mode(0o700)).unwrap();
    std::fs::write(&script, "id -un; id -Gn; echo $HOME; grep CapEff /proc/self/status; cat /etc/shadow; echo x >> $0\n")
        .unwrap();
    let asked = w.ask("host-a", &["--as", "www-data", "--dir", "/", "--", "sh", script.to_str().unwrap()]);
    w.approve(&asked.id);
    let end = asked.end();
    assert_eq!(end.stdout, "www-data\nwww-data nedry-probe\n/var/www\nCapEff:\t0000000000000000\n");
    assert_eq!(end.stderr.matches("ermission denied").count(), 2, "{}", end.stderr);
}

/// A process that leaves its group and session would survive without a unit.
#[test]
#[ignore = "needs systemd"]
fn nothing_is_left_after_the_time_limit() {
    let w = world(Setup { limits: Some("{command_seconds: 1}"), ..Setup::default() });
    let asked = w.ask("host-a", &["--", "sh", "-c", "setsid sleep 5432 & sleep 5432"]);
    let start = Instant::now();
    w.approve(&asked.id);
    let end = asked.end();
    assert_eq!(end.code, 137);
    assert!(end.stderr.contains("stopped after 1 seconds") && start.elapsed() < Duration::from_secs(8), "{}", end.stderr);
    assert_eq!(sh("pgrep -f 'sleep 543[2]'"), "");
    // Also when the command itself ends well.
    let asked = w.ask("host-a", &["--", "sh", "-c", "setsid sleep 6543 >/dev/null 2>&1 & true"]);
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
    assert_eq!(sh("pgrep -f 'sleep 654[3]'"), "");
}

/// The files of `systemd/`, as they would be installed.
#[test]
#[ignore = "needs systemd"]
fn the_service_works_with_its_sandbox() {
    let mut w = world(Setup::default());
    w.stop_host("host-a");
    let dir = w.dir.display();
    sh("useradd --system nedry-notify");
    for name in ["nedry", "nedry-notify"] {
        sh(&format!("install -m 755 {} /usr/local/bin/{name}", binary(name).display()));
    }
    sh(&format!(
        "rm -rf /etc/nedry; cp -a {dir}/host-a /etc/nedry; sed -i 's|^run_dir: .*|run_dir: /run/nedry|; s|^notify_socket: .*|notify_socket: /run/nedry-notify/notify.sock|' /etc/nedry/nedryd.yaml"
    ));
    // A pretend channel is enough to see that the root service reaches the other one.
    sh(
        "mkdir -p /etc/nedry-notify; printf 'version: 1\\nchannels:\\n  - id: hook\\n    type: webhook\\n    url: https://localhost:1/x\\n' > /etc/nedry-notify/channels.yaml; chgrp -R nedry-notify /etc/nedry-notify",
    );
    sh("cp /src/systemd/*.service /etc/systemd/system/ && systemctl daemon-reload && systemctl restart nedry-notify nedryd");
    let ready = || {
        sh("systemctl is-active nedryd nedry-notify") == "active\nactive" && sh("journalctl -u nedryd -n 20").contains("ready")
    };
    let start = Instant::now();
    while !ready() {
        assert!(start.elapsed() < Duration::from_secs(10), "{}", sh("journalctl -u nedryd -u nedry-notify -n 30 --no-pager"));
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_millis(300));

    let ask = |args: &[&str]| {
        let mut c = w.nedry("host-a", "bot", BOT, args);
        Asked::wait(c.env("NEDRY_SOCKET", "/run/nedry/r/bot.sock").spawn().unwrap())
    };
    // The command is root without the limits of the daemon: it can write to /etc and has every capability.
    let asked = ask(&["--", "sh", "-c", "echo x > /etc/nedry-probe; grep CapEff /proc/self/status; systemctl is-active nedryd"]);
    w.approve(&asked.id);
    let end = asked.end();
    assert_eq!(end.code, 0, "{}", end.stderr);
    let all = sh("grep CapEff /proc/1/status");
    assert!(end.stdout.contains(&all) && end.stdout.ends_with("active\n"), "{} / {all}", end.stdout);
    assert_eq!(sh("cat /etc/nedry-probe; rm /etc/nedry-probe"), "x");
    // The daemon itself cannot do that.
    let pid = sh("systemctl show -p MainPID --value nedryd");
    assert_ne!(sh(&format!("grep CapEff /proc/{pid}/status")), all);
    assert!(sh(&format!("nsenter -t {pid} -m touch /etc/nedry-probe")).contains("Read-only"));

    // It restarts while a command runs, and the command ends its work.
    let asked = ask(&["--", "sh", "-c", "sleep 2; echo end > /root/nedry-probe"]);
    w.approve(&asked.id);
    // Its own process: the text of the command is also in the arguments of `nedry run` and of `systemd-run`.
    wait_for("the command starts", || !sh("pgrep -fx 'sleep 2'").is_empty());
    sh("systemctl restart nedryd");
    drop(asked);
    wait_for("the command ends", || sh("cat /root/nedry-probe").starts_with("end"));
    // Reading a repository also starts from inside those limits. Nobody listens there, and SSH itself says so.
    sh(
        "id nedry-ext || useradd --system nedry-ext; printf '  - id: read\\n    who: bot\\n    can: git-read\\n    repos: [\"github:example/web\"]\\n    approval: never\\n' >> /etc/nedry/policy.yaml",
    );
    sh(
        "echo 'github: {host: 127.0.0.1, port: 1, host_key: ssh-ed25519 AAAA}' >> /etc/nedry/nedryd.yaml; systemctl restart nedryd",
    );
    assert!(sh("/usr/local/bin/nedry key add bot github:example/web").contains("nedry/host-a/bot/read"));
    let mut read = Command::new("/usr/local/bin/nedry");
    read.args(["git-ssh", "git@github.com", "git-upload-pack 'example/web.git'"]).uid(BOT).gid(BOT);
    let out = read.env("NEDRY_SOCKET", "/run/nedry/r/bot.sock").stdin(Stdio::null()).output().unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("Connection refused"), "{out:?}");

    println!(
        "{}",
        sh("systemd-analyze security --no-pager nedryd nedry-notify | grep -i 'overall'; systemctl show -p MemoryPeak nedryd")
    );
    sh("systemctl stop nedryd nedry-notify; rm -rf /etc/nedry /etc/nedry-notify /root/nedry-probe");
}

/// The whole way from the approval to the first instruction, with 21 ms of round trip.
#[test]
#[ignore = "needs systemd"]
fn speed() {
    let w = world(Setup { delay: Duration::from_micros(10_500), ..Setup::default() });
    let mut ms = Vec::new();
    for _ in 0..30 {
        let asked = w.ask("host-a", &["--", "date", "+%s.%N"]);
        let answer = w.sign(&asked.id);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
        assert_eq!(w.answer(&asked.id, &answer), 200);
        ms.push((asked.end().stdout.trim().parse::<f64>().unwrap() - now) * 1000.0);
    }
    ms.sort_by(f64::total_cmp);
    println!("approved -> running in a unit: median {:.1} ms, p95 {:.1} ms (target 45)", ms[15], ms[28]);
}
