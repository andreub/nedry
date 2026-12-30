//! Reading repositories, with a real SSH server, real Git and real systemd:
//! `./dev.sh --systemd cargo test -p nedry-e2e --test git -- --ignored`.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use common::*;

const READS: &str = "  - id: bot-read
    who: bot
    can: git-read
    repos: [\"github:example/web\", \"github:example/nokey\", \"github:example/gone\"]
    approval: never
";

fn sh(line: &str) -> String {
    let out = Command::new("sh").args(["-c", line]).output().unwrap();
    assert!(out.status.success(), "{line}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// A pretend GitHub: the user `git`, with one key for each repository, that can only read.
struct Server {
    process: std::process::Child,
    port: u16,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn server(dir: &Path, options: &str) -> Server {
    let (at, port) = (dir.join("github"), free_port());
    let d = at.display();
    sh(&format!(
        "id git 2>/dev/null >&2 || useradd --system --no-create-home --home-dir / --shell /bin/sh git; usermod -p '*' git; id nedry-ext >/dev/null 2>&1 || useradd --system nedry-ext
         mkdir -p /run/sshd {d}/example; ssh-keygen -q -t ed25519 -N '' -f {d}/host
         for r in web secret; do git init -q --bare -b main {d}/example/$r.git; done
         git init -q -b main {d}/work; cd {d}/work; echo content of the repository > file; head -c 3000000 /dev/urandom > big
         git add .; git -c user.name=x -c user.email=x@example.com commit -qm first
         git push -q {d}/example/web.git main; git push -q {d}/example/secret.git main; chown -R git {d}/example; touch {d}/keys; chmod 644 {d}/keys"
    ));
    std::fs::write(
        at.join("sshd_config"),
        format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host\nPidFile none\nAuthorizedKeysFile {d}/keys\nStrictModes no\nUsePAM no\nAcceptEnv GIT_PROTOCOL\nPasswordAuthentication no\nLogLevel DEBUG1\n{options}"
        ),
    )
    .unwrap();
    let process =
        Command::new("/usr/sbin/sshd").args(["-D", "-f"]).arg(at.join("sshd_config")).arg("-E").arg(at.join("log")).spawn();
    Server { process: process.unwrap(), port }
}

fn world(options: &str) -> (World, Server) {
    let mut w = World::with(Setup { systemd: true, list: true, ..Setup::default() });
    let server = server(&w.dir, options);
    let key = std::fs::read_to_string(w.dir.join("github/host.pub")).unwrap();
    let key = key.split(' ').take(2).collect::<Vec<_>>().join(" ");
    w.restart_with("host-a", "policy.yaml", |t| t + READS);
    w.restart_with("host-a", "nedryd.yaml", |t| {
        format!("{t}github: {{host: 127.0.0.1, port: {}, host_key: \"{key}\"}}\n", server.port)
    });
    w.connected();
    (w, server)
}

/// Makes the key and registers it at the server, for that repository.
fn key(w: &World, repo: &str) {
    let out =
        Command::new(binary("nedry")).args(["key", "add", "bot", repo, "--config"]).arg(w.dir.join("host-a")).output().unwrap();
    let said = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success() && said.contains("/settings/keys/new"), "{said}{}", String::from_utf8_lossy(&out.stderr));
    let public = said.lines().find_map(|l| l.trim().strip_prefix("Key:")).unwrap().trim().to_owned();
    let at = w.dir.join("github");
    let line = format!("command=\"cd {} && exec git-shell -c \\\"$SSH_ORIGINAL_COMMAND\\\"\",restrict {public}\n", at.display());
    let file = at.join("keys");
    let before = std::fs::read_to_string(&file).unwrap();
    std::fs::write(file, before + &line).unwrap();
}

/// Git as that requester, with the helper.
fn git(w: &World, who: &str, uid: u32, args: &[&str]) -> Output {
    let mut command = Command::new("git");
    command.args(["-c", &format!("core.sshCommand={} git-ssh", binary("nedry").display()), "-c", "ssh.variant=ssh"]).args(args);
    command.env("NEDRY_SOCKET", w.socket("host-a", who)).env("HOME", w.home(uid)).env_remove("SSH_AUTH_SOCK");
    command.current_dir(w.home(uid)).uid(uid).gid(uid).stdin(Stdio::null()).output().unwrap()
}
fn fails(out: &Output, why: &str) {
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && said.contains(why), "{said}");
}

#[test]
#[ignore = "needs systemd"]
fn clone_and_pull_work_without_asking() {
    let (w, _server) = world("");
    key(&w, "github:example/web");
    let start = Instant::now();
    let out = git(&w, "bot", BOT, &["clone", "git@github.com:Example/web.git"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    eprintln!("clone: {} ms", start.elapsed().as_millis());
    let copy = w.home(BOT).join("web");
    assert_eq!(std::fs::read_to_string(copy.join("file")).unwrap(), "content of the repository\n");

    let at = w.dir.join("github");
    sh(&format!(
        "cd {0}/work && echo more > file && git -c user.name=x -c user.email=x@example.com commit -qam second && chown -R root {0}/example && git push -q {0}/example/web.git main && chown -R git {0}/example",
        at.display()
    ));
    let start = Instant::now();
    let out = git(&w, "bot", BOT, &["-C", "web", "pull"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    eprintln!("pull: {} ms", start.elapsed().as_millis());
    assert_eq!(std::fs::read_to_string(copy.join("file")).unwrap(), "more\n");

    // The log says what it was and why, and no unit or key is left.
    let log = w.log("host-a");
    assert!(log.contains(r#""audit":"read""#) && log.contains("never:bot-read") && log.contains("github:example/web"), "{log}");
    assert_eq!(sh("systemctl list-units --all --no-legend 'nedry-read-*'; ls /run/credentials | grep nedry-read || true"), "");
    // The connection was post-quantum.
    let log = std::fs::read_to_string(at.join("log")).unwrap();
    assert!(log.contains("kex: algorithm: mlkem768x25519-sha256"), "{log}");
}

#[test]
#[ignore = "needs systemd"]
fn nothing_else_can_be_read_or_written() {
    let (w, _server) = world("");
    key(&w, "github:example/web");
    let url = |name: &str| format!("git@github.com:example/{name}.git");
    // Its key would open it on this server, but the policy does not say so.
    fails(&git(&w, "bot", BOT, &["ls-remote", &url("secret")]), "the policy does not let bot read github:example/secret");
    fails(&git(&w, "reviewer", REVIEWER, &["ls-remote", &url("web")]), "the policy does not let reviewer read");
    fails(&git(&w, "stranger", STRANGER, &["ls-remote", &url("web")]), "the policy does not let stranger read");
    fails(&git(&w, "bot", BOT, &["ls-remote", &url("nokey")]), "sudo nedry key add bot github:example/nokey");
    assert!(git(&w, "bot", BOT, &["clone", "-q", &url("web")]).status.success());
    fails(&git(&w, "bot", BOT, &["-C", "web", "push", "origin", "main:other"]), "pushing through Nedry does not work yet");

    // Without the helper, straight to the socket.
    for line in [
        r#"{"git_read":"github:example/web.git' ; id; '"}"#,
        r#"{"git_read":"github:example/../example/secret"}"#,
        r#"{"git_read":"-oProxyCommand=id"}"#,
        r#"{"git_read":"github:example/web","command":"git-receive-pack"}"#,
    ] {
        let said = raw(&w, line);
        assert!(said.contains(r#""event":"refused""#), "{line}: {said}");
    }

    // Nobody but root reaches the key, not even the user that uses it.
    let path = w.dir.join("host-a/keys/bot/github/example/web.read");
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    std::fs::set_permissions(w.dir.join("host-a"), PermissionsExt::from_mode(0o755)).unwrap();
    for user in ["nedry-ext", "git"] {
        let out = Command::new("runuser").args(["-u", user, "--", "cat"]).arg(&path).output().unwrap();
        assert!(!out.status.success() && out.stdout.is_empty(), "{user} read the key");
    }

    // A locked requester does not read either.
    let nedry = |args: &[&str]| {
        assert!(Command::new(binary("nedry")).args(args).arg("--config").arg(w.dir.join("host-a")).status().unwrap().success());
    };
    nedry(&["lock", "bot"]);
    fails(&git(&w, "bot", BOT, &["ls-remote", &url("web")]), "bot is locked");
    nedry(&["unlock"]);
    assert!(git(&w, "bot", BOT, &["ls-remote", &url("web")]).status.success());
    nedry(&["key", "remove", "bot", "github:example/web"]);
    fails(&git(&w, "bot", BOT, &["ls-remote", &url("web")]), "there is no key for it yet");
}

/// One line to the socket of `bot`, as `bot`. What comes back until it closes.
fn raw(w: &World, line: &str) -> String {
    // The kernel looks at who connects, so it has to be another process.
    let script = "my ($p, $l) = @ARGV; use IO::Socket::UNIX; my $s = IO::Socket::UNIX->new(Peer => $p) or die; print $s \"$l\\n\"; $s->flush; print while <$s>;";
    let out =
        Command::new("perl").args(["-e", script]).arg(w.socket("host-a", "bot")).arg(line).uid(BOT).gid(BOT).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
}

#[test]
#[ignore = "needs systemd"]
fn a_server_that_is_not_the_right_one_gets_nothing() {
    // Another host key: somebody in the middle.
    let (mut w, server) = world("");
    key(&w, "github:example/web");
    let url = "git@github.com:example/web.git";
    let other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    w.restart_with("host-a", "nedryd.yaml", |t| {
        let (head, _) = t.split_once("github: ").unwrap();
        format!("{head}github: {{host: 127.0.0.1, port: {}, host_key: \"{other}\"}}\n", server.port)
    });
    fails(&git(&w, "bot", BOT, &["ls-remote", url]), "Host key verification failed");
    drop((w, server));

    // One without post-quantum encryption.
    let (w, _server) = world("KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n");
    key(&w, "github:example/web");
    fails(&git(&w, "bot", BOT, &["ls-remote", url]), "no matching key exchange method");
}

#[test]
#[ignore = "needs systemd"]
fn a_reader_that_stays_open_does_not_stop_the_others() {
    let (w, _server) = world("");
    key(&w, "github:example/web");
    // Four that say nothing after they start. The fifth is refused, and commands still work.
    let script = "my ($p) = @ARGV; use IO::Socket::UNIX; my @s; for (1..4) { my $s = IO::Socket::UNIX->new(Peer => $p) or die; print $s qq({\"git_read\":\"github:example/web\"}\\n); $s->flush; my $l = <$s>; push @s, $s; } $| = 1; print \"open\\n\"; sleep 60;";
    let mut open = Command::new("perl")
        .args(["-e", script])
        .arg(w.socket("host-a", "bot"))
        .uid(BOT)
        .gid(BOT)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(open.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert_eq!(line, "open\n");
    fails(&git(&w, "bot", BOT, &["ls-remote", "git@github.com:example/web.git"]), "already reading 4");
    let asked = w.ask("host-a", &["--", "true"]);
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
    // When they leave, everything of them goes.
    open.kill().unwrap();
    open.wait().unwrap();
    let start = Instant::now();
    while !git(&w, "bot", BOT, &["ls-remote", "git@github.com:example/web.git"]).status.success() {
        assert!(start.elapsed() < Duration::from_secs(10), "the places did not come back");
    }
    let _ = UnixStream::connect(w.socket("host-a", "bot")).unwrap().write_all(b"\n");
}

#[test]
#[ignore = "needs systemd"]
fn the_key_that_can_write_is_another_one_and_is_never_used_to_read() {
    let (mut w, _server) = world("");
    let dir = w.dir.join("host-a");
    let run = |args: &[&str]| {
        let out = Command::new(binary("nedry")).arg("key").args(args).arg("--config").arg(&dir).output().unwrap();
        (out.status.success(), String::from_utf8(out.stdout).unwrap())
    };
    let (repo, folder) = ("github:example/web", w.dir.join("host-a/keys/bot/github/example"));
    let (made, said) = run(&["add", "bot", repo, "--write"]);
    assert!(made && said.contains("nedry/host-a/bot/write") && said.contains("Allow write access"), "{said}");
    assert!(said.contains("it needs a rule with can: git-push"), "{said}");
    assert_eq!(std::fs::metadata(folder.join("web.write")).unwrap().permissions().mode() & 0o777, 0o600);
    fails(&git(&w, "bot", BOT, &["ls-remote", "git@github.com:example/web.git"]), "sudo nedry key add bot github:example/web");

    let (made, said) = run(&["add", "bot", repo]);
    assert!(made && said.contains("without write access") && !said.contains("it needs a rule"), "{said}");
    let public = |what: &str| std::fs::read_to_string(folder.join(format!("web.{what}.pub"))).unwrap();
    assert_ne!(public("read").split(' ').nth(1), public("write").split(' ').nth(1));
    assert_eq!(run(&["list"]).1, "bot\tgithub:example/web\tread\nbot\tgithub:example/web\twrite\n");

    w.restart_with("host-a", "policy.yaml", |t| {
        t + "  - id: bot-push\n    who: bot\n    can: git-push\n    repos: [\"github:example/web\"]\n    branches: [\"bot/*\"]\n    approval: required\n    approvers: [admin]\n"
    });
    assert!(!run(&["add", "bot", repo, "--write"]).1.contains("it needs a rule"));

    assert!(run(&["remove", "bot", repo, "--write"]).0);
    assert_eq!(run(&["list"]).1, "bot\tgithub:example/web\tread\n");
    assert!(!folder.join("web.write.pub").exists() && !run(&["remove", "bot", repo, "--write"]).0);
}
