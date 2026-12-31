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
use nedry_testkey::github::Api;
use serde_json::{Value, json};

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

/// Makes the key and registers it at the server, for that repository. It can only read.
fn key(w: &World, repo: &str) {
    let out = Command::new(binary("nedry"))
        .args(["key", "add", "bot", repo])
        .arg("--config")
        .arg(w.dir.join("host-a"))
        .output()
        .unwrap();
    let said = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success() && said.contains("/settings/keys/new"), "{said}{}", String::from_utf8_lossy(&out.stderr));
    register(w, said.lines().find_map(|l| l.trim().strip_prefix("Key:")).unwrap().trim());
}
/// What the owner, or the page that gives access, does at GitHub.
fn register(w: &World, public: &str) {
    let at = w.dir.join("github");
    let line = format!(
        "command=\"case $SSH_ORIGINAL_COMMAND in git-upload-pack*) cd {} && exec git-shell -c \\\"$SSH_ORIGINAL_COMMAND\\\";; esac; exit 9\",restrict {public}\n",
        at.display()
    );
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

/// Everything in the folder belongs to that user and its group: `nedryd` is root, but it writes nothing there.
fn all_of(folder: &std::path::Path, uid: u32) {
    let others = sh(&format!("find {} ! -user {uid} -o ! -group {uid}", folder.display()));
    assert_eq!(others, "", "not of the user {uid}");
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
    all_of(&copy, BOT);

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
    all_of(&copy, BOT);

    // The log says what it was and why, and no unit or key is left.
    let log = w.log("host-a");
    assert!(log.contains(r#""audit":"read""#) && log.contains("never:bot-read") && log.contains("github:example/web"), "{log}");
    // The other tests read too, but each reading ends at once. One that stays is a mistake.
    let start = Instant::now();
    while !sh("systemctl list-units --all --no-legend 'nedry-read-*'; ls /run/credentials | grep nedry-read || true").is_empty() {
        assert!(start.elapsed() < Duration::from_secs(20), "a unit or a key stays");
        std::thread::sleep(Duration::from_millis(5));
    }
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
    fails(&git(&w, "bot", BOT, &["-C", "web", "push", "origin", "main:other"]), "the policy does not let bot push to other");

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
    let script = "my ($p, $l) = @ARGV; use IO::Socket::UNIX; my $s = IO::Socket::UNIX->new(Peer => $p) or die; print $s \"$l\\n\"; $s->flush; $s->shutdown(1) if $l =~ /git_push/; print while <$s>;";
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
fn the_keys_only_read_and_the_gate_comes_from_the_policy() {
    let (mut w, _server) = world("");
    let dir = w.dir.join("host-a");
    let run = |args: &[&str]| {
        let out = Command::new(binary("nedry")).arg("key").args(args).arg("--config").arg(&dir).output().unwrap();
        let said = if out.status.success() { out.stdout } else { out.stderr };
        (out.status.success(), String::from_utf8(said).unwrap())
    };
    let (repo, folder) = ("github:example/web", w.dir.join("host-a/keys/bot/github/example"));
    assert!(!run(&["add", "bot", repo, "--write"]).0);
    let (made, said) = run(&["add", "bot", repo]);
    assert!(made && said.contains("nedry/host-a/bot/read") && said.contains("without write access"), "{said}");
    assert!(!said.contains("it needs a rule"), "{said}");
    assert!(run(&["add", "bot", "github:example/other"]).1.contains("it needs a rule with can: git-read"));
    assert_eq!(std::fs::metadata(folder.join("web.read")).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(run(&["list"]).1, "bot\tgithub:example/other\tread\nbot\tgithub:example/web\tread\n");

    assert!(!run(&["gate", repo]).0);
    w.restart_with("host-a", "policy.yaml", |t| t + PUSHES);
    let (made, gate) = run(&["gate", repo]);
    assert!(made && gate.contains("name: nedry") && gate.contains("bot/*") && !gate.contains(NAME), "{gate}");
    assert!(!run(&["gate", "github:example/other"]).0);

    assert!(run(&["remove", "bot", repo]).0);
    assert_eq!(run(&["list"]).1, "bot\tgithub:example/other\tread\n");
    assert!(!folder.join("web.read.pub").exists() && !run(&["remove", "bot", repo]).0);
}

/// GitHub gives the key of the app to the hub, which keeps it. Nobody else can bring one.
#[test]
#[ignore = "needs systemd"]
fn the_hub_gets_its_app_with_a_code_and_keeps_it() {
    let (mut w, _server) = world("");
    let api = Api::start(&w.dir.join("api"), &w.dir.join("github"), &w.dir.join("host-a"), &binary("nedry"), "localhost", 0);
    let hub = w.dir.join("hub.yaml");
    let text = std::fs::read_to_string(&hub).unwrap();
    w.stop_hub();
    std::fs::write(&hub, format!("{text}github: {{api: \"https://localhost:{}\", ca: {}}}\n", api.port, api.ca)).unwrap();
    w.start_hub();
    let bring = |w: &World, origin: &str, code: &str| w.post(origin, "/api/v1/github/app", &serde_json::json!({ "code": code }));
    assert_eq!(bring(&w, "https://evil.example.com", "the-code"), 403);
    for bad in ["", "../../app", "a?b", "a b", &"a".repeat(201)] {
        assert_eq!(bring(&w, ORIGIN, bad), 400, "{bad}");
    }
    assert_eq!(bring(&w, ORIGIN, "another"), 502);
    let file = w.dir.join("data/github-app.json");
    assert!(!file.exists());
    assert_eq!(bring(&w, ORIGIN, "the-code"), 200);
    let kept = std::fs::read_to_string(&file).unwrap();
    // Only what it needs: GitHub gives more secrets.
    assert!(kept.contains("PRIVATE KEY") && !kept.contains("client_secret"));
    assert_eq!(std::os::unix::fs::MetadataExt::mode(&file.metadata().unwrap()) & 0o777, 0o600);
    w.stop_hub();
    w.start_hub();
    assert_eq!(bring(&w, ORIGIN, "the-code"), 409);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), kept);
}

const PUSHES: &str = "  - id: bot-push
    who: bot
    can: git-push
    repos: [\"github:example/web\"]
    branches: [\"bot/*\"]
    tags: [\"v*\"]
    approval: required
    approvers: [admin]
";

/// A copy of the repository with one commit more, the key that reads, and a hub with the app.
fn pushing() -> (World, Server) {
    let (w, server, _api) = pushing_with_api();
    (w, server)
}
fn pushing_with_api() -> (World, Server, Api) {
    let (mut w, server) = world("");
    let api = Api::start(&w.dir.join("api"), &w.dir.join("github"), &w.dir.join("host-a"), &binary("nedry"), "localhost", 0);
    let (address, dir) = (format!("https://localhost:{}", api.port), w.dir.display().to_string());
    let hub = w.dir.join("hub.yaml");
    let text = std::fs::read_to_string(&hub).unwrap();
    w.stop_hub();
    std::fs::write(&hub, format!("{text}github: {{app_id: 7, key: {dir}/api/app.pem, api: \"{address}\", ca: {}}}\n", api.ca))
        .unwrap();
    w.start_hub();
    w.restart_with("host-a", "nedryd.yaml", |t| {
        t.replace("github: {", &format!("github: {{api: \"{address}\", ca: {}, ", api.ca))
    });
    w.restart_with("host-a", "policy.yaml", |t| t + PUSHES);
    w.connected();
    key(&w, "github:example/web");
    assert!(git(&w, "bot", BOT, &["clone", "-q", "git@github.com:example/web.git"]).status.success());
    commit(&w, "Adds a file", "new");
    (w, server, api)
}
fn commit(w: &World, subject: &str, file: &str) -> String {
    std::fs::write(w.home(BOT).join("web").join(file), file).unwrap();
    let out = git(w, "bot", BOT, &["-C", "web", "add", "."]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let who = ["-c", "user.name=Bot", "-c", "user.email=bot@example.com"];
    let out = git(w, "bot", BOT, &[&["-C", "web"][..], &who, &["commit", "-qm", subject]].concat());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(git(w, "bot", BOT, &["-C", "web", "rev-parse", "HEAD"]).stdout).unwrap().trim().to_owned()
}
/// `git push`, as it is.
fn push(w: &World, args: &[&str]) -> Command {
    let mut command = Command::new("git");
    command.args(["-c", &format!("core.sshCommand={} git-ssh", binary("nedry").display()), "-c", "ssh.variant=ssh", "push"]);
    command.args(args).env("NEDRY_SOCKET", w.socket("host-a", "bot")).env("HOME", w.home(BOT)).env("NEDRY_REASON", "Please");
    command.current_dir(w.home(BOT).join("web")).uid(BOT).gid(BOT).stdin(Stdio::null());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command
}
fn asked(w: &World, args: &[&str]) -> Asked {
    Asked::wait(push(w, args).spawn().unwrap())
}
fn signed(w: &World, id: &str) -> nedry_core::Assertion {
    w.key.prove(nedry_core::PUSH_CONTEXT, &w.look(id).1, ORIGIN, NAME).assertion
}
/// Where a branch is at the server.
fn at(w: &World, branch: &str) -> String {
    let web = w.dir.join("github/example/web.git");
    sh(&format!("git -c safe.directory='*' -C {} rev-parse -q --verify refs/heads/{branch} || true", web.display()))
}

#[test]
#[ignore = "needs systemd"]
fn a_push_reaches_the_repository_once_it_is_approved() {
    let (w, _server) = pushing();
    let new = commit(&w, "And <b>another</b>", "dir-less");
    let start = Instant::now();
    let asked = asked(&w, &["origin", "HEAD:bot/x"]);
    eprintln!("asked: {} ms", start.elapsed().as_millis());
    let request: serde_json::Value = serde_json::from_slice(&w.look(&asked.id).1).unwrap();
    let is = |place: &str, value: serde_json::Value| assert_eq!(request.pointer(place), Some(&value), "{place}");
    is("/repo", "github:example/web".into());
    is("/branch", "bot/x".into());
    is("/new", new.clone().into());
    is("/old", serde_json::Value::Null);
    is("/reason", "Please".into());
    is("/look/commits_total", 2.into());
    is("/look/commits/0/subject", "And <b>another</b>".into());
    is("/look/files_total", 2.into());
    is("/look/advances", true.into());
    // Nothing is there before the answer.
    let units = sh(&format!("systemctl list-units --all --no-legend 'nedry-push-{}*'", asked.id));
    assert_eq!((at(&w, "bot/x"), units), (String::new(), String::new()));
    let page = String::from_utf8(w.call(None, "GET", "/", b"").1).unwrap();
    assert!(page.contains(r#""push":["github:example/web","bot/x",false]"#), "{page}");

    let start = Instant::now();
    assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
    let id = asked.id.clone();
    let ended = asked.end();
    eprintln!("sent: {} ms", start.elapsed().as_millis());
    assert_eq!(ended.code, 0, "{}", ended.stderr);
    assert!(ended.stderr.contains("HEAD -> bot/x"), "{}", ended.stderr);
    assert_eq!(at(&w, "bot/x"), new);
    w.reaches(&id, "succeeded");
    let log = w.log("host-a");
    assert!(
        log.contains(r#""audit":"push""#) && log.contains(r#""audit":"push done""#) && log.contains("signature:admin:"),
        "{log}"
    );
    // The other tests have units too, but each one ends at once. One that stays is a mistake.
    let start = Instant::now();
    while !sh("systemctl list-units --all --no-legend 'nedry-*' | grep -v '\\.socket' | grep -E 'push|look|theirs' || true")
        .is_empty()
    {
        assert!(start.elapsed() < Duration::from_secs(20), "a unit stays");
        std::thread::sleep(Duration::from_millis(5));
    }

    // Again, from there: one commit more. And with nothing new, nobody is asked.
    let next = commit(&w, "A third one", "third");
    let asked = self::asked(&w, &["origin", "HEAD:bot/x"]);
    let request: serde_json::Value = serde_json::from_slice(&w.look(&asked.id).1).unwrap();
    assert_eq!((request["old"].as_str(), request["look"]["commits_total"].as_u64()), (Some(new.as_str()), Some(1)));
    assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
    assert_eq!(asked.end().code, 0);
    assert_eq!(at(&w, "bot/x"), next);
    let out = push(&w, &["origin", "HEAD:bot/x"]).output().unwrap();
    assert!(out.status.success() && String::from_utf8_lossy(&out.stderr).contains("Everything up-to-date"));

    // A new branch at what is there already: it can be shown only next to the main one.
    let out = push(&w, &["origin", "HEAD~1:refs/heads/bot/y"]).output().unwrap();
    fails(&out, "GitHub already has that commit in another branch");
    let asked = self::asked(&w, &["origin", "origin/main:refs/heads/bot/y"]);
    assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
    let ended = asked.end();
    assert_eq!(ended.code, 0, "{}", ended.stderr);
    assert_eq!(at(&w, "bot/y"), at(&w, "main"));
}

#[test]
#[ignore = "needs systemd"]
fn nothing_is_pushed_without_the_right_approval() {
    let (mut w, _server) = pushing();
    let refused = |args: &[&str], why: &str| fails(&push(&w, args).output().unwrap(), why);
    refused(&["origin", "HEAD:main"], "the policy does not let bot push to main of github:example/web");
    refused(&["origin", "HEAD:refs/tags/x1"], "the policy does not let bot push to refs/tags/x1 of github:example/web");
    refused(&["origin", "HEAD:refs/notes/v1"], "only branches and tags can be pushed through Nedry");
    refused(&["origin", "HEAD:bot/a", "HEAD:bot/b"], "push one branch or tag at a time");
    refused(&["origin", ":main"], "the policy does not let bot push to main of github:example/web");

    // No.
    let asked = self::asked(&w, &["origin", "HEAD:bot/x"]);
    w.deny(&asked.id);
    let ended = asked.end();
    assert!(
        ended.code != 0 && ended.stderr.contains("[remote rejected]") && ended.stderr.contains("(denied)"),
        "{}",
        ended.stderr
    );

    // The signature of a command, over the same bytes.
    let asked = self::asked(&w, &["origin", "HEAD:bot/x"]);
    assert_eq!(w.answer(&asked.id, &w.sign(&asked.id)), 200);
    let id = asked.id.clone();
    let ended = asked.end();
    assert!(ended.code != 0 && ended.stderr.contains("the approval did not verify"), "{}", ended.stderr);
    w.reaches(&id, "rejected");
    w.logged("host-a", "ALERT bad approval");

    // Whoever asked leaves.
    let mut child = push(&w, &["origin", "HEAD:bot/x"]).process_group(0).spawn().unwrap();
    let mut said = BufReader::new(child.stderr.take().unwrap()).lines().map_while(Result::ok);
    let id = said.find_map(|l| l.split_once("/r/").map(|(_, id)| id.trim().to_owned())).unwrap();
    sh(&format!("kill -TERM -{}", child.id()));
    child.wait().unwrap();
    w.reaches(&id, "cancelled");

    // The policy changes while it waits.
    let asked = self::asked(&w, &["origin", "HEAD:bot/x"]);
    let policy = w.dir.join("host-a/policy.yaml");
    let before = std::fs::read_to_string(&policy).unwrap();
    std::fs::write(&policy, before.replace("bot/*", "other/*")).unwrap();
    assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
    let ended = asked.end();
    assert!(ended.stderr.contains("the policy changed while waiting"), "{}", ended.stderr);
    std::fs::write(&policy, before).unwrap();

    // Somebody else moves the branch while it waits: their commit stays.
    let asked = self::asked(&w, &["origin", "HEAD:bot/x"]);
    let at_main = at(&w, "main");
    let web = w.dir.join("github/example/web.git");
    sh(&format!("git -c safe.directory='*' -C {0} branch bot/x main && chown -R git {0}", web.display()));
    assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
    let id = asked.id.clone();
    let ended = asked.end();
    assert!(
        ended.code != 0 && ended.stderr.contains("the gate of the repository did not do it: https://github.example/run"),
        "{}",
        ended.stderr
    );
    w.reaches(&id, "failed");
    assert_eq!(at(&w, "bot/x"), at_main);

    // Straight to the socket: a pack that is not one, one that is cut, and a branch that is not where it says.
    let new = String::from_utf8(git(&w, "bot", BOT, &["-C", "web", "rev-parse", "HEAD"]).stdout).unwrap().trim().to_owned();
    let ask = |old: &str, bytes: usize| {
        format!(r#"{{"git_push":"github:example/web","branch":"bot/new","old":{old},"new":"{new}","pack_bytes":{bytes}}}"#)
    };
    let garbage = "x".repeat(50);
    for (line, why) in [
        (ask("null", 50) + "\n" + &garbage, "the pack is not right"),
        (ask("null", 60) + "\n" + &garbage, "the push did not arrive whole"),
        (ask(&format!("\"{new}\""), 50) + "\n" + &garbage, "bot/new moved at GitHub: fetch and try again"),
        (ask("null", 200 << 20), "the push is too big"),
        (ask("null", 50).replace(&format!("\"new\":\"{new}\""), "\"new\":null"), "there is nothing to delete"),
        (ask(&format!("\"{new}\""), 50).replace("bot/new", "refs/tags/v7"), "a tag cannot be moved or deleted"),
        (ask("null", 50).replace("bot/new", "refs/tags/v7") + "\n" + &garbage, "push its branch first"),
        // Without the word, it is not a deletion.
        (ask("null", 50).replace(&format!(",\"new\":\"{new}\""), ""), "request not understood"),
        (ask("null", 50).replace("bot/new", "main"), "the policy does not let bot push to main"),
        (ask("null", 50).replace("bot/new", "bot/../x"), "request not understood"),
    ] {
        let said = raw(&w, &line);
        assert!(said.contains(why), "{why}: {said}");
    }

    // Without the app, nobody is even asked.
    let hub = w.dir.join("hub.yaml");
    let text = std::fs::read_to_string(&hub).unwrap();
    w.stop_hub();
    std::fs::write(&hub, text.lines().filter(|l| !l.starts_with("github:")).collect::<Vec<_>>().join("\n")).unwrap();
    w.start_hub();
    w.connected();
    fails(&push(&w, &["origin", "HEAD:bot/new"]).output().unwrap(), "the hub has no GitHub App");
}

#[test]
#[ignore = "needs systemd"]
fn the_token_is_for_one_approved_push_and_a_big_one_leaves_nothing_behind() {
    let (w, _server, api) = pushing_with_api();
    let token = |host: &str, id: &str| w.call(Some(w.token(host)), "POST", &format!("/api/v1/requests/{id}/github"), b"").0;
    let asks = || api.seen.lock().unwrap().iter().filter(|(what, _)| what.starts_with("POST /app/")).count();

    // Before the answer, after a no, for a command, for another host, and without being a host.
    let asked = self::asked(&w, &["origin", "HEAD:bot/x"]);
    assert_eq!((token("host-a", &asked.id), token("host-b", &asked.id)), (403, 403));
    assert_eq!(w.call(None, "POST", &format!("/api/v1/requests/{}/github", asked.id), b"").0, 401);
    w.deny(&asked.id);
    assert_eq!(token("host-a", &asked.id), 403);
    assert_ne!(asked.end().code, 0);
    let command = w.ask("host-a", &["--", "/bin/sleep", "3"]);
    w.approve(&command.id);
    assert_eq!(token("host-a", &command.id), 403);
    assert_eq!((command.end().code, asks()), (0, 0));

    // Too big for the start of the workflow, and it does not compress.
    let copy = w.home(BOT).join("web/random");
    sh(&format!("head -c 400000 /dev/urandom > {0}; chown {BOT}:{BOT} {0}", copy.display()));
    let new = commit(&w, "Something big", "small");
    let asked = self::asked(&w, &["origin", "HEAD:bot/x"]);
    assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
    let id = asked.id.clone();
    let ended = asked.end();
    assert_eq!(ended.code, 0, "{}", ended.stderr);
    assert_eq!(at(&w, "bot/x"), new);
    assert_eq!((token("host-a", &id), asks()), (403, 1));
    let seen = api.seen.lock().unwrap().clone();
    let asked_for =
        |start: &str| seen.iter().filter(|(what, _)| what.starts_with(start)).map(|(_, body)| body.clone()).collect::<Vec<_>>();
    let wanted = json!({ "repositories": ["web"], "permissions": { "actions": "write", "deployments": "write" } });
    assert_eq!(asked_for("POST /app/"), [wanted]);
    let parts = asked_for("POST /repos/example/web/deployments");
    assert!(parts.len() > 7 && parts.len() == asked_for("DELETE ").len(), "{}", parts.len());
    assert_eq!(std::fs::read_dir(w.dir.join("api/parts")).unwrap().count(), 0);
    assert!(!w.log("host-a").contains("ghs_") && !w.hub_log().contains("ghs_"));

    // One that was deleted and nobody heard about it: the second try says that it is not there, which is what was wanted.
    std::fs::write(w.dir.join("api/lost-delete"), "").unwrap();
    sh(&format!("head -c 400000 /dev/urandom > {0}; chown {BOT}:{BOT} {0}", copy.display()));
    commit(&w, "Big, once more", "small, once more");
    let asked = self::asked(&w, &["origin", "HEAD:bot/x"]);
    assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
    let ended = asked.end();
    assert!(
        ended.code == 0 && !ended.stderr.contains("deployments") && !w.dir.join("api/lost-delete").exists(),
        "{}",
        ended.stderr
    );
    assert_eq!(std::fs::read_dir(w.dir.join("api/parts")).unwrap().count(), 0);

    // If GitHub does not delete them, the push is done and the requester knows that they are there.
    std::fs::write(w.dir.join("api/keeps"), "").unwrap();
    sh(&format!("head -c 400000 /dev/urandom > {0}; chown {BOT}:{BOT} {0}", copy.display()));
    let new = commit(&w, "Something else that is big", "small again");
    let asked = self::asked(&w, &["origin", "HEAD:bot/x"]);
    assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
    let ended = asked.end();
    assert!(ended.code == 0 && ended.stderr.contains("deployments of the repository still have parts"), "{}", ended.stderr);
    assert_eq!(at(&w, "bot/x"), new);
}

#[test]
#[ignore = "needs systemd"]
fn an_answer_of_github_that_is_lost_is_not_told_as_a_push_that_failed() {
    let (w, _server, api) = pushing_with_api();
    std::fs::write(w.dir.join("api/lost-start"), "").unwrap();
    let new = String::from_utf8(git(&w, "bot", BOT, &["-C", "web", "rev-parse", "HEAD"]).stdout).unwrap().trim().to_owned();
    let asked = self::asked(&w, &["origin", "HEAD:bot/x"]);
    assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
    let ended = asked.end();
    assert_eq!((ended.code, at(&w, "bot/x")), (0, new), "{}", ended.stderr);
    let starts = api.seen.lock().unwrap().iter().filter(|(what, _)| what.ends_with("/dispatches")).count();
    assert_eq!(starts, 1);

    // Somebody stopped the run after it had pushed.
    std::fs::write(w.dir.join("api/stopped"), "").unwrap();
    let new = commit(&w, "Another one", "another");
    let asked = self::asked(&w, &["origin", "HEAD:bot/z"]);
    assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
    let ended = asked.end();
    assert!(ended.code != 0 && ended.stderr.contains("the gate was stopped, and it is not known"), "{}", ended.stderr);
    assert_eq!(at(&w, "bot/z"), new);
    std::fs::remove_file(w.dir.join("api/stopped")).unwrap();

    // A part that may be there: nothing is pushed, the others are deleted, and the requester hears about it.
    std::fs::write(w.dir.join("api/lost-part"), "").unwrap();
    let big = w.home(BOT).join("web/big");
    sh(&format!("head -c 400000 /dev/urandom > {0}; chown {BOT}:{BOT} {0}", big.display()));
    commit(&w, "Something big", "small");
    let asked = self::asked(&w, &["origin", "HEAD:bot/y"]);
    assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
    let ended = asked.end();
    assert!(ended.code != 0 && ended.stderr.contains("did not say if it made 1 more deployments"), "{}", ended.stderr);
    assert_eq!((at(&w, "bot/y"), std::fs::read_dir(w.dir.join("api/parts")).unwrap().count()), (String::new(), 1));
}

#[test]
#[ignore = "needs systemd"]
fn a_gate_that_takes_too_long_is_stopped_before_the_push_is_told_as_failed() {
    let (mut w, _server, api) = pushing_with_api();
    w.restart_with("host-a", "nedryd.yaml", |t| t.replace("github: {", "github: {gate_seconds: 2, "));
    w.connected();
    std::fs::write(w.dir.join("api/slow"), "").unwrap();
    let asked = self::asked(&w, &["origin", "HEAD:bot/x"]);
    assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
    let ended = asked.end();
    assert!(
        ended.code != 0 && ended.stderr.contains("It is not known if it pushed: https://github.example/run"),
        "{}",
        ended.stderr
    );
    let stopped = api.seen.lock().unwrap().iter().filter(|(what, _)| what.ends_with("/actions/runs/41/cancel")).count();
    assert_eq!((stopped, at(&w, "bot/x")), (1, String::new()));
}

#[test]
#[ignore = "needs systemd"]
fn a_branch_is_deleted_and_a_tag_is_made_only_with_approval() {
    let (w, _server) = pushing();
    let web = w.dir.join("github/example/web.git");
    let there = |name: &str| sh(&format!("git -c safe.directory='*' -C {} rev-parse -q --verify {name} || true", web.display()));
    let seen = |asked: &Asked| -> serde_json::Value { serde_json::from_slice(&w.look(&asked.id).1).unwrap() };
    let yes = |asked: Asked| {
        assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
        let ended = asked.end();
        assert_eq!(ended.code, 0, "{}", ended.stderr);
    };
    let local = |args: &[&str]| {
        let who = ["-C", "web", "-c", "user.name=Bot", "-c", "user.email=bot@example.com"];
        let out = git(&w, "bot", BOT, &[&who[..], args].concat());
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    };
    let refused = |args: &[&str], why: &str| fails(&push(&w, args).output().unwrap(), why);
    let new = at(&w, "main");

    // A tag of a commit that is not there, with a text or without it, is refused before anybody is asked.
    local(&["tag", "v0"]);
    local(&["tag", "-a", "v0a", "-m", "Not there"]);
    refused(&["origin", "v0"], "GitHub does not have that commit: push its branch first");
    refused(&["origin", "v0a"], "GitHub does not have that commit: push its branch first");

    // One without a text, and one with it.
    local(&["tag", "v1", "origin/main"]);
    let asked = self::asked(&w, &["origin", "v1"]);
    let request = seen(&asked);
    assert_eq!(
        (&request["branch"], &request["new"], &request["old"]),
        (&"refs/tags/v1".into(), &new.clone().into(), &serde_json::Value::Null)
    );
    assert_eq!((&request["look"]["tip"], &request["look"]["commits_total"]), (&"main".into(), &1.into()));
    assert_eq!((request["look"]["commits"][0]["id"].as_str(), there("refs/tags/v1")), (Some(new.as_str()), String::new()));
    yes(asked);
    assert_eq!(there("refs/tags/v1"), new);
    local(&["tag", "-a", "v2", "-m", "Second <b>version</b>", "origin/main"]);
    let asked = self::asked(&w, &["origin", "v2"]);
    let request = seen(&asked);
    assert_eq!((&request["look"]["message"], &request["look"]["tip"]), (&"Second <b>version</b>".into(), &"main".into()));
    assert_eq!(request["look"]["commits"][0]["id"], new.as_str());
    yes(asked);
    assert_eq!(there("refs/tags/v2^{commit}"), new);

    // A commit that is not the last one of any branch: it says so.
    commit(&w, "Another one", "another");
    yes(self::asked(&w, &["origin", "HEAD:bot/x"]));
    local(&["tag", "v3", "HEAD~1"]);
    let asked = self::asked(&w, &["origin", "v3"]);
    assert_eq!(seen(&asked)["look"].get("tip"), None);
    w.deny(&asked.id);
    assert_ne!(asked.end().code, 0);
    assert_eq!(there("refs/tags/v3"), "");

    // Nobody moves or deletes one, and the name inside is the name outside.
    refused(&["--force", "origin", "HEAD:refs/tags/v1"], "a tag cannot be moved or deleted through Nedry");
    refused(&["origin", ":refs/tags/v1"], "a tag cannot be moved or deleted through Nedry");
    refused(&["origin", "refs/tags/v2:refs/tags/v9"], "that is not a commit: make the tag again");
    assert_eq!((there("refs/tags/v1"), there("refs/tags/v9")), (new, String::new()));

    // A branch: denied, moved in between, and deleted.
    let last = at(&w, "bot/x");
    let asked = self::asked(&w, &["origin", "--delete", "bot/x"]);
    let request = seen(&asked);
    assert_eq!((&request["old"], request.get("new")), (&last.clone().into(), Some(&serde_json::Value::Null)));
    assert_eq!((&request["look"]["advances"], &request["look"]["commits"][0]["id"]), (&false.into(), &last.clone().into()));
    w.deny(&asked.id);
    assert_ne!(asked.end().code, 0);
    assert_eq!(at(&w, "bot/x"), last);

    let asked = self::asked(&w, &["origin", "--delete", "bot/x"]);
    sh(&format!("git -c safe.directory='*' -C {0} update-ref refs/heads/bot/x main && chown -R git {0}", web.display()));
    assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
    let ended = asked.end();
    assert!(
        ended.code != 0 && ended.stderr.contains("the gate of the repository did not do it: https://github.example/run"),
        "{}",
        ended.stderr
    );
    assert_eq!(at(&w, "bot/x"), at(&w, "main"));

    assert!(git(&w, "bot", BOT, &["-C", "web", "fetch", "-q"]).status.success());
    yes(self::asked(&w, &["origin", "--delete", "bot/x"]));
    assert_eq!(at(&w, "bot/x"), "");
    refused(&["origin", ":bot/x"], "");
}

#[test]
#[ignore = "needs systemd"]
fn a_push_opens_its_pull_request_only_if_it_was_asked_and_approved() {
    let (w, _server, api) = pushing_with_api();
    let seen = |start: &str| -> Vec<Value> {
        api.seen.lock().unwrap().iter().filter(|(what, _)| what.starts_with(start)).map(|(_, body)| body.clone()).collect()
    };
    let with = |args: &[&str]| Asked::wait(push(&w, args).env("NEDRY_PULL_REQUEST", "1").spawn().unwrap());
    let yes = |asked: Asked| {
        assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
        let ended = asked.end();
        assert_eq!(ended.code, 0, "{}", ended.stderr);
        ended.stderr
    };
    let request = |asked: &Asked| -> Value { serde_json::from_slice(&w.look(&asked.id).1).unwrap() };

    // Without asking for it there is none, and the token cannot open one.
    let asked = self::asked(&w, &["origin", "HEAD:bot/x"]);
    assert_eq!(request(&asked).get("pull_request"), None);
    assert!(!yes(asked).contains("pull request"));
    assert!(seen("POST /app/")[0]["permissions"].get("pull_requests").is_none());

    // The branch is there even if the pull request is not, and Git has to know.
    std::fs::write(w.dir.join("api/nopulls"), "").unwrap();
    let new = commit(&w, "Without it", "without");
    assert!(
        yes(with(&["origin", "HEAD:bot/x"])).contains("it is pushed, but the pull request was not opened: GitHub answered 422")
    );
    assert_eq!(at(&w, "bot/x"), new);
    std::fs::remove_file(w.dir.join("api/nopulls")).unwrap();
    let before = seen("POST /repos/example/web/pulls").len();

    commit(&w, "Another one", "another");
    let asked = with(&["origin", "HEAD:bot/x"]);
    assert_eq!(request(&asked)["pull_request"], true);
    assert!(yes(asked).contains("the pull request: https://github.example/pull/1"));
    assert_eq!(seen("POST /app/")[2]["permissions"]["pull_requests"], "write");
    let wanted = json!({ "title": "Another one", "head": "bot/x", "base": "main", "body": "Please" });
    assert_eq!(seen("POST /repos/example/web/pulls")[before..], [wanted]);

    // The next push of that branch finds it open.
    commit(&w, "One more", "more");
    assert!(yes(with(&["origin", "HEAD:bot/x"])).contains("https://github.example/pull/1"));
    assert_eq!(seen("POST /repos/example/web/pulls").len(), before + 1);
    // GitHub made its workflows wait for somebody, and this approval was enough.
    assert_eq!(seen("POST /repos/example/web/actions/runs/31/approve").len(), 1);
    // If GitHub does not let it, the push is done all the same and the requester knows what is left.
    std::fs::write(w.dir.join("api/stuck"), "").unwrap();
    commit(&w, "And one more", "last");
    assert!(yes(with(&["origin", "HEAD:bot/x"])).contains("/pull/1 (its workflows wait: press"));
    // The workflows of the main branch that want to know about each push.
    let told = std::fs::read_to_string(w.dir.join("api/told")).unwrap();
    let told: Vec<Value> = told.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(told.len(), 5);
    assert_eq!((&told[3]["event_type"], &told[3]["client_payload"]["ref"]), (&json!("nedry-push"), &json!("refs/heads/bot/x")));

    let out = push(&w, &["origin", "--delete", "bot/x"]).env("NEDRY_PULL_REQUEST", "1").output().unwrap();
    fails(&out, "a pull request is for a branch that is pushed");
}

const PAGE: (&str, &str) = ("https://access.example.com", "access.example.com");

/// `bot` asks for access to a repository. The request that the page gets, once the signatures of the host are checked.
fn ask_access(w: &World, host_key: &Value, args: &[&str]) -> (Asked, Vec<u8>, Value) {
    let mut command = Command::new(binary("nedry"));
    command.arg("access").args(args).env("NEDRY_SOCKET", w.socket("host-a", "bot")).uid(BOT).gid(BOT);
    let asked = Asked::wait(command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap());
    let sealed: Value = serde_json::from_slice(&w.look(&asked.id).1).unwrap();
    let part = |name: &str| nedry_core::unb64(sealed[name].as_str().unwrap()).unwrap();
    let bytes = part("access");
    // The page learned from the terminal which keys are the ones of the host.
    let text = |name: &str| sealed[name].as_str().unwrap();
    assert_eq!(nedry_core::host_key_id(text("host_es256"), text("host_mldsa65")), host_key.as_str().unwrap());
    use aws_lc_rs::signature::*;
    let signed = nedry_core::challenge(nedry_core::ACCESS_CONTEXT, &bytes);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, part("host_es256")).verify(&signed, &part("es256")).unwrap();
    PqdsaVerifier::new(&ParsedPublicKey::new(&ML_DSA_65, part("host_mldsa65")).unwrap())
        .unwrap()
        .verify_with_context(&bytes, b"nedry/v1/access-host", &part("mldsa65"))
        .unwrap();
    assert_eq!(sealed["page"], "https://access.example.com/nedry");
    let access = serde_json::from_slice(&bytes).unwrap();
    (asked, bytes, access)
}

#[test]
#[ignore = "needs systemd"]
fn access_to_a_repository_takes_one_approval_of_the_page_that_gives_it() {
    let (mut w, _server) = world("");
    let (repo, url) = ("github:example/secret", "git@github.com:example/secret.git");
    let plain = |w: &World| {
        let mut command = Command::new(binary("nedry"));
        command.args(["access", repo]).env("NEDRY_SOCKET", w.socket("host-a", "bot")).uid(BOT).gid(BOT).output().unwrap()
    };
    fails(&plain(&w), "this host does not give access from the phone");
    w.sign_policies("host-a");
    w.restart_with("host-a", "nedryd.yaml", |t| t + "access_page: https://access.example.com/nedry\n");
    w.connected();
    fails(&plain(&w), "no passkey may give access");
    let giver = nedry_testkey::SoftKey::new();
    let terminal = Terminal::access(&w, "host-a", &[]);
    let (path, answer, tells) = answer_access(&giver, &terminal.secret, |_| ());
    assert_eq!(w.post(ORIGIN, &path, &answer), 200);
    assert!(terminal.end().0);

    let policy = |w: &World| std::fs::read_to_string(w.dir.join("host-a/policy.yaml")).unwrap();
    let key = w.dir.join("host-a/keys/bot/github/example/secret.read");
    let before = policy(&w);
    let sign = |bytes: &[u8]| giver.prove(nedry_core::ACCESS_CONTEXT, bytes, PAGE.0, PAGE.1).assertion;

    // Denied, signed with the passkey of the hub, or with the policy changed in between: nothing stays.
    let (asked, ..) = ask_access(&w, &tells["host_key"], &[repo]);
    fails(&plain(&w), "another access is waiting");
    w.deny(&asked.id);
    assert_eq!(asked.end().code, 120);
    let (asked, bytes, _) = ask_access(&w, &tells["host_key"], &[repo]);
    let hub = w.key.prove(nedry_core::ACCESS_CONTEXT, &bytes, ORIGIN, NAME).assertion;
    assert_eq!(w.answer(&asked.id, &hub), 200);
    assert_ne!(asked.end().code, 0);
    w.logged("host-a", "ALERT bad approval");
    let (asked, bytes, _) = ask_access(&w, &tells["host_key"], &[repo]);
    std::fs::write(w.dir.join("host-a/policy.yaml"), format!("{before}# changed\n")).unwrap();
    assert_eq!(w.answer(&asked.id, &sign(&bytes)), 200);
    let ended = asked.end();
    assert!(ended.code != 0 && ended.stderr.contains("the policy changed"), "{}", ended.stderr);
    std::fs::write(w.dir.join("host-a/policy.yaml"), &before).unwrap();
    assert!(!key.exists() && policy(&w) == before);
    fails(&git(&w, "bot", BOT, &["ls-remote", url]), "the policy does not let bot read");

    let (asked, bytes, access) = ask_access(&w, &tells["host_key"], &["--reason", "To fix the title", repo]);
    let is = |place: &str, value: Value| assert_eq!(access.pointer(place), Some(&value), "{place}");
    is("/repo", repo.into());
    is("/create", false.into());
    is("/branches", json!(["bot/*"]));
    is("/reason", "To fix the title".into());
    is("/key_title", "nedry/host-a/bot/read".into());
    assert!(access["gate"].as_str().unwrap().contains("bot/*"));
    assert!(!access.to_string().contains("PRIVATE KEY") && access["read_key"].as_str().unwrap().starts_with("ssh-ed25519 "));
    register(&w, access["read_key"].as_str().unwrap());
    let id = asked.id.clone();
    assert_eq!(w.answer(&asked.id, &sign(&bytes)), 200);
    let ended = asked.end();
    assert!(ended.code == 0 && ended.stderr.contains("ask to push to bot/*"), "{}", ended.stderr);
    w.reaches(&id, "succeeded");
    assert!(policy(&w).starts_with(before.trim_end()));
    w.logged("host-a", r#""audit":"access""#);

    // At once, without anything by hand.
    let out = git(&w, "bot", BOT, &["clone", "-q", url]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let push = |to: &str| git(&w, "bot", BOT, &["-C", "secret", "push", "origin", to]);
    fails(&push("main:other"), "the policy does not let bot push to other");
    // This one gets as far as this hub, that has no app.
    fails(&push("main:refs/heads/bot/x"), "the hub has no GitHub App");
    fails(&git(&w, "reviewer", REVIEWER, &["ls-remote", url]), "the policy does not let reviewer read");
    fails(&plain(&w), "already");
    // The same answer again is for nobody.
    assert_ne!(w.answer(&id, &sign(&bytes)), 200);
}
