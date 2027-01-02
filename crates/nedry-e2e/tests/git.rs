//! Repositories of GitHub, with a real SSH server, real Git and real systemd:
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
    let mut server = Server { process: process.unwrap(), port };
    let start = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(server.process.try_wait().unwrap().is_none(), "sshd ended: {}", std::fs::read_to_string(at.join("log")).unwrap());
        assert!(start.elapsed() < PATIENCE, "sshd does not answer");
        std::thread::sleep(Duration::from_millis(20));
    }
    server
}

/// Where that server is, as the host and the keeper write it.
fn address(w: &World, server: &Server) -> String {
    let key = std::fs::read_to_string(w.dir.join("github/host.pub")).unwrap();
    let key = key.split(' ').take(2).collect::<Vec<_>>().join(" ");
    format!("host: 127.0.0.1, port: {}, host_key: \"{key}\"", server.port)
}

/// One that only reads, without a keeper.
fn world(options: &str) -> (World, Server) {
    let mut w = World::with(Setup { systemd: true, list: true, ..Setup::default() });
    let server = server(&w.dir, options);
    w.restart_with("host-a", "policy.yaml", |t| t + READS);
    let address = address(&w, &server);
    w.restart_with("host-a", "nedryd.yaml", |t| format!("{t}github: {{{address}}}\n"));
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
/// What the owner does at GitHub.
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
fn the_keys_of_the_host_only_read() {
    let (w, _server) = world("");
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

    assert!(run(&["remove", "bot", repo]).0);
    assert_eq!(run(&["list"]).1, "bot\tgithub:example/other\tread\n");
    assert!(!folder.join("web.read.pub").exists() && !run(&["remove", "bot", repo]).0);
}

/// The rule that access gives, with tags too.
fn with_tags(text: String) -> String {
    let (branches, new) = (r#""branches":["bot/*"]"#, r#""branches":["bot/*"],"tags":["v*"]"#);
    assert!(text.contains(branches), "{text}");
    text.replace(branches, new)
}

/// Everything in place but the access to a repository: the module on both sides, the App, and a keeper that believes host A.
fn ready(apart: bool) -> (World, Server, Api) {
    let mut w = World::with(Setup { systemd: true, list: true, ..Setup::default() });
    let server = server(&w.dir, "");
    let api = Api::start(&w.dir.join("api"), &w.dir.join("github"), "localhost", 0);
    w.sign_policies("host-a");
    let address = address(&w, &server);
    w.module(&api, &address, apart);
    assert!(w.trust("host-a").contains("host-a"));
    assert_eq!(w.post(ORIGIN, "/api/v1/github/app", &json!({ "code": "the-code" })), 200);
    (w, server, api)
}
/// The same, with access to `example/web`, and a copy of it with one commit more.
fn pushing_at(apart: bool) -> (World, Server, Api) {
    let (w, server, api) = ready(apart);
    let (asked, _) = ask_access(&w, &["github:example/web"]);
    assert_eq!(w.answer(&asked.id, &gives(&w, &asked.id)), 200);
    let ended = asked.end();
    assert_eq!(ended.code, 0, "{}", ended.stderr);
    assert!(git(&w, "bot", BOT, &["clone", "-q", "git@github.com:example/web.git"]).status.success());
    commit(&w, "Adds a file", "new");
    (w, server, api)
}
fn pushing() -> (World, Server, Api) {
    pushing_at(false)
}

/// `bot` asks for access to a repository. What the phone gets.
fn ask_access(w: &World, args: &[&str]) -> (Asked, Value) {
    let asked = Asked::wait(access(w, args).spawn().unwrap());
    let request = serde_json::from_slice(&w.look(&asked.id).1).unwrap();
    (asked, request)
}
fn access(w: &World, args: &[&str]) -> Command {
    let mut command = Command::new(binary("nedry"));
    command.arg("access").args(args).env("NEDRY_SOCKET", w.socket("host-a", "bot")).uid(BOT).gid(BOT);
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    command
}
fn gives(w: &World, id: &str) -> nedry_core::Assertion {
    w.key.prove(nedry_core::ACCESS_CONTEXT, &w.look(id).1, ORIGIN, NAME).assertion
}

/// GitHub gives the key of the app to the keeper, which keeps it. Nobody else can bring one.
#[test]
#[ignore = "needs systemd"]
fn the_keeper_gets_its_app_with_a_code_and_keeps_it() {
    let mut w = World::with(Setup { systemd: true, list: true, ..Setup::default() });
    let server = server(&w.dir, "");
    let api = Api::start(&w.dir.join("api"), &w.dir.join("github"), "localhost", 0);
    // Without the module there is nothing of it.
    for (method, path) in [("GET", "/github"), ("GET", "/api/v1/keeper"), ("POST", "/api/v1/keeper"), ("POST", "/api/v1/pushes")]
    {
        assert_eq!(w.call(Some(w.token("host-a")), method, path, b"").0, 404, "{method} {path}");
    }
    assert!(!String::from_utf8_lossy(&w.call(None, "GET", "/settings", b"").1).contains("\"level\""));
    // What the agents of this host read about Git: nothing until it is on.
    let guide = |w: &World| {
        let mut show = Command::new(binary("nedry"));
        show.args(["skill", "show"]).env("NEDRY_SOCKET", w.socket("host-a", "bot")).uid(BOT).gid(BOT);
        String::from_utf8(show.output().unwrap().stdout).unwrap()
    };
    assert!(!guide(&w).contains("nedry push") && guide(&w).contains("nothing to do with Git on this host"));
    let address = address(&w, &server);
    w.module(&api, &address, false);
    w.connected();
    assert!(guide(&w).contains("nedry push"));
    let bring = |w: &World, origin: &str, code: &str| w.post(origin, "/api/v1/github/app", &json!({ "code": code }));
    assert_eq!(bring(&w, "https://evil.example.com", "the-code"), 403);
    for bad in ["", "../../app", "a?b", "a b", &"a".repeat(201), "another"] {
        assert_eq!(bring(&w, ORIGIN, bad), 502, "{bad}");
    }
    let file = w.dir.join("data/keeper/github-app.json");
    assert!(!file.exists());
    assert_eq!(bring(&w, ORIGIN, "the-code"), 200);
    let kept = std::fs::read_to_string(&file).unwrap();
    // Only what it needs: GitHub gives more secrets.
    assert!(kept.contains("PRIVATE KEY") && !kept.contains("client_secret"));
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    w.stop_hub();
    w.start_hub();
    assert_eq!(bring(&w, ORIGIN, "the-code"), 502);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), kept);

    // Only a host brings orders, and what is not one goes no further.
    let bring = |token: Option<String>, body: &[u8]| w.call(token, "POST", "/api/v1/keeper", body);
    assert_eq!(bring(None, b"").0, 401);
    for (body, why) in [(&b""[..], "did not arrive whole"), (b"\xff\xff\xff\xff", "too long"), (b"\0\0\0\x02{}", "not valid")] {
        let (status, said) = bring(Some(w.token("host-a")), body);
        assert!(status == 400 && String::from_utf8_lossy(&said).contains(why), "{status} {}", String::from_utf8_lossy(&said));
    }
}

/// The level without the risk accepted does not start.
#[test]
fn the_hub_does_not_have_the_keeper_inside_by_accident() {
    let w = World::with(Setup { list: true, ..Setup::default() });
    let text = std::fs::read_to_string(w.dir.join("hub.yaml")).unwrap();
    let file = w.dir.join("other.yaml");
    std::fs::write(&file, format!("{text}keeper: {{level: inside}}\n")).unwrap();
    let out = Command::new(binary("nedry-hub")).arg(&file).output().unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("accept_risk: true"));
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
    let (w, _server, _api) = pushing();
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
    let (mut w, _server, _api) = pushing();
    w.restart_with("host-a", "policy.yaml", with_tags);
    w.connected();
    let refused = |args: &[&str], why: &str| fails(&push(&w, args).output().unwrap(), why);
    refused(&["origin", "HEAD:main"], "main changes only through a pull request");
    refused(&["origin", "HEAD:refs/heads/Master"], "Master changes only through a pull request");
    refused(&["origin", "HEAD:other"], "the policy does not let bot push to other of github:example/web");
    refused(&["origin", "HEAD:refs/tags/x1"], "the policy does not let bot push to refs/tags/x1 of github:example/web");
    refused(&["origin", "HEAD:refs/notes/v1"], "only branches and tags can be pushed through Nedry");
    refused(&["origin", "HEAD:bot/a", "HEAD:bot/b"], "push one branch or tag at a time");
    refused(&["origin", ":main"], "main changes only through a pull request");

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
    assert!(ended.code != 0 && ended.stderr.contains("the server refused it"), "{}", ended.stderr);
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
        (ask("null", 50).replace("bot/new", "main"), "main changes only through a pull request"),
        (ask("null", 50).replace("bot/new", "bot/../x"), "request not understood"),
    ] {
        let said = raw(&w, &line);
        assert!(said.contains(why), "{why}: {said}");
    }

    // Without the module on the hub, or on the host, nobody is even asked.
    let hub = w.dir.join("hub.yaml");
    let text = std::fs::read_to_string(&hub).unwrap();
    w.stop_hub();
    std::fs::write(&hub, text.lines().filter(|l| !l.starts_with("keeper:")).collect::<Vec<_>>().join("\n")).unwrap();
    w.start_hub();
    w.connected();
    fails(&push(&w, &["origin", "HEAD:bot/new"]).output().unwrap(), "the hub does not have the GitHub module on");
    let without = |t: String| t.lines().filter(|l| !l.starts_with("github:")).map(|l| format!("{l}\n")).collect();
    w.restart_with("host-a", "nedryd.yaml", without);
    w.connected();
    let off = "this host does not have the GitHub module on";
    fails(&push(&w, &["origin", "HEAD:bot/new"]).output().unwrap(), off);
    fails(&git(&w, "bot", BOT, &["ls-remote", "git@github.com:example/web.git"]), off);
    fails(&access(&w, &["github:example/secret"]).output().unwrap(), off);
}

/// The keeper in its own process, and a push that is bigger than what the hub keeps in memory.
#[test]
#[ignore = "needs systemd"]
fn the_keeper_apart_does_the_same_and_without_it_nobody_is_asked() {
    let (mut w, _server, api) = pushing_at(true);
    let big = w.home(BOT).join("web/random");
    sh(&format!("head -c 6000000 /dev/urandom > {0}; chown {BOT}:{BOT} {0}", big.display()));
    let new = commit(&w, "Something big", "small");
    let asked = self::asked(&w, &["origin", "HEAD:bot/x"]);
    let signed = signed(&w, &asked.id);
    assert_eq!(w.answer(&asked.id, &signed), 200);
    let ended = asked.end();
    assert_eq!((ended.code, at(&w, "bot/x")), (0, new), "{}", ended.stderr);
    // The key that writes is only in the folder of the keeper, and nothing of it is in the hub.
    assert!(w.dir.join("keeper/keys/example/web.write").is_file() && !w.dir.join("data/keeper").exists());
    assert!(!sh(&format!("grep -rl 'PRIVATE KEY' {}/data || true", w.dir.display())).contains("data"));
    // The token of GitHub is for that repository.
    let seen = api.seen.lock().unwrap().clone();
    let tokens: Vec<_> = seen.iter().filter(|(what, _)| what.starts_with("POST /app/")).collect();
    assert!(!tokens.is_empty() && tokens.iter().all(|(_, body)| body["repositories"] == json!(["web"])), "{tokens:?}");

    // A host that the keeper does not believe any more, and a keeper that is not there.
    commit(&w, "Another one", "another");
    let refused = |w: &World, why: &str| fails(&push(w, &["origin", "HEAD:bot/x"]).output().unwrap(), why);
    let forget = Command::new(binary("nedry-keeper"))
        .args(["forget", "host-a"])
        .env("NEDRY_KEEPER_CONFIG", w.dir.join("keeper.yaml"))
        .status();
    assert!(forget.unwrap().success());
    refused(&w, "the keeper does not know this host yet");
    w.trust("host-a");
    w.stop_keeper();
    refused(&w, "the keeper is not running");
    w.start_keeper();
    let asked = self::asked(&w, &["origin", "HEAD:bot/x"]);
    w.deny(&asked.id);
    assert_ne!(asked.end().code, 0);
}

#[test]
#[ignore = "needs systemd"]
fn a_branch_is_deleted_and_a_tag_is_made_only_with_approval() {
    let (mut w, _server, _api) = pushing();
    w.restart_with("host-a", "policy.yaml", with_tags);
    w.connected();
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
    assert!(ended.code != 0 && ended.stderr.contains("the server refused it"), "{}", ended.stderr);
    assert_eq!(at(&w, "bot/x"), at(&w, "main"));

    assert!(git(&w, "bot", BOT, &["-C", "web", "fetch", "-q"]).status.success());
    yes(self::asked(&w, &["origin", "--delete", "bot/x"]));
    assert_eq!(at(&w, "bot/x"), "");
    refused(&["origin", ":bot/x"], "");
}

#[test]
#[ignore = "needs systemd"]
fn a_push_opens_its_pull_request_only_if_it_was_asked_and_approved() {
    let (w, _server, api) = pushing();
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

    // Without asking for it there is none, and no token can open one.
    let asked = self::asked(&w, &["origin", "HEAD:bot/x"]);
    assert_eq!(request(&asked).get("pull_request"), None);
    assert!(!yes(asked).contains("/pull/"));
    assert!(seen("POST /app/").iter().all(|t| t["permissions"].get("pull_requests").is_none()));

    // The branch is there even if the pull request is not, and Git has to know.
    std::fs::write(w.dir.join("api/fails"), "POST /repos/example/web/pulls").unwrap();
    let new = commit(&w, "Without it", "without");
    let said = yes(with(&["origin", "HEAD:bot/x"]));
    assert!(said.contains("it is pushed, but there is no pull request") && said.contains("422"), "{said}");
    assert_eq!(at(&w, "bot/x"), new);
    std::fs::remove_file(w.dir.join("api/fails")).unwrap();
    let before = seen("POST /repos/example/web/pulls").len();

    commit(&w, "Another one", "another");
    let asked = with(&["origin", "HEAD:bot/x"]);
    assert_eq!(request(&asked)["pull_request"], true);
    assert!(yes(asked).contains("https://github.example/pull/1"));
    let wanted = json!({ "title": "Another one", "head": "bot/x", "base": "main", "body": "Please" });
    assert_eq!(seen("POST /repos/example/web/pulls")[before..], [wanted]);

    // The next push of that branch finds it open.
    commit(&w, "One more", "more");
    assert!(yes(with(&["origin", "HEAD:bot/x"])).contains("https://github.example/pull/1"));
    assert_eq!(seen("POST /repos/example/web/pulls").len(), before + 1);

    // With a title it says that the one of GitHub stays.
    let titled = |title: &str, to: &str| {
        Asked::wait(push(&w, &["origin", to]).env("NEDRY_PULL_REQUEST", "1").env("NEDRY_TITLE", title).spawn().unwrap())
    };
    commit(&w, "test: more", "titled");
    assert!(yes(titled("feat: other", "HEAD:bot/x")).contains("keeps its title"));
    commit(&w, "test: one for another branch", "another-branch");
    let asked = titled("feat: <b>spaces</b> in the login", "HEAD:bot/z");
    assert_eq!(request(&asked)["title"], "feat: <b>spaces</b> in the login");
    yes(asked);
    let last = seen("POST /repos/example/web/pulls").pop().unwrap();
    assert_eq!((&last["title"], &last["head"]), (&json!("feat: <b>spaces</b> in the login"), &json!("bot/z")));
    // Nobody is asked for these.
    for (title, pull, why) in [("feat: x", "0", "with --pr"), (&*"x".repeat(257), "1", "256 characters")] {
        let mut refused = push(&w, &["origin", "HEAD:bot/w"]);
        fails(&refused.env("NEDRY_PULL_REQUEST", pull).env("NEDRY_TITLE", title).output().unwrap(), why);
    }

    let out = push(&w, &["origin", "--delete", "bot/x"]).env("NEDRY_PULL_REQUEST", "1").output().unwrap();
    fails(&out, "a pull request is for a branch that is pushed");
}

/// The page of an older hub would not show the title, so nobody is asked to sign it.
#[test]
#[ignore = "needs systemd"]
fn a_title_is_refused_if_the_hub_is_too_old_to_show_it() {
    let (mut w, _server, api) = pushing();
    let (port, asked) = older_hub(&w, "3 0 0.7.0");
    let real = w.hub_port.to_string();
    w.restart_with("host-a", "nedryd.yaml", |t| {
        assert!(t.contains(&real));
        t.replace(&real, &port.to_string())
    });
    w.connected();
    let pushes = || asked.lock().unwrap().iter().filter(|l| l.contains("/api/v1/pushes")).count();
    let opened = || api.seen.lock().unwrap().iter().filter(|(what, _)| what.starts_with("POST /repos/")).count();
    let before = opened();

    let args = ["push", "--reason", "Please", "--pr", "--title", "feat: x", "origin", "HEAD:bot/x"];
    let mut command = Command::new(binary("nedry"));
    command.args(args).env("NEDRY_SOCKET", w.socket("host-a", "bot")).env("HOME", w.home(BOT));
    // It starts Git, which looks for `nedry`.
    let folder = binary("nedry").parent().unwrap().display().to_string();
    command.env("PATH", format!("{folder}:{}", std::env::var("PATH").unwrap()));
    command.current_dir(w.home(BOT).join("web")).uid(BOT).gid(BOT).stdin(Stdio::null());
    let out = command.output().unwrap();
    fails(&out, "the hub has Nedry 0.7.0, too old for --title: update it");
    assert!(!String::from_utf8_lossy(&out.stderr).contains("/r/"));
    assert_eq!((pushes(), at(&w, "bot/x"), opened()), (0, String::new(), before));

    // The rest goes on as with that version.
    let asked = Asked::wait(push(&w, &["origin", "HEAD:bot/x"]).env("NEDRY_PULL_REQUEST", "1").spawn().unwrap());
    let request: Value = serde_json::from_slice(&w.look(&asked.id).1).unwrap();
    assert_eq!((request.get("title"), &request["pull_request"]), (None, &json!(true)));
    assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
    let ended = asked.end();
    assert!(ended.code == 0 && ended.stderr.contains("https://github.example/pull/1"), "{}", ended.stderr);
    assert!(pushes() == 1 && !at(&w, "bot/x").is_empty());
}

#[test]
#[ignore = "needs systemd"]
fn access_again_tells_a_keeper_that_does_not_know_it() {
    let (mut w, _server, _api) = pushing_at(true);
    let policy = || std::fs::read_to_string(w.dir.join("host-a/policy.yaml")).unwrap();
    let before = policy();
    // As when the rules were written by hand, or the keeper is a new one.
    w.stop_keeper();
    let given = std::fs::read(w.dir.join("keeper/given")).unwrap();
    std::fs::remove_file(w.dir.join("keeper/given")).unwrap();
    w.start_keeper();
    // Nobody is asked to approve what cannot be done.
    fails(&push(&w, &["origin", "HEAD:bot/x"]).output().unwrap(), "nedry access github:example/web");
    // It fails, and another requester gets the keeper in: this one can still ask, because GitHub may not have its key.
    std::fs::write(w.dir.join("api/fails"), "PUT /repos/example/web").unwrap();
    let (asked, _) = ask_access(&w, &["github:example/web"]);
    assert_eq!(w.answer(&asked.id, &gives(&w, &asked.id)), 200);
    assert_ne!(asked.end().code, 0);
    std::fs::remove_file(w.dir.join("api/fails")).unwrap();
    w.stop_keeper();
    std::fs::write(w.dir.join("keeper/given"), given).unwrap();
    w.start_keeper();
    let (asked, request) = ask_access(&w, &["github:example/web"]);
    assert_eq!((&request["branches"], &request["replaces"]), (&json!(["bot/*"]), &request["policy_sha256"]));
    assert_eq!(w.answer(&asked.id, &gives(&w, &asked.id)), 200);
    let ended = asked.end();
    assert_eq!((ended.code, std::fs::read_to_string(w.dir.join("host-a/policy.yaml")).unwrap()), (0, before), "{}", ended.stderr);
    fails(&access(&w, &["github:example/web"]).output().unwrap(), "already");
    let asked = self::asked(&w, &["origin", "HEAD:bot/x"]);
    w.deny(&asked.id);
    assert_ne!(asked.end().code, 0);
}

#[test]
#[ignore = "needs systemd"]
fn access_to_a_repository_takes_one_approval() {
    let (w, _server, api) = ready(false);
    let (repo, url) = ("github:example/secret", "git@github.com:example/secret.git");
    let policy = || std::fs::read_to_string(w.dir.join("host-a/policy.yaml")).unwrap();
    let key = w.dir.join("host-a/keys/bot/github/example/secret.read");
    let before = policy();
    let calls = || api.seen.lock().unwrap().len();
    let start = calls();

    // Denied, signed for something else, or with the policy changed in between: nothing stays, and GitHub hears nothing.
    let (asked, _) = ask_access(&w, &[repo]);
    fails(&access(&w, &[repo]).output().unwrap(), "another access is waiting");
    w.deny(&asked.id);
    assert_eq!(asked.end().code, 120);
    let (asked, _) = ask_access(&w, &[repo]);
    assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
    assert_ne!(asked.end().code, 0);
    w.logged("host-a", "ALERT bad approval");
    let (asked, _) = ask_access(&w, &[repo]);
    std::fs::write(w.dir.join("host-a/policy.yaml"), format!("{before}# changed\n")).unwrap();
    assert_eq!(w.answer(&asked.id, &gives(&w, &asked.id)), 200);
    let ended = asked.end();
    assert!(ended.code != 0 && ended.stderr.contains("the policy changed"), "{}", ended.stderr);
    std::fs::write(w.dir.join("host-a/policy.yaml"), &before).unwrap();
    assert_eq!((key.exists(), policy() == before, calls()), (false, true, start));
    fails(&git(&w, "bot", BOT, &["ls-remote", url]), "the policy does not let bot read");

    // Without the page of the host to compare with, the phone hears nothing.
    let (views, away) = (w.dir.join("view-host-a"), w.dir.join("view-away"));
    std::fs::rename(&views, &away).unwrap();
    fails(&access(&w, &[repo]).output().unwrap(), "the second view could not be written");
    std::fs::rename(&away, &views).unwrap();
    assert!(!key.exists() && policy() == before);

    // GitHub says no at the last step: no key stays there, nor here, and the policy is the one of before.
    std::fs::write(w.dir.join("api/fails"), "POST /repos/example/secret/keys").unwrap();
    let (asked, _) = ask_access(&w, &[repo]);
    let id = asked.id.clone();
    assert_eq!(w.answer(&id, &gives(&w, &id)), 200);
    let ended = asked.end();
    assert!(ended.code != 0 && ended.stderr.contains("GitHub answered 422"), "{}", ended.stderr);
    w.reaches(&id, "failed");
    // The key of here stays for the next try: GitHub may have it.
    assert!(key.exists() && policy() == before);
    std::fs::remove_file(w.dir.join("api/fails")).unwrap();

    let (asked, request) = ask_access(&w, &["--reason", "To fix the title", repo]);
    let is = |place: &str, value: Value| assert_eq!(request.pointer(place), Some(&value), "{place}");
    is("/repo", repo.into());
    is("/branches", json!(["bot/*"]));
    is("/reason", "To fix the title".into());
    is("/key_title", "nedry/host-a/bot/read".into());
    is("/view", "https://view.example.com".into());
    assert!(!request.to_string().contains("PRIVATE KEY") && request["read_key"].as_str().unwrap().starts_with("ssh-ed25519 "));
    // The same on the page of the host, which a hub that lies cannot change.
    let page = w.dir.join(format!("view-host-a/{}.html", asked.id));
    let shown = std::fs::read_to_string(&page).unwrap();
    assert!(shown.contains(repo) && shown.contains("bot/*") && shown.contains("To fix the title"), "{shown}");
    let (id, answer) = (asked.id.clone(), gives(&w, &asked.id));
    assert_eq!(w.answer(&id, &answer), 200);
    let ended = asked.end();
    assert!(ended.code == 0 && ended.stderr.contains("ask to push to bot/*"), "{}", ended.stderr);
    w.reaches(&id, "succeeded");
    assert!(!page.exists() && policy().starts_with(before.trim_end()));
    w.logged("host-a", r#""audit":"access done""#);

    // At once, without anything by hand.
    let out = git(&w, "bot", BOT, &["clone", "-q", url]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let push = |to: &str| git(&w, "bot", BOT, &["-C", "secret", "push", "origin", to]);
    fails(&push("main:other"), "the policy does not let bot push to other");
    fails(&git(&w, "reviewer", REVIEWER, &["ls-remote", url]), "the policy does not let reviewer read");
    fails(&access(&w, &[repo]).output().unwrap(), "already");
    // The same answer again is for nobody.
    assert_ne!(w.answer(&id, &answer), 200);
}

/// As `bot` in its copy of the repository.
fn pr(w: &World, args: &str) -> (i32, String) {
    let mut command = Command::new(binary("nedry"));
    command.arg("pr").args(args.split(' ')).env("NEDRY_SOCKET", w.socket("host-a", "bot")).env("HOME", w.home(BOT));
    let out = command.current_dir(w.home(BOT).join("web")).uid(BOT).gid(BOT).stdin(Stdio::null()).output().unwrap();
    (out.status.code().unwrap(), String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned())
}

/// One that is there, as if somebody had opened it at GitHub.
fn opened(api: &nedry_testkey::github::Api) {
    at_github(
        api,
        "POST",
        "/repos/example/web/pulls",
        &json!({ "title": "Fix the login", "head": "main", "base": "main", "body": "Done" }),
    );
}
fn at_github(api: &nedry_testkey::github::Api, method: &str, path: &str, body: &Value) {
    let client = nedry_http::Client {
        tls: nedry_http::client_config(&std::fs::read(&api.ca).unwrap()).unwrap(),
        name: "localhost".into(),
        address: format!("localhost:{}", api.port),
        token: Some("ghs_pretend".into()),
        says: Some(("User-Agent", "nedry".into())),
    };
    let mut open = client.connect(PATIENCE).unwrap();
    assert!(client.send(&mut open, method, path, body.to_string().as_bytes(), 9999).unwrap().status < 300);
}

/// Each thing is written once, after its own approval, and only if the pull request is still the one that was shown.
#[test]
#[ignore = "needs systemd"]
fn writing_on_a_pull_request_takes_an_approval() {
    for apart in [false, true] {
        let (w, _server, api) = pushing_at(apart);
        opened(&api);
        let ask = |args: &[&str]| {
            let mut command = Command::new(binary("nedry"));
            command.arg("pr").args(args).env("NEDRY_SOCKET", w.socket("host-a", "bot")).env("HOME", w.home(BOT));
            command.current_dir(w.home(BOT).join("web")).uid(BOT).gid(BOT).stdin(Stdio::null());
            Asked::wait(command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap())
        };
        let sign = |id: &str| w.key.prove(nedry_core::PULL_CONTEXT, &w.look(id).1, ORIGIN, NAME).assertion;
        let wrote = || {
            let mut seen = api.seen.lock().unwrap();
            let all: Vec<_> =
                seen.drain(..).filter(|(what, _)| !what.starts_with("GET ") && !what.ends_with("/access_tokens")).collect();
            all
        };
        wrote();

        // What the approver sees comes from GitHub.
        let asked = ask(&["comment", "1", "--body", "Done in the last commit", "--reason", "To answer"]);
        let seen: Value = serde_json::from_slice(&w.look(&asked.id).1).unwrap();
        assert_eq!((&seen["now"]["title"], &seen["now"]["author"]), (&json!("Fix the login"), &json!("nedry-x[bot]")));
        assert!(wrote().is_empty());
        let answer = sign(&asked.id);
        assert_eq!(w.answer(&asked.id, &answer), 200);
        let end = asked.end();
        assert!(end.code == 0 && end.stdout == "https://github.example/pull/1#1\n", "{} {}", end.stdout, end.stderr);
        let said = json!({ "body": "Done in the last commit" });
        assert_eq!(wrote(), [("POST /repos/example/web/issues/1/comments".to_owned(), said)]);

        // The signature of a push is good for nothing else.
        let asked = ask(&["comment", "1", "--body", "With the key of a push"]);
        assert_eq!(w.answer(&asked.id, &signed(&w, &asked.id)), 200);
        assert_eq!(asked.end().code, 123);
        let asked = ask(&["close", "1"]);
        w.deny(&asked.id);
        assert_eq!(asked.end().code, 120);
        assert!(wrote().is_empty());

        // Somebody changes it meanwhile.
        let asked = ask(&["edit", "1", "--body", "All new"]);
        assert_eq!(serde_json::from_slice::<Value>(&w.look(&asked.id).1).unwrap()["now"]["body"], "Done");
        at_github(&api, "PATCH", "/repos/example/web/pulls/1", &json!({ "body": "Done, and more" }));
        let other = json!({ "body": "Done, and more" });
        assert_eq!(wrote(), [("PATCH /repos/example/web/pulls/1".to_owned(), other)]);
        assert_eq!(w.answer(&asked.id, &sign(&asked.id)), 200);
        let end = asked.end();
        assert!(end.code == 1 && end.stderr.contains("another title, author or text"), "{}", end.stderr);
        assert!(wrote().is_empty());

        for (args, state) in [(["close", "1"], "closed"), (["reopen", "1"], "open")] {
            let asked = ask(&args);
            assert_eq!(w.answer(&asked.id, &sign(&asked.id)), 200);
            assert_eq!(asked.end().code, 0);
            assert_eq!(wrote(), [("PATCH /repos/example/web/pulls/1".to_owned(), json!({ "state": state }))]);
            assert!(pr(&w, "view 1").1.contains(state));
        }
        let log = w.log("host-a");
        assert!(log.contains(r#""audit":"pull request done""#) && !log.contains("Done in the last commit"), "{log}");

        // Nobody is asked for these.
        for (args, why) in [
            ("reopen 1", "it is open already"),
            ("comment 9 --body x", "pull request 9 is not there"),
            ("close 1 -R example/secret", "needs a git-push rule"),
            ("review 1 --body x --approve", "a person does it at GitHub"),
            ("merge 1", "not understood"),
        ] {
            let (code, said) = pr(&w, args);
            assert!(code != 0 && said.contains(why) && !said.contains("/r/"), "{args}: {said}");
        }
    }
}

/// The list, one with its comments, the checks and a log, without asking anybody, and only what the policy lets read.
#[test]
#[ignore = "needs systemd"]
fn pull_requests_are_read_without_asking() {
    for apart in [false, true] {
        let (w, _server, api) = pushing_at(apart);
        assert_eq!(pr(&w, "list"), (0, "No pull requests.\n".into()));
        opened(&api);
        let long: String = (0..60_000).map(|i| format!("line {i}\n")).collect();
        std::fs::write(w.dir.join("api/log"), format!("{long}the test failed\n")).unwrap();
        api.seen.lock().unwrap().clear();

        let (code, said) = pr(&w, "list");
        assert!(code == 0 && said.contains("#1\topen\tFix the login"), "{said}");
        let (code, said) = pr(&w, "view 1");
        assert!(code == 0 && said.contains("comment by admin (OWNER)") && said.contains("Please add a test"), "{said}");
        let (code, said) = pr(&w, "checks 1");
        assert!(code == 1 && said.contains("fail\ttests\tfailure\tjob 3"), "{said}");
        let (code, said) = pr(&w, "log 3");
        assert!(code == 0 && said.contains("(Only the end.)") && said.ends_with("the test failed\n"), "{said}");
        assert!(!said.contains("line 59000\n") && pr(&w, "log 3 --all").1.contains("line 59000\n"));
        // Nothing was written, and every token could only read.
        for (what, body) in api.seen.lock().unwrap().iter().filter(|(what, _)| !what.starts_with("GET ")) {
            assert!(what.ends_with("/access_tokens"), "{what}");
            assert!(body["permissions"].as_object().unwrap().values().all(|v| v == "read"), "{body}");
        }
        let log = w.log("host-a");
        assert!(log.contains(r#""audit":"see""#) && !log.contains("Please add a test"), "{log}");

        // What is not there, or not allowed.
        let (code, said) = pr(&w, "view 9");
        assert!(code == 1 && said.contains("pull request 9 is not there"), "{said}");
        let (code, said) = pr(&w, "list -R example/secret");
        assert!(code == 122 && said.contains("the policy does not let bot read"), "{said}");
        std::fs::write(w.dir.join("api/lacks"), "checks\n").unwrap();
        let (code, said) = pr(&w, "checks 1");
        assert!(code == 1 && said.contains("Its owner gives it these permissions"), "{said}");

        // A hub that invents a question, or a host without a token.
        let call = |token, body: &Value| w.call(token, "POST", "/api/v1/keeper/see", body.to_string().as_bytes());
        let invented = json!({ "bytes": nedry_core::b64(&serde_json::to_vec(&json!({ "v": 1, "host": "host-a", "requester": "bot",
            "repo": "github:example/web", "what": { "pull": 1 }, "created_at": 0 })).unwrap()), "host": { "es256": "", "mldsa65": "" } });
        let (status, said) = call(Some(w.token("host-a")), &invented);
        assert!(status == 422 && String::from_utf8_lossy(&said).contains("did not sign"), "{status}");
        assert_eq!(call(None, &invented).0, 401);
        let lock =
            |order: &str| Command::new(binary("nedry")).args([order, "--config"]).arg(w.dir.join("host-a")).status().unwrap();
        assert!(lock("lock").success());
        assert_eq!(pr(&w, "list").0, 122);
    }
}
