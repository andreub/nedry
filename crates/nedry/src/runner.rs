//! Runs an authorized request.
//!
//! Each step is its own transient systemd unit, so it does not inherit anything from the daemon, all its processes end
//! with it, and it goes on if the daemon restarts (then its output is lost, and a program
//! that cannot write may end). `runner: direct` is for containers without systemd.

use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, chown};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use nedry_approval::{AuthorizedPush, AuthorizedRequest};
use nedry_core::{Branch, Commit, EXIT_UNAVAILABLE, Look, PATH_DIRS, Request, Step, b64, unb64};
use nedry_policy::{Account, AllowedRead};
use rustix::process::{Pid, Signal, kill_process_group};

use crate::config::{self, GitHub, Runner};
use crate::deliver::Order;
use crate::git;
use crate::look::{self, Tag, Theirs};

pub const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
/// Same code as a shell gives for a killed program.
const KILLED: i32 = 137;

/// Files of one job, removed at the end.
struct JobDir(PathBuf);

impl Drop for JobDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs the steps in order and stops at the first failure. `output` receives (is stderr, bytes).
pub fn run(job: &AuthorizedRequest, runner: Runner, jobs: &Path, limit: Duration, output: impl Fn(bool, &[u8]) + Sync) -> i32 {
    let request = job.request();
    let user = match config::account(&request.run_as) {
        Ok(user) => user,
        Err(e) => {
            output(true, format!("nedry: {e}\n").as_bytes());
            return EXIT_UNAVAILABLE;
        }
    };
    match prepare(request, jobs, user.gid) {
        Err(e) => {
            output(true, format!("nedry: cannot prepare the job: {e}\n").as_bytes());
            EXIT_UNAVAILABLE
        }
        Ok(dir) => {
            for (step, number) in request.steps.iter().zip(1..) {
                let command = match runner {
                    Runner::Systemd => unit(request, step, number, &dir.0, &user, limit),
                    Runner::Direct => direct(request, step, &dir.0, &user),
                };
                let code = run_step(command, runner, None, limit, &output);
                if code != 0 {
                    return code;
                }
            }
            0
        }
    }
}

/// The approved copies. The user that runs the command can read them through its group, and only root can change them.
fn prepare(request: &Request, jobs: &Path, group: u32) -> std::io::Result<JobDir> {
    let path = jobs.join(&request.id);
    DirBuilder::new().mode(0o700).create(&path)?;
    let dir = JobDir(path);
    let share = |path: &Path| {
        chown(path, None, Some(group))?;
        std::fs::set_permissions(path, Permissions::from_mode(0o750))
    };
    for file in &request.files {
        let bytes = unb64(&file.content).ok_or_else(|| std::io::Error::other("content is not base64url"))?;
        OpenOptions::new().write(true).create_new(true).mode(0o700).open(dir.0.join(&file.name))?.write_all(&bytes)?;
        share(&dir.0.join(&file.name))?;
    }
    share(&dir.0)?;
    Ok(dir)
}

/// Removes what a daemon that stopped left behind, except what a command may still be using.
pub fn clean(jobs: &Path, limit: Duration) {
    for entry in std::fs::read_dir(jobs).into_iter().flatten().flatten() {
        let age = entry.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
        if age.is_none_or(|a| a > limit) {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// `{name}` becomes the path of the approved copy of that file.
fn argument(arg: &str, request: &Request, dir: &Path) -> PathBuf {
    let name = arg.strip_prefix('{').and_then(|a| a.strip_suffix('}'));
    match name.and_then(|n| request.files.iter().find(|f| f.name == n)) {
        Some(file) => dir.join(&file.name),
        None => PathBuf::from(arg),
    }
}

/// Everything that the command gets from its environment.
fn environment(request: &Request, user: &Account) -> Vec<(String, String)> {
    let fixed = [("PATH", PATH_DIRS.join(":")), ("HOME", user.home.clone()), ("LANG", "C.UTF-8".into())];
    let asked = request.env.iter().map(|(k, v)| (k.clone(), v.clone()));
    fixed.into_iter().map(|(k, v)| (k.to_owned(), v)).chain(asked).collect()
}

fn direct(request: &Request, step: &Step, dir: &Path, user: &Account) -> Command {
    let mut args = step.argv.iter().map(|a| argument(a, request, dir));
    let mut command = Command::new(args.next().unwrap_or_default());
    command.args(args).current_dir(&step.cwd).env_clear().envs(environment(request, user));
    if user.uid != 0 {
        // Without its other groups, which systemd does give.
        command.uid(user.uid).gid(user.gid);
    }
    command
}

/// `systemd-run` passes the arguments as a list, never through a shell, and gives back output and exit code.
fn unit(request: &Request, step: &Step, number: usize, dir: &Path, user: &Account, limit: Duration) -> Command {
    let mut command = Command::new(SYSTEMD_RUN);
    command.env_clear().args(["--quiet", "--wait", "--pipe", "--collect", "--service-type=exec"]);
    // Without this, systemd would replace `${NAME}` in the arguments: something else than what was signed.
    command.arg("--expand-environment=no");
    command.arg(format!("--unit=nedry-{}-{number}.service", request.id));
    command.arg(format!("--description=Nedry: approved request of {}", request.requester.name));
    command.arg(format!("--uid={}", user.name));
    command.arg(format!("--working-directory={}", step.cwd));
    command.arg(format!("--property=RuntimeMaxSec={}", limit.as_secs()));
    command.args(["--property=TimeoutStopSec=5", "--property=KillMode=control-group"]);
    command.args(environment(request, user).into_iter().map(|(k, v)| format!("--setenv={k}={v}")));
    command.arg("--").args(step.argv.iter().map(|a| argument(a, request, dir)));
    command
}

/// User without privileges that has the keys of services, each one only while it is in use.
pub const EXTERNAL_USER: &str = "nedry-ext";
const SSH: &str = "/usr/bin/ssh";
/// The post-quantum ones. With none of them there is no connection.
const KEY_EXCHANGE: [&str; 3] = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"];

pub struct GitRead<'a> {
    pub id: &'a str,
    pub key: &'a Path,
    pub github: &'a GitHub,
    pub v2: bool,
}

/// The post-quantum key exchanges that this SSH knows. An older one does not start with a name that it does not know.
fn key_exchange() -> Result<String, String> {
    let known = Command::new(SSH).env_clear().args(["-Q", "kex"]).output().map(|o| o.stdout).unwrap_or_default();
    let known = String::from_utf8_lossy(&known);
    let exchange: Vec<_> = KEY_EXCHANGE.into_iter().filter(|k| known.lines().any(|l| l == *k)).collect();
    if exchange.is_empty() {
        Err(format!("{SSH} is missing, or has no post-quantum key exchange"))
    } else {
        Ok(exchange.join(","))
    }
}

/// A unit that talks to GitHub as `nedry-ext`, with one key. The caller adds the program.
fn with_key(unit: &str, what: &str, key: &Path, github: &GitHub, limit: Duration) -> Command {
    let mut command = external(unit, what, limit);
    command.arg(format!("--property=LoadCredential=key:{}", key.display()));
    command.arg(format!("--property=SetCredential=known:github {}", github.host_key));
    command
}

/// A unit of `nedry-ext` with the network.
fn external(unit: &str, what: &str, limit: Duration) -> Command {
    let mut command = Command::new(SYSTEMD_RUN);
    command.env_clear().args(["--quiet", "--wait", "--pipe", "--collect", "--service-type=exec", "--expand-environment=no"]);
    command.arg(format!("--unit={unit}")).arg(format!("--description=Nedry: {what}"));
    command.arg(format!("--uid={EXTERNAL_USER}")).arg("--working-directory=/");
    command.arg("--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6");
    command.arg(format!("--property=RuntimeMaxSec={}", limit.as_secs()));
    command.args(SANDBOX.map(|p| format!("--property={p}")));
    command
}

/// The arguments of `ssh` in one of those units, up to the machine. None of them has spaces or quotes.
fn ssh_options(unit: &str, github: &GitHub, exchange: &str) -> Vec<String> {
    let secrets = format!("/run/credentials/{unit}");
    let mut args: Vec<String> = ["-F", "none", "-T", "-i"].map(str::to_owned).into();
    args.push(format!("{secrets}/key"));
    let options = [
        "BatchMode=yes".to_owned(),
        "IdentitiesOnly=yes".into(),
        "IdentityAgent=none".into(),
        "PreferredAuthentications=publickey".into(),
        "StrictHostKeyChecking=yes".into(),
        "HostKeyAlias=github".into(),
        format!("UserKnownHostsFile={secrets}/known"),
        "GlobalKnownHostsFile=none".into(),
        "UpdateHostKeys=no".into(),
        "ClearAllForwardings=yes".into(),
        "ConnectTimeout=15".into(),
        "ServerAliveInterval=30".into(),
        "SendEnv=GIT_PROTOCOL".into(),
        format!("KexAlgorithms={exchange}"),
    ];
    args.extend(options.into_iter().flat_map(|o| ["-o".to_owned(), o]));
    args.extend(["-p".to_owned(), github.port.to_string()]);
    args
}

/// Reads a repository: Git's download command on the other side, and nothing else. It is a unit of its own with one key.
/// Whoever asks only chooses the repository, among the ones of its rules.
pub fn read(job: &AllowedRead, how: &GitRead, limit: Duration, from: UnixStream, output: impl Fn(bool, &[u8]) + Sync) -> i32 {
    let exchange = match key_exchange() {
        Ok(exchange) => exchange,
        Err(e) => {
            output(true, format!("nedry: {e}\n").as_bytes());
            return EXIT_UNAVAILABLE;
        }
    };
    let unit = format!("nedry-read-{}.service", how.id);
    let mut command = with_key(&unit, &format!("reads {}", job.repo()), how.key, how.github, limit);
    if how.v2 {
        command.arg("--setenv=GIT_PROTOCOL=version=2");
    }
    command.args(["--", SSH]).args(ssh_options(&unit, how.github, &exchange)).arg(format!("git@{}", how.github.host));
    // Its parts only have letters, digits, `-`, `_` and `.`.
    command.arg(format!("git-upload-pack '{}/{}.git'", job.repo().owner(), job.repo().name()));
    run_step(command, Runner::Systemd, Some(from), limit, &output)
}

/// Before a push: where the branch is at GitHub, with the key that only reads.
/// `nedry` is this program, which runs `look::theirs` inside of the unit. The answer goes to `file`.
///
/// `target` is the commit of a new tag.
pub fn theirs(
    nedry: &Path,
    job: &AllowedRead,
    branch: &Branch,
    target: Option<&Commit>,
    how: &GitRead,
    mut file: File,
) -> Result<Theirs, String> {
    let exchange = key_exchange()?;
    let unit = format!("nedry-theirs-{}.service", how.id);
    let mut command = with_key(&unit, &format!("looks at {}", job.repo()), how.key, how.github, LOOK_TIME);
    // Git gives it to a shell.
    command.arg(format!("--setenv=GIT_SSH_COMMAND={SSH} {}", ssh_options(&unit, how.github, &exchange).join(" ")));
    command.arg("--").arg(nedry).args(["git-look", "theirs"]);
    command.arg(format!("git@{}:{}/{}.git", how.github.host, job.repo().owner(), job.repo().name())).arg(branch.as_str());
    command.args(target.map(Commit::as_str));
    collect(command, std::io::empty(), &mut file, look::MAX_PACK_BYTES.saturating_add(1024), LOOK_TIME)?;
    Theirs::read(file)
}

/// Before a push: what the pack of the requester brings. It is the dangerous one, so it has no network, no key, and a user that
/// nothing else has: as `nedry-ext` it could reach the programs that have a key at that moment.
pub fn look(nedry: &Path, id: &str, theirs: &Theirs, new: &Commit, pack: impl Read + Send) -> Result<Look, String> {
    let length = theirs.pack_bytes.to_string();
    let mut args = vec!["pack", new.as_str()];
    args.extend(theirs.base.iter().flat_map(|base| [base.as_str(), length.as_str()]));
    let first = theirs.pack().map_err(|e| e.to_string())?;
    apart(nedry, id, &args, first.chain(pack))
}

/// Only the last commit of what GitHub sent: of a branch that goes away, or of a new tag.
pub fn last(nedry: &Path, id: &str, theirs: &Theirs) -> Result<Look, String> {
    let commit = theirs.base.as_ref().ok_or("GitHub does not have that commit")?;
    apart(nedry, id, &["last", commit.as_str()], theirs.pack().map_err(|e| e.to_string())?)
}

/// Which commit a tag with a text names.
pub fn tag(nedry: &Path, id: &str, new: &Commit, name: &str, pack: impl Read + Send) -> Result<Tag, String> {
    apart(nedry, &format!("{id}-tag"), &["tag", new.as_str(), name], pack)
}

fn apart<T: serde::de::DeserializeOwned>(nedry: &Path, id: &str, args: &[&str], input: impl Read + Send) -> Result<T, String> {
    let mut command = Command::new(SYSTEMD_RUN);
    command.env_clear().args(["--quiet", "--wait", "--pipe", "--collect", "--service-type=exec", "--expand-environment=no"]);
    command.arg(format!("--unit=nedry-look-{id}.service")).arg("--description=Nedry: opens what is pushed");
    command.args(["--working-directory=/", "--property=DynamicUser=yes", "--property=PrivateNetwork=yes"]);
    command.arg("--property=PrivateIPC=yes");
    command.arg(format!("--property=RuntimeMaxSec={}", LOOK_TIME.as_secs()));
    command.args(SANDBOX.map(|p| format!("--property={p}")));
    // Not even to the sockets of this machine. After the list of `SANDBOX`, from which it takes away.
    command.args(["--property=SystemCallFilter=~@network-io", "--property=SystemCallErrorNumber=EPERM"]);
    command.arg("--").arg(nedry).arg("git-look").args(args);
    let mut said = Vec::new();
    collect(command, input, &mut said, 4 * 1024 * 1024, LOOK_TIME)?;
    serde_json::from_slice(&said).map_err(|_| "what is pushed could not be read".to_owned())
}

/// Gives an approved push to the gate of its repository, with a token that lasts an hour and that cannot write code. What
/// the requester has to know about it, or nothing.
/// `deliver::main` runs inside of the unit, and gets the same bytes that were signed.
pub fn push(nedry: &Path, job: &AuthorizedPush<File>, token: String, github: &GitHub) -> Result<String, String> {
    let (push, (request, answer)) = (job.push(), job.proof());
    // The unit has to have time left for the rest.
    let wait = github.gate_seconds.min(240);
    let order =
        Order { id: push.id.clone(), repo: push.repo.clone(), token, wait, request: b64(request), answer: answer.clone() };
    let mut line = serde_json::to_vec(&order).map_err(|e| e.to_string())?;
    line.push(b'\n');
    let unit = format!("nedry-push-{}.service", push.id);
    let mut command = external(&unit, &format!("pushes to {}", push.repo), GATE_TIME);
    command.arg(format!("--property=LoadCredential=ca:{}", github.ca));
    command.arg("--").arg(nedry).args(["gate-push", &github.api]);
    let mut said = Vec::new();
    collect(command, line.as_slice().chain(job.pack()), &mut said, 1024, GATE_TIME)?;
    Ok(String::from_utf8_lossy(&said).trim().chars().filter(|c| c.is_ascii_graphic() || *c == ' ').collect())
}

/// The gate has its own time to wait, which is shorter.
const GATE_TIME: Duration = Duration::from_secs(420);
/// For each of the steps of a push.
const LOOK_TIME: Duration = Duration::from_secs(60);

/// Copies up to `max` bytes. The rest is not kept, but whoever writes it has to be able to end. `false`: there was more.
fn copy_up_to(from: Option<impl Read>, to: &mut impl Write, max: u64) -> std::io::Result<bool> {
    let Some(mut from) = from else { return Ok(true) };
    let copied = std::io::copy(&mut from.by_ref().take(max), to);
    let rest = std::io::copy(&mut from, &mut std::io::sink());
    copied?;
    Ok(rest? == 0)
}

/// Runs a unit until its end, and keeps what it wrote. Its errors only have one line.
fn collect(
    mut command: Command,
    mut input: impl Read + Send,
    to: &mut (impl Write + Send),
    max: u64,
    limit: Duration,
) -> Result<(), String> {
    let error = |e: std::io::Error| format!("cannot start {SYSTEMD_RUN}: {e}");
    let mut child =
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0).spawn().map_err(error)?;
    let group = i32::try_from(child.id()).ok().and_then(Pid::from_raw);
    let (stdin, out, err) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let mut said = Vec::new();
    let (code, whole) = std::thread::scope(|scope| {
        let out = scope.spawn(|| copy_up_to(out, to, max));
        scope.spawn(|| copy_up_to(err, &mut said, 64 * 1024));
        scope.spawn(move || {
            // It may end before it reads everything, and then its own words say why.
            let _ = stdin.map(|mut to| std::io::copy(&mut input, &mut to));
        });
        let code = wait(child, group, limit.saturating_add(Duration::from_secs(10)));
        (code, out.join())
    });
    if code != 0 {
        let why = String::from_utf8_lossy(&said);
        let why: String =
            why.trim().lines().next_back().unwrap_or_default().chars().filter(|c| !c.is_control()).take(400).collect();
        return Err(if why.is_empty() { "it did not start, took too long, or needed too much memory".into() } else { why });
    }
    match whole {
        Ok(Ok(true)) => Ok(()),
        Ok(Ok(false)) => Err("the answer is too long".into()),
        Ok(Err(e)) => Err(format!("the answer could not be kept: {e}")),
        Err(_) => Err("the answer could not be kept".into()),
    }
}

/// What every unit about Git has. The network is apart.
const SANDBOX: [&str; 21] = [
    "TimeoutStopSec=5",
    "KillMode=control-group",
    "MemoryMax=256M",
    "TasksMax=16",
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "PrivateTmp=yes",
    "PrivateDevices=yes",
    "CapabilityBoundingSet=",
    "NoNewPrivileges=yes",
    "ProtectProc=invisible",
    "ProtectClock=yes",
    "ProtectControlGroups=yes",
    "ProtectKernelLogs=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelTunables=yes",
    "RestrictNamespaces=yes",
    "RestrictSUIDSGID=yes",
    "LockPersonality=yes",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service",
];

/// `input` is what the program reads. Without it, nothing.
fn run_step(
    mut command: Command,
    runner: Runner,
    input: Option<UnixStream>,
    limit: Duration,
    output: &(impl Fn(bool, &[u8]) + Sync),
) -> i32 {
    // systemd ends the unit by itself; this is only for a `systemd-run` that does not come back.
    let patience = if runner == Runner::Systemd { limit.saturating_add(Duration::from_secs(10)) } else { limit };
    let start = Instant::now();
    let child = command
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(e) => {
            output(true, format!("nedry: cannot start the command: {e}\n").as_bytes());
            return EXIT_UNAVAILABLE;
        }
    };
    let group = i32::try_from(child.id()).ok().and_then(Pid::from_raw);
    let (stdin, out, err) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let code = std::thread::scope(|scope| {
        scope.spawn(|| copy(out, |b| output(false, b)));
        scope.spawn(|| copy(err, |b| output(true, b)));
        if let (Some(from), Some(to)) = (&input, stdin) {
            scope.spawn(move || git::feed(from, to));
        }
        let code = wait(child, group, patience);
        if let Some(from) = &input {
            // Wakes up the thread that reads it.
            let _ = from.shutdown(Shutdown::Read);
        }
        code
    });
    if code != 0 && start.elapsed() >= limit {
        output(true, format!("nedry: stopped after {} seconds\n", limit.as_secs()).as_bytes());
        return KILLED;
    }
    code
}

/// Waits for the program, then ends whatever is left of its group.
fn wait(mut child: Child, group: Option<Pid>, limit: Duration) -> i32 {
    let kill = || group.map(|g| kill_process_group(g, Signal::KILL));
    let (done, ended) = channel();
    let waiter = std::thread::spawn(move || {
        let status = child.wait();
        let _ = done.send(());
        status
    });
    if ended.recv_timeout(limit) == Err(RecvTimeoutError::Timeout) {
        kill();
    }
    let status = waiter.join();
    kill();
    match status {
        Ok(Ok(s)) => s.code().unwrap_or_else(|| s.signal().unwrap_or(0).saturating_add(128)),
        _ => EXIT_UNAVAILABLE,
    }
}

fn copy(from: Option<impl Read>, to: impl Fn(&[u8])) {
    let Some(mut from) = from else { return };
    let mut buffer = [0u8; 8192];
    while let Ok(n) = from.read(&mut buffer) {
        match buffer.get(..n) {
            Some(part) if n > 0 => to(part),
            _ => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pretend GitHub with one repository, and the key that reads it.
    struct World {
        dir: PathBuf,
        server: Child,
        github: GitHub,
    }
    impl Drop for World {
        fn drop(&mut self) {
            let _ = self.server.kill();
            let _ = self.server.wait();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn sh(dir: &Path, script: &str) -> Vec<u8> {
        let mut sh = Command::new("sh");
        sh.args(["-ec", script]).current_dir(dir).env("HOME", dir);
        for who in ["AUTHOR", "COMMITTER"] {
            sh.env(format!("GIT_{who}_NAME"), "Somebody").env(format!("GIT_{who}_EMAIL"), "x@example.com");
        }
        let out = sh.output().unwrap();
        assert!(out.status.success(), "{script}: {}", String::from_utf8_lossy(&out.stderr));
        out.stdout
    }
    fn text(dir: &Path, script: &str) -> String {
        String::from_utf8(sh(dir, script)).unwrap().trim().to_owned()
    }

    fn world() -> World {
        let dir = std::env::temp_dir().join(format!("nedry-units-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let d = dir.display();
        sh(
            &dir,
            &format!(
                "id git 2>/dev/null >&2 || useradd --system --no-create-home --home-dir / --shell /bin/sh git; usermod -p '*' git
                 id nedry-ext >/dev/null 2>&1 || useradd --system nedry-ext
                 mkdir -p /run/sshd example; ssh-keygen -q -t ed25519 -N '' -f host; ssh-keygen -q -t ed25519 -N '' -f key
                 git init -q --bare -b main example/web.git; git init -q --bare -b main example/empty.git; git init -q -b main work; cd work
                 mkdir dir; echo a > dir/a; head -c 3000000 /dev/urandom > big; git add .; git commit -qm one; git push -q ../example/web.git main main:bot/x
                 echo b > dir/b; git add .; git commit -qm two; cd ..
                 git -C example/web.git config uploadpack.allowFilter true; git -C example/web.git config uploadpack.allowAnySHA1InWant true; chown -R git example
                 echo \"command=\\\"cd {d} && exec git-shell -c \\\\\\\"\\$SSH_ORIGINAL_COMMAND\\\\\\\"\\\",restrict $(cat key.pub)\" > keys; chmod 644 keys
                 printf 'Port {port}\\nListenAddress 127.0.0.1\\nHostKey {d}/host\\nPidFile none\\nAuthorizedKeysFile {d}/keys\\nStrictModes no\\nUsePAM no\\nAcceptEnv GIT_PROTOCOL\\nPasswordAuthentication no\\n' > sshd_config"
            ),
        );
        let server = Command::new("/usr/sbin/sshd")
            .args(["-D", "-f"])
            .arg(dir.join("sshd_config"))
            .arg("-E")
            .arg(dir.join("log"))
            .spawn()
            .unwrap();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            std::thread::sleep(Duration::from_millis(20));
        }
        let host_key = text(&dir, "cut -d' ' -f1,2 host.pub");
        World {
            dir,
            server,
            github: serde_json::from_value(serde_json::json!({ "host": "127.0.0.1", "port": port, "host_key": host_key }))
                .unwrap(),
        }
    }

    fn allowed(repo: &str) -> AllowedRead {
        let rule = format!("version: 1\nrules:\n  - {{id: r, who: bot, can: git-read, repos: [\"{repo}\"], approval: never}}\n");
        nedry_policy::Policy::parse(&rule).unwrap().read("bot", &repo.parse().unwrap()).unwrap()
    }

    fn tempfile() -> File {
        let path = std::env::temp_dir().join(nedry_core::random_id().unwrap());
        let file = OpenOptions::new().read(true).write(true).create_new(true).open(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        file
    }

    #[test]
    #[ignore = "needs systemd, and the program built: ./dev.sh --systemd"]
    fn a_push_is_looked_at_in_two_units() {
        let w = world();
        let test = std::env::current_exe().unwrap();
        let nedry = test.ancestors().find(|d| d.ends_with("debug")).unwrap().join("nedry");
        let key = w.dir.join("key");
        let ask = |id: &str, repo: &str, branch: &str| {
            let how = GitRead { id, key: &key, github: &w.github, v2: true };
            theirs(&nedry, &allowed(repo), &Branch::try_from(branch.to_owned()).unwrap(), None, &how, tempfile())
        };
        let commit = |name: &str| Commit::try_from(text(&w.dir, &format!("git -C work rev-parse {name}"))).unwrap();
        let (one, two) = (commit("HEAD~1"), commit("HEAD"));
        let pack = sh(&w.dir, "printf 'HEAD\\n^HEAD~1\\n' | git -C work pack-objects --revs --stdout -q");

        let start = Instant::now();
        let there = ask("a", "github:example/web", "bot/x").unwrap();
        eprintln!("GitHub: {} ms", start.elapsed().as_millis());
        assert_eq!((&there.at, &there.base), (&Some(one.clone()), &Some(one.clone())));
        assert!(there.pack_bytes < 2000, "it has the files too: {}", there.pack_bytes);
        let start = Instant::now();
        let found = look(&nedry, "a", &there, &two, &pack[..]).unwrap();
        eprintln!("pack: {} ms", start.elapsed().as_millis());
        assert!(found.advances && !found.older_missing && found.commits_total == 1, "{found:?}");
        assert_eq!(found.files.iter().map(|f| (f.change, f.path.as_str())).collect::<Vec<_>>(), [('A', "dir/b")]);

        // A new branch is compared with the main one.
        let fresh = ask("b", "github:example/web", "bot/new").unwrap();
        assert_eq!((&fresh.at, &fresh.base), (&None, &Some(one)));
        assert_eq!(look(&nedry, "b", &fresh, &two, &pack[..]).unwrap(), found);
        // A repository without commits.
        let empty = ask("c", "github:example/empty", "main").unwrap();
        assert_eq!((&empty.at, &empty.base, empty.pack_bytes), (&None, &None, 0));
        let all = sh(&w.dir, "echo HEAD | git -C work pack-objects --revs --stdout -q");
        assert_eq!(look(&nedry, "c", &empty, &two, &all[..]).unwrap().files_total, 3);

        assert!(ask("d", "github:example/nothing", "main").unwrap_err().contains("GitHub did not answer"));
        assert!(look(&nedry, "d", &there, &two, &pack[..40]).unwrap_err().contains("the pack is not right"));
        assert!(look(&nedry, "e", &there, &two, &b""[..]).unwrap_err().contains("the pack is not right"));

        // From inside of the unit that opens the pack: no network, no key, nothing to write, and a user of its own.
        // Its `/tmp` is another one.
        let spy = Path::new("/usr/local/bin/nedry-spy");
        let script = "#!/bin/sh\necho net $(tail -n +3 /proc/net/dev | cut -d: -f1), keys $(ls -A /run/credentials 2>/dev/null | wc -l), etc $(touch /etc/x 2>&1 | grep -c Read-only), user $(test $(id -u) -ge 61184 && echo own), others $(ls /proc | grep -c '^1$'), sockets $(perl -MSocket -e 'print socket(my $s, AF_UNIX, SOCK_STREAM, 0) ? 1 : 0') >&2; exit 1\n";
        std::fs::write(spy, script).unwrap();
        std::fs::set_permissions(spy, Permissions::from_mode(0o755)).unwrap();
        let said = look(spy, "spy", &there, &two, &pack[..]).unwrap_err();
        assert_eq!(said, "net lo, keys 0, etc 1, user own, others 0, sockets 0");
        assert_eq!(text(&w.dir, "systemctl list-units --all --no-legend 'nedry-look-*' 'nedry-theirs-*'"), "");
    }
}
