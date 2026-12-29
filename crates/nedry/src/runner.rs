//! Runs an authorized request.
//!
//! Each step is its own transient systemd unit, so it does not inherit anything from the daemon, all its processes end
//! with it, and it goes on if the daemon restarts (then its output is lost, and a program
//! that cannot write may end). `runner: direct` is for containers without systemd.

use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, chown};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use nedry_approval::AuthorizedRequest;
use nedry_core::{EXIT_UNAVAILABLE, PATH_DIRS, Request, Step, unb64};
use nedry_policy::{Account, AllowedRead};
use rustix::process::{Pid, Signal, kill_process_group};

use crate::config::{self, GitHub, Runner};
use crate::git;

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

/// Reads a repository: Git's download command on the other side, and nothing else. It is a unit of its own with one key.
/// Whoever asks only chooses the repository, among the ones of its rules.
pub fn read(job: &AllowedRead, how: &GitRead, limit: Duration, from: UnixStream, output: impl Fn(bool, &[u8]) + Sync) -> i32 {
    // An older SSH does not know the first one, and does not start with a name that it does not know.
    let known = Command::new(SSH).env_clear().args(["-Q", "kex"]).output().map(|o| o.stdout).unwrap_or_default();
    let known = String::from_utf8_lossy(&known);
    let exchange: Vec<_> = KEY_EXCHANGE.into_iter().filter(|k| known.lines().any(|l| l == *k)).collect();
    if exchange.is_empty() {
        output(true, format!("nedry: {SSH} is missing, or has no post-quantum key exchange\n").as_bytes());
        return EXIT_UNAVAILABLE;
    }
    let GitHub { host, port, host_key } = how.github;
    let unit = format!("nedry-read-{}.service", how.id);
    let mut command = Command::new(SYSTEMD_RUN);
    command.env_clear().args(["--quiet", "--wait", "--pipe", "--collect", "--service-type=exec", "--expand-environment=no"]);
    command.arg(format!("--unit={unit}")).arg(format!("--description=Nedry: reads {}", job.repo()));
    command.arg(format!("--uid={EXTERNAL_USER}")).arg("--working-directory=/");
    command.arg(format!("--property=LoadCredential=key:{}", how.key.display()));
    command.arg(format!("--property=SetCredential=known:github {host_key}"));
    command.arg(format!("--property=RuntimeMaxSec={}", limit.as_secs()));
    command.args(READ_SANDBOX.map(|p| format!("--property={p}")));
    if how.v2 {
        command.arg("--setenv=GIT_PROTOCOL=version=2");
    }
    let secrets = format!("/run/credentials/{unit}");
    command.args(["--", SSH, "-F", "none", "-T", "-i"]).arg(format!("{secrets}/key"));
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
        format!("KexAlgorithms={}", exchange.join(",")),
    ];
    command.args(options.iter().flat_map(|o| ["-o", o.as_str()]));
    command.arg("-p").arg(port.to_string()).arg(format!("git@{host}"));
    // Its parts only have letters, digits, `-`, `_` and `.`.
    command.arg(format!("git-upload-pack '{}/{}.git'", job.repo().owner(), job.repo().name()));
    run_step(command, Runner::Systemd, Some(from), limit, &output)
}

const READ_SANDBOX: [&str; 22] = [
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
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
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
