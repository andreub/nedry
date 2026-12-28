//! Runs an authorized request.
//!
//! Each step is its own transient systemd unit, so it does not inherit anything from the daemon, all its processes end
//! with it, and it goes on if the daemon restarts (then its output is lost, and a program
//! that cannot write may end). `runner: direct` is for containers without systemd.

use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, chown};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use nedry_approval::AuthorizedRequest;
use nedry_core::{EXIT_UNAVAILABLE, PATH_DIRS, Request, Step, unb64};
use nedry_policy::Account;
use rustix::process::{Pid, Signal, kill_process_group};

use crate::config::{self, Runner};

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
                let code = run_step(command, runner, limit, &output);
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

fn run_step(mut command: Command, runner: Runner, limit: Duration, output: &(impl Fn(bool, &[u8]) + Sync)) -> i32 {
    // systemd ends the unit by itself; this is only for a `systemd-run` that does not come back.
    let patience = if runner == Runner::Systemd { limit.saturating_add(Duration::from_secs(10)) } else { limit };
    let start = Instant::now();
    let child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0).spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(e) => {
            output(true, format!("nedry: cannot start the command: {e}\n").as_bytes());
            return EXIT_UNAVAILABLE;
        }
    };
    let group = i32::try_from(child.id()).ok().and_then(Pid::from_raw);
    let (out, err) = (child.stdout.take(), child.stderr.take());
    let code = std::thread::scope(|scope| {
        scope.spawn(|| copy(out, |b| output(false, b)));
        scope.spawn(|| copy(err, |b| output(true, b)));
        wait(child, group, patience)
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
