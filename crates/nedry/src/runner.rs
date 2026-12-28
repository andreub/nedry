//! Runs an authorized request.
//!
//! PROTOTYPE: steps are direct children with a clean environment and their own process group. The design uses
//! transient systemd units, which come with the first real installation.

use std::fs::{DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;

use nedry_approval::AuthorizedRequest;
use nedry_core::{EXIT_UNAVAILABLE, PATH_DIRS, Request, Step, unb64};
use rustix::process::{Pid, Signal, kill_process_group};

/// Files of one job, removed at the end.
struct JobDir(PathBuf);

impl Drop for JobDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs the steps in order and stops at the first failure. `output` receives (is stderr, bytes).
pub fn run(job: &AuthorizedRequest, jobs: &Path, step_limit: Duration, output: impl Fn(bool, &[u8]) + Sync) -> i32 {
    let request = job.request();
    match prepare(request, jobs) {
        Err(e) => {
            output(true, format!("nedry: cannot prepare the job: {e}\n").as_bytes());
            EXIT_UNAVAILABLE
        }
        Ok(dir) => {
            for step in &request.steps {
                let code = run_step(request, step, &dir.0, step_limit, &output);
                if code != 0 {
                    return code;
                }
            }
            0
        }
    }
}

fn prepare(request: &Request, jobs: &Path) -> std::io::Result<JobDir> {
    let path = jobs.join(&request.id);
    DirBuilder::new().mode(0o700).create(&path)?;
    let dir = JobDir(path);
    for file in &request.files {
        let bytes = unb64(&file.content).ok_or_else(|| std::io::Error::other("content is not base64url"))?;
        OpenOptions::new().write(true).create_new(true).mode(0o700).open(dir.0.join(&file.name))?.write_all(&bytes)?;
    }
    Ok(dir)
}

/// `{name}` becomes the path of the approved copy of that file.
fn argument(arg: &str, request: &Request, dir: &Path) -> PathBuf {
    let name = arg.strip_prefix('{').and_then(|a| a.strip_suffix('}'));
    match name.and_then(|n| request.files.iter().find(|f| f.name == n)) {
        Some(file) => dir.join(&file.name),
        None => PathBuf::from(arg),
    }
}

fn run_step(request: &Request, step: &Step, dir: &Path, limit: Duration, output: &(impl Fn(bool, &[u8]) + Sync)) -> i32 {
    let mut args = step.argv.iter().map(|a| argument(a, request, dir));
    let Some(program) = args.next() else { return EXIT_UNAVAILABLE };
    let child = Command::new(program)
        .args(args)
        .current_dir(&step.cwd)
        .env_clear()
        .env("PATH", PATH_DIRS.join(":"))
        .env("HOME", "/root")
        .env("LANG", "C.UTF-8")
        .envs(&request.env)
        .stdin(Stdio::null())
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
    let (out, err) = (child.stdout.take(), child.stderr.take());
    std::thread::scope(|scope| {
        scope.spawn(|| copy(out, |b| output(false, b)));
        scope.spawn(|| copy(err, |b| output(true, b)));
        wait(child, group, limit)
    })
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
