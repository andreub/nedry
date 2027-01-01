//! `nedry run`. It has no privileges: everything it sends is only a claim.

use std::collections::BTreeMap;
use std::io::{BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use nedry_core::{
    Ask, AskFile, CliEvent, EXIT_DENIED, EXIT_REFUSED, EXIT_UNAVAILABLE, MAX_FILE_BYTES, MAX_MESSAGE_BYTES, Step, b64, unb64,
};

pub const USAGE: &str = "\
Run a command as root, or as another user, once a person approves it on their phone.

  nedry run [--as USER] [--dir DIR] [--reason TEXT] [--file F]... [--env K=V]... -- CMD [ARGS...]
  nedry run [--as USER] [--dir DIR] [--reason TEXT] --step 'CMD ARGS' --step 'CMD ARGS'
  nedry run --on HOST ...
  nedry run --progress ...    also says when it is approved

With --on it runs on that host, if its policy lets you ask from here. The approver sees both names.

Without --as it runs as root. The policy of the host says which users are allowed.
It runs in the current folder, or in the one of --dir. With --on, in / or in the one of --dir there.
Files given with --file are shown to the approver; use {name} in the command for the approved copy.
Exit code: the command's own, or 120 denied, 121 expired, 122 refused, 123 not available.";

const INTERPRETERS: [&str; 6] = ["bash", "sh", "python3", "node", "perl", "ruby"];

pub fn run(args: &[String]) -> i32 {
    if matches!(args.first().map(String::as_str), Some("--help" | "-h")) {
        println!("{USAGE}");
        return 0;
    }
    // For a script that stops waiting by itself: not once it is approved.
    let (progress, args) = match args.split_first() {
        Some((first, rest)) if first == "--progress" => (true, rest),
        _ => (false, args),
    };
    let result = parse(args).map(|ask| (ask, socket()));
    match result {
        Ok((ask, socket)) => talk(&ask, &socket, progress).unwrap_or_else(|e| {
            eprintln!("nedry: not available: {e}");
            EXIT_UNAVAILABLE
        }),
        Err(e) => {
            eprintln!("nedry: {e}\n\n{USAGE}");
            EXIT_REFUSED
        }
    }
}

/// The one of this user.
pub fn socket() -> String {
    let default = || format!("/run/nedry/r/{}.sock", std::env::var("USER").unwrap_or_default());
    std::env::var("NEDRY_SOCKET").unwrap_or_else(|_| default())
}

pub fn parse(args: &[String]) -> Result<Ask, String> {
    let cwd = std::env::current_dir().ok().and_then(|d| d.to_str().map(str::to_owned)).ok_or("no working directory")?;
    let mut ask = Ask { env: BTreeMap::new(), ..Ask::default() };
    let mut dir: Option<String> = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().cloned().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--reason" => ask.reason = value()?,
            "--as" if ask.run_as.is_some() => return Err("--as is there twice".into()),
            "--as" => ask.run_as = Some(value()?),
            "--dir" => {
                dir = Some(value()?);
            }
            "--on" if ask.on.is_some() => return Err("--on is there twice".into()),
            "--on" => ask.on = Some(value()?),
            "--file" => {
                let path = value()?;
                ask.files.push(attach(Path::new(&path))?);
            }
            "--env" => {
                let pair = value()?;
                let (name, text) = pair.split_once('=').ok_or("--env needs NAME=VALUE")?;
                ask.env.insert(name.to_owned(), text.to_owned());
            }
            "--step" => {
                let argv = shlex::split(&value()?).filter(|a| !a.is_empty()).ok_or("--step: quotes not closed, or empty")?;
                ask.steps.push(Step { argv, cwd: String::new() });
            }
            "--" => {
                ask.steps.push(Step { argv: args.by_ref().cloned().collect(), cwd: String::new() });
            }
            other => return Err(format!("unknown option {other} (put -- before the command)")),
        }
    }
    if ask.steps.is_empty() {
        return Err("no command".into());
    }
    // The folder of here means nothing on another host. The order of the options does not matter.
    let dir = match (dir, &ask.on) {
        (None, None) => cwd,
        (None, Some(_)) => "/".into(),
        (Some(dir), Some(_)) if !dir.starts_with('/') => return Err("with --on, --dir needs a whole path".into()),
        (Some(dir), _) => Path::new(&cwd).join(dir).to_str().ok_or("--dir: the name is not text")?.to_owned(),
    };
    let mut steps = std::mem::take(&mut ask.steps);
    for step in &mut steps {
        step.cwd = dir.clone();
        attach_script(step, &mut ask.files)?;
    }
    ask.steps = steps;
    Ok(ask)
}

fn attach(path: &Path) -> Result<AskFile, String> {
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| format!("{}: not a file", path.display()))?;
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(format!("{}: too long to be reviewed", path.display()));
    }
    Ok(AskFile { name: name.to_owned(), content: b64(&bytes) })
}

/// `bash deploy.sh` becomes `bash {deploy.sh}` with the script attached, so that what is approved is what runs.
fn attach_script(step: &mut Step, files: &mut Vec<AskFile>) -> Result<(), String> {
    let [program, script, ..] = step.argv.as_mut_slice() else { return Ok(()) };
    let name = program.rsplit('/').next().unwrap_or(program);
    if INTERPRETERS.contains(&name) && Path::new(script).is_file() {
        let file = attach(Path::new(script))?;
        *script = format!("{{{}}}", file.name);
        files.push(file);
    }
    Ok(())
}

/// Ends this program, which cancels the request, if the other side of its output goes away while it waits. Without a
/// terminal, a cut `ssh` or `docker exec` sends no signal, and somebody could approve what nobody waits for.
pub fn leave_with_the_output(waiting: Arc<AtomicBool>) {
    use rustix::event::{PollFd, PollFlags, poll};
    std::thread::spawn(move || {
        let out = std::io::stdout();
        let mut fds = [PollFd::new(&out, PollFlags::empty())];
        // Without flags it only wakes up for a hang-up or an error, never for a file or /dev/null.
        while poll(&mut fds, None).is_err() {}
        if waiting.load(Ordering::SeqCst) {
            std::process::exit(EXIT_DENIED);
        }
    });
}

/// The socket of a user is not there if the host does not know the user.
pub fn no_service(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied => {
            "this user may not ask here (it is not a requester in the policy of this host), or the service is stopped".into()
        }
        _ => e.to_string(),
    }
}

pub fn talk(ask: &impl serde::Serialize, socket: &str, progress: bool) -> std::io::Result<i32> {
    let mut stream = UnixStream::connect(socket).map_err(|e| std::io::Error::other(no_service(&e)))?;
    let mut line = serde_json::to_vec(ask)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    let mut reader = BufReader::new(stream);
    let waiting = Arc::new(AtomicBool::new(true));
    leave_with_the_output(waiting.clone());
    loop {
        let event = serde_json::from_str(&nedry_http::read_line(&mut reader, MAX_MESSAGE_BYTES)?)?;
        if !matches!(event, CliEvent::Pending { .. } | CliEvent::Notified { .. }) {
            waiting.store(false, Ordering::SeqCst);
        }
        match event {
            CliEvent::Pending { code, url, .. } => eprintln!("nedry: waiting for approval, code {code}\nnedry: {url}"),
            CliEvent::Notified { channel, ok: true } => eprintln!("nedry: notification sent through {channel}"),
            CliEvent::Notified { channel, ok: false } => {
                eprintln!("nedry: no notification through {channel}, use the link");
            }
            CliEvent::Started if progress => eprintln!("nedry: approved"),
            CliEvent::Ready | CliEvent::Started | CliEvent::Report { .. } => {}
            CliEvent::Output { err, data } => {
                let bytes = unb64(&data).unwrap_or_default();
                if err {
                    std::io::stderr().write_all(&bytes)?;
                } else {
                    let mut out = std::io::stdout();
                    out.write_all(&bytes)?;
                    out.flush()?;
                }
            }
            CliEvent::Done { exit } => return Ok(exit),
            CliEvent::Refused { exit, why } => {
                eprintln!("nedry: {why}");
                return Ok(exit);
            }
        }
    }
}
