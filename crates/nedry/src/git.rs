//! `nedry git-ssh`: what Git runs in place of `ssh`. For GitHub it asks `nedryd`, which has the keys; for any other
//! machine it is the usual `ssh`. It has no privileges, and never sees a key.

use std::io::{BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::Command;

use nedry_core::{AskRead, CliEvent, EXIT_REFUSED, EXIT_UNAVAILABLE, MAX_MESSAGE_BYTES, Repo, unb64};

pub const USAGE: &str = "\
nedry git setup     for this user, git clone, fetch, pull and push with GitHub go through Nedry
nedry git remove    undo it
Run it as the user of the agent, not as root. Addresses are like git@github.com:owner/name.git";
const HELPER: &str = "nedry git-ssh";

/// `nedry git setup | remove`.
pub fn main(args: &[String]) -> i32 {
    let git = |args: &[&str]| {
        let out = Command::new("git").args(["config", "--global"]).args(args).output().map_err(|e| format!("git: {e}"))?;
        Ok::<_, String>((out.status.code(), String::from_utf8_lossy(&out.stdout).trim().to_owned()))
    };
    let set = |name: &str, value: &str| match git(&[name, value])? {
        (Some(0), _) => Ok(()),
        _ => Err(format!("git could not change {name}")),
    };
    let done = (|| {
        if rustix::process::geteuid().is_root() {
            return Err("run it as the user of the agent, not as root".to_owned());
        }
        let now = git(&["core.sshCommand"])?.1;
        match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
            ["setup"] if now.is_empty() || now == HELPER => {
                set("core.sshCommand", HELPER)?;
                // Without it Git does not know which options the helper takes, and speaks the old protocol.
                set("ssh.variant", "ssh")?;
                println!("Done. Try: git ls-remote git@github.com:OWNER/NAME.git");
                Ok(())
            }
            ["setup"] => Err(format!("core.sshCommand is already {now:?}. Nothing was changed")),
            ["remove"] if now == HELPER => {
                git(&["--unset", "core.sshCommand"])?;
                git(&["--unset", "ssh.variant"])?;
                println!("Done.");
                Ok(())
            }
            ["remove"] => Err("it was not set up. Nothing was changed".into()),
            _ => Err(USAGE.to_owned()),
        }
    })();
    match done {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

#[derive(Debug, PartialEq)]
enum Call {
    Read(Repo),
    Push(Repo),
    /// Another machine, or something that is not Git.
    Other,
    Refused(String),
}

/// Git calls it like `ssh [options] [user@]host command`.
fn understand(args: &[String]) -> Call {
    let mut words = args.iter();
    let mut host = None;
    while let Some(arg) = words.next() {
        match arg.as_str() {
            "-o" | "-p" => drop(words.next()),
            option if option.starts_with('-') => {}
            _ => {
                host = Some(arg);
                break;
            }
        }
    }
    let Some(host) = host.map(|h| h.rsplit_once('@').map_or(h.as_str(), |(_, h)| h)) else { return Call::Other };
    if !host.eq_ignore_ascii_case("github.com") {
        return Call::Other;
    }
    let command = words.map(String::as_str).collect::<Vec<_>>().join(" ");
    let parts = shlex::split(&command).unwrap_or_default();
    let [program, path] = parts.as_slice() else {
        return Call::Refused("only git clone, fetch, pull and push work with GitHub through Nedry".into());
    };
    let call = match program.as_str() {
        "git-upload-pack" => Call::Read,
        "git-receive-pack" => Call::Push,
        _ => return Call::Refused("only git clone, fetch, pull and push work with GitHub through Nedry".into()),
    };
    let path = path.trim_start_matches('/').trim_end_matches('/');
    match format!("github:{}", path.strip_suffix(".git").unwrap_or(path)).parse() {
        Ok(repo) => call(repo),
        Err(e) => Call::Refused(e),
    }
}

/// `nedry git-ssh`.
pub fn ssh(args: &[String]) -> i32 {
    match understand(args) {
        Call::Other => {
            let e = Command::new("ssh").args(args).exec();
            eprintln!("nedry: ssh: {e}");
            EXIT_UNAVAILABLE
        }
        Call::Refused(why) => {
            eprintln!("nedry: {why}");
            EXIT_REFUSED
        }
        Call::Push(repo) => crate::git_push::serve(repo),
        Call::Read(git_read) => {
            let v2 = std::env::var("GIT_PROTOCOL").is_ok_and(|v| v.split(':').any(|p| p == "version=2"));
            talk(&AskRead { git_read, v2 }).unwrap_or_else(|e| {
                eprintln!("nedry: not available: {e}");
                EXIT_UNAVAILABLE
            })
        }
    }
}

fn talk(ask: &AskRead) -> std::io::Result<i32> {
    let mut stream = UnixStream::connect(crate::cli::socket())?;
    let mut line = serde_json::to_vec(ask)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    let mut to = stream.try_clone()?;
    let mut reader = BufReader::with_capacity(64 * 1024, stream);
    loop {
        match serde_json::from_str(&nedry_http::read_line(&mut reader, MAX_MESSAGE_BYTES)?)? {
            CliEvent::Started => {
                let mut to = to.try_clone()?;
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut std::io::stdin().lock(), &mut to);
                    let _ = to.shutdown(Shutdown::Write);
                });
            }
            CliEvent::Output { err, data } => {
                let bytes = unb64(&data).unwrap_or_default();
                if err {
                    std::io::stderr().write_all(&bytes)?;
                } else {
                    let mut out = std::io::stdout().lock();
                    out.write_all(&bytes)?;
                    out.flush()?;
                }
            }
            CliEvent::Done { exit } => return Ok(exit),
            CliEvent::Refused { exit, why } => {
                eprintln!("nedry: {why}");
                let _ = to.flush();
                return Ok(exit);
            }
            CliEvent::Ready | CliEvent::Pending { .. } | CliEvent::Notified { .. } | CliEvent::Report { .. } => {}
        }
    }
}

/// Copies what the requester sends until it ends, or until `from` is closed from another thread.
pub fn feed(mut from: impl Read, mut to: impl Write) {
    let mut buffer = [0u8; 8192];
    while let Ok(n) = from.read(&mut buffer) {
        match buffer.get(..n) {
            Some(part) if n > 0 && to.write_all(part).is_ok() => {}
            _ => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_git_asks_for() {
        let call = |line: &str| understand(&shlex::split(line).unwrap());
        let repo = |name: &str| Call::Read(name.parse().unwrap());
        for line in [
            "git@github.com \"git-upload-pack 'Example/web.git'\"",
            "-o SendEnv=GIT_PROTOCOL -4 -p 22 git@github.com \"git-upload-pack '/example/web'\"",
            "GitHub.com git-upload-pack 'example/web.git/'",
        ] {
            assert_eq!(call(line), repo("github:example/web"), "{line}");
        }
        assert_eq!(
            call("git@github.com \"git-receive-pack 'example/web.git'\""),
            Call::Push("github:example/web".parse().unwrap())
        );
        for line in
            ["git@example.com \"git-upload-pack 'a/b'\"", "-G", "", "git@github.com.example.com \"git-upload-pack 'a/b'\""]
        {
            assert_eq!(call(line), Call::Other, "{line}");
        }
        for line in [
            "git@github.com \"git-shell 'example/web.git'\"",
            "git@github.com",
            "git@github.com \"git-upload-pack 'a/b'; id\"",
            "git@github.com \"git-upload-pack '../b'\"",
        ] {
            assert!(matches!(call(line), Call::Refused(_)), "{line}");
        }
    }
}
