//! The side of `git push` without privileges. Git believes that it talks to GitHub: it gets the list of branches, which is
//! read with Nedry too, and gives back one change and one pack. Both go to `nedryd`, which believes none of it.

use std::fs::File;
use std::io::{BufRead, BufReader, Error, Read, Result, Seek, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use nedry_core::{
    AskPush, AskRead, Branch, CliEvent, Commit, EXIT_REFUSED, EXIT_UNAVAILABLE, MAX_MESSAGE_BYTES, Push, Repo, unb64,
};

use crate::{cli, pushes};
use nedry_core::MAX_PACK;

pub const USAGE: &str = "\
nedry push [--reason TEXT] [--pr [--title TEXT]] [ARGUMENTS OF GIT PUSH]
Push, make or delete one branch at GitHub, or make one tag, once a person has seen it and approved it. Examples:
  nedry push --reason 'Fixes the login' origin bot/login
  nedry push --reason 'Fixes the login' --pr origin bot/login   # and open a pull request with that reason
  nedry push --reason 'Fixes the login' --pr --title 'fix: spaces in the login' origin bot/login
  nedry push --reason 'It is merged' origin --delete bot/login
  nedry push --reason 'New version' origin v1.2.0
Without --title, the pull request has the one of the last commit.
After nedry git setup, a plain git push does the same, with the reason in $NEDRY_REASON.
A tag is only for a commit that GitHub has, and nobody moves or deletes one.";
const REASON: &str = "NEDRY_REASON";
const PULL_REQUEST: &str = "NEDRY_PULL_REQUEST";
const TITLE: &str = "NEDRY_TITLE";

/// What Git allows for one line.
const MAX_LINE: usize = 65520;

/// One line of the protocol: four hexadecimal digits with its length, and the text. `None` is the end of a list.
fn line(from: &mut impl BufRead) -> Result<Option<Vec<u8>>> {
    let bad = || Error::other("the other side does not speak like Git");
    let mut size = [0u8; 4];
    from.read_exact(&mut size)?;
    if !size.iter().all(u8::is_ascii_hexdigit) {
        return Err(bad());
    }
    let size = std::str::from_utf8(&size).ok().and_then(|s| usize::from_str_radix(s, 16).ok()).ok_or_else(bad)?;
    match size.checked_sub(4) {
        None if size == 0 => Ok(None),
        Some(length) if size <= MAX_LINE => {
            let mut text = vec![0; length];
            from.read_exact(&mut text)?;
            Ok(Some(text))
        }
        _ => Err(bad()),
    }
}

#[derive(Debug, Default, PartialEq)]
struct Words<'a> {
    reason: Option<&'a String>,
    pull_request: bool,
    title: Option<&'a String>,
    rest: &'a [String],
}

/// An empty error: show how it is used.
fn words(args: &[String]) -> std::result::Result<Words<'_>, String> {
    let mut said = Words { rest: args, ..Words::default() };
    loop {
        said.rest = match said.rest {
            [option, text, rest @ ..] if option == "--reason" && said.reason.is_none() => {
                said.reason = Some(text);
                rest
            }
            [option, text, rest @ ..] if option == "--title" && said.title.is_none() => {
                said.title = Some(text);
                rest
            }
            [option, rest @ ..] if option == "--pr" && !said.pull_request => {
                said.pull_request = true;
                rest
            }
            [option, ..] if ["--reason", "--title", "--pr"].contains(&option.as_str()) => return Err(String::new()),
            _ => break,
        };
    }
    Push::check_title(said.pull_request, said.title.map(String::as_str))?;
    Ok(said)
}

/// `nedry push`: Git with the helper, even if it is not set up.
pub fn main(args: &[String]) -> i32 {
    let Words { reason, pull_request, title, rest } = match words(args) {
        Ok(said) => said,
        Err(why) => {
            eprintln!("{}", if why.is_empty() { USAGE.to_owned() } else { format!("nedry: {why}") });
            return EXIT_REFUSED;
        }
    };
    let mut git = Command::new("git");
    git.args(["-c", "core.sshCommand=nedry git-ssh", "-c", "ssh.variant=ssh", "push"]).args(rest);
    if let Some(reason) = reason {
        git.env(REASON, reason);
    }
    if pull_request {
        git.env(PULL_REQUEST, "1");
    }
    if let Some(title) = title {
        git.env(TITLE, title);
    }
    let e = git.exec();
    eprintln!("nedry: git: {e}");
    EXIT_UNAVAILABLE
}

struct Link {
    to: UnixStream,
    from: BufReader<UnixStream>,
}

impl Link {
    fn open(ask: &impl serde::Serialize) -> Result<Link> {
        let mut to = UnixStream::connect(cli::socket()).map_err(|e| Error::other(cli::no_service(&e)))?;
        let mut text = serde_json::to_vec(ask)?;
        text.push(b'\n');
        to.write_all(&text)?;
        let from = BufReader::with_capacity(64 * 1024, to.try_clone()?);
        Ok(Link { to, from })
    }
    fn next(&mut self) -> Result<CliEvent> {
        Ok(serde_json::from_str(&nedry_http::read_line(&mut self.from, MAX_MESSAGE_BYTES)?)?)
    }
}

/// The branches and tags at GitHub, as `commit name`.
fn branches(repo: &Repo) -> Result<Vec<String>> {
    let mut link = Link::open(&AskRead { git_read: repo.clone(), v2: false })?;
    let mut said = Vec::new();
    loop {
        match link.next()? {
            CliEvent::Started => {
                // Only the list: nothing is downloaded.
                link.to.write_all(b"0000")?;
                link.to.shutdown(Shutdown::Write)?;
            }
            CliEvent::Output { err: false, data } => said.extend(unb64(&data).unwrap_or_default()),
            CliEvent::Output { err: true, data } => std::io::stderr().write_all(&unb64(&data).unwrap_or_default())?,
            CliEvent::Done { exit: 0 } => break,
            CliEvent::Done { .. } => return Err(Error::other("the branches could not be read")),
            CliEvent::Refused { why, .. } => return Err(Error::other(why)),
            _ => {}
        }
    }
    let (mut found, mut said) = (Vec::new(), said.as_slice());
    while let Some(text) = line(&mut said)? {
        let text = String::from_utf8_lossy(&text);
        let name = text.split('\0').next().unwrap_or_default().trim_end();
        let is = |start: &str| name.split_once(' ').is_some_and(|(_, n)| n.starts_with(start));
        if (is("refs/heads/") || is("refs/tags/")) && !name.ends_with("^{}") {
            found.push(name.to_owned());
        }
    }
    Ok(found)
}

fn packet(to: &mut impl Write, text: &str) -> Result<()> {
    write!(to, "{:04x}{text}", text.len().saturating_add(4))
}

/// What Git wants to change: `old new name`.
struct Order {
    old: Option<Commit>,
    /// `None`: to delete it.
    new: Option<Commit>,
    name: String,
}

fn orders(from: &mut impl BufRead) -> Result<Vec<Order>> {
    let bad = |_| Error::other("Git asked for something that Nedry does not understand");
    let commit = |text: &str| {
        if text.bytes().all(|b| b == b'0') { Ok(None) } else { Commit::try_from(text.to_owned()).map(Some).map_err(bad) }
    };
    let mut found = Vec::new();
    // With nothing to do, Git may just leave.
    if from.fill_buf()?.is_empty() {
        return Ok(found);
    }
    while let Some(text) = line(from)? {
        let text = String::from_utf8(text).map_err(|_| bad(String::new()))?;
        let words: Vec<_> = text.split('\0').next().unwrap_or_default().trim_end().splitn(3, ' ').collect();
        match words.as_slice() {
            // The history of here is not whole. The host sees by itself what is missing.
            ["shallow", _] => {}
            [old, new, name] => found.push(Order { old: commit(old)?, new: commit(new)?, name: (*name).to_owned() }),
            _ => return Err(bad(String::new())),
        }
    }
    Ok(found)
}

/// `git-receive-pack`, as Git sees it. The exit code is of the talk: Git says by itself what was refused.
pub fn serve(repo: Repo) -> i32 {
    let done = (|| {
        let known = branches(&repo)?;
        let mut out = std::io::stdout().lock();
        // The pack has to be whole: `no-thin`.
        let format = if known.first().is_some_and(|k| k.find(' ') == Some(64)) { "sha256" } else { "sha1" };
        let offers = format!("report-status delete-refs no-thin ofs-delta object-format={format} agent=nedry");
        if known.is_empty() {
            packet(&mut out, &format!("{} capabilities^{{}}\0{offers}\n", "0".repeat(40)))?;
        }
        for (place, name) in known.iter().enumerate() {
            packet(&mut out, &if place == 0 { format!("{name}\0{offers}\n") } else { format!("{name}\n") })?;
        }
        out.write_all(b"0000")?;
        out.flush()?;

        let mut input = std::io::stdin().lock();
        let orders = orders(&mut input)?;
        if orders.is_empty() {
            return Ok(());
        }
        let mut pack = pushes::unnamed(&std::env::temp_dir())?;
        // Git sends no pack if it only deletes, and waits for the answer.
        let max = if orders.iter().all(|o| o.new.is_none()) { 0 } else { MAX_PACK.saturating_add(1) };
        let bytes = std::io::copy(&mut input.by_ref().take(max), &mut pack)?;
        if max > 0 {
            std::io::copy(&mut input, &mut std::io::sink())?;
        }
        pack.rewind()?;
        let result = match orders.as_slice() {
            [order] => ask(&repo, order, pack, bytes),
            _ => Err("push one branch or tag at a time".to_owned()),
        };
        packet(&mut out, "unpack ok\n")?;
        for order in &orders {
            match &result {
                Ok(()) => packet(&mut out, &format!("ok {}\n", order.name))?,
                Err(why) => packet(&mut out, &format!("ng {} {}\n", order.name, why.replace('\n', " ")))?,
            }
        }
        out.write_all(b"0000")?;
        out.flush()
    })();
    match done {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("nedry: {e}");
            EXIT_UNAVAILABLE
        }
    }
}

fn ask(repo: &Repo, order: &Order, mut pack: File, pack_bytes: u64) -> std::result::Result<(), String> {
    // A branch goes with its short name, and a tag with the whole one.
    let name = order.name.strip_prefix("refs/heads/").or(order.name.starts_with("refs/tags/").then_some(&order.name));
    let branch = Branch::try_from(name.ok_or("only branches and tags can be pushed through Nedry")?.to_owned())?;
    if branch.full() != order.name {
        return Err("a branch with that name cannot be pushed through Nedry".into());
    }
    let push = AskPush {
        git_push: repo.clone(),
        branch,
        old: order.old.clone(),
        new: order.new.clone(),
        pack_bytes,
        reason: std::env::var(REASON).unwrap_or_default(),
        pull_request: std::env::var(PULL_REQUEST).is_ok_and(|v| v == "1"),
        title: std::env::var(TITLE).ok(),
    };
    talk(&push, &mut pack).unwrap_or_else(|e| Err(e.to_string()))
}

fn talk(push: &AskPush, pack: &mut File) -> Result<std::result::Result<(), String>> {
    let mut link = Link::open(push)?;
    let waiting = Arc::new(AtomicBool::new(true));
    cli::leave_with_the_output(waiting.clone());
    loop {
        match link.next()? {
            CliEvent::Ready => {
                // A host that stops in the middle says why.
                let _ = std::io::copy(pack, &mut link.to);
            }
            CliEvent::Pending { code, url, .. } => eprintln!("nedry: waiting for approval, code {code}\nnedry: {url}"),
            CliEvent::Started => waiting.store(false, Ordering::SeqCst),
            CliEvent::Done { exit: 0 } => return Ok(Ok(())),
            CliEvent::Done { exit } => return Ok(Err(format!("it ended with code {exit}"))),
            CliEvent::Refused { why, .. } => return Ok(Err(why)),
            CliEvent::Output { data, .. } => std::io::stderr().write_all(&unb64(&data).unwrap_or_default())?,
            CliEvent::Notified { .. } | CliEvent::Report { .. } => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_that_is_not_right_is_an_error() {
        assert_eq!(line(&mut &b"0007abc"[..]).unwrap(), Some(b"abc".to_vec()));
        assert_eq!((line(&mut &b"0000"[..]).unwrap(), line(&mut &b"0004"[..]).unwrap()), (None, Some(Vec::new())));
        for bad in ["", "zzzz", "0001", "0003", "+004", "fff5", "ffff", "0009ab"] {
            assert!(line(&mut bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn what_is_for_nedry_and_what_is_for_git() {
        let all = |args: &str| args.split(' ').map(str::to_owned).collect::<Vec<_>>();
        let args = all("--pr --title feat:x --reason why origin --title");
        let said = words(&args).unwrap();
        assert_eq!((said.title.unwrap().as_str(), said.reason.unwrap().as_str()), ("feat:x", "why"));
        assert!(said.pull_request && said.rest == all("origin --title"));
        assert!(words(&all("--title feat:x origin b")).unwrap_err().contains("--pr"));
        let long = all(&format!("--pr --title {} origin b", "x".repeat(257)));
        assert!(words(&long).unwrap_err().contains("256"));
        for bad in ["--title", "--pr --pr", "--pr --title a --title b", "--reason"] {
            assert_eq!(words(&all(bad)), Err(String::new()), "{bad}");
        }
    }

    #[test]
    fn the_orders_of_git() {
        let (one, none) = ("1".repeat(40), "0".repeat(40));
        let say = |lines: &[String]| {
            let mut out = Vec::new();
            lines.iter().for_each(|l| packet(&mut out, l).unwrap());
            out.extend(b"0000PACK");
            out
        };
        let text = say(&[
            format!("shallow {one}"),
            format!("{none} {one} refs/heads/bot/x\0 report-status"),
            format!("{one} {none} refs/tags/a b"),
        ]);
        let mut from = text.as_slice();
        let found = orders(&mut from).unwrap();
        assert_eq!(found.len(), 2);
        assert!(found[0].old.is_none() && found[0].new.as_ref().unwrap().as_str() == one && found[0].name == "refs/heads/bot/x");
        assert!(found[1].new.is_none() && found[1].name == "refs/tags/a b");
        assert_eq!(from, b"PACK", "the pack stays for later");
        assert!(orders(&mut &b""[..]).unwrap().is_empty() && orders(&mut &b"0000"[..]).unwrap().is_empty());
        for bad in ["push-cert x".to_owned(), format!("{one} zz refs/heads/x"), "x".into()] {
            assert!(orders(&mut say(&[bad]).as_slice()).is_err());
        }
    }
}
