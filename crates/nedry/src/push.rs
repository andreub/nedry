//! Sends an approved push. It speaks Git's own protocol, so no other program opens what the requester sent while the key that
//! can write is around, and the other side gets the same bytes that were signed.

use std::io::{BufRead, BufReader, Error, ErrorKind, Read, Result, Write};
use std::process::{Command, Stdio};

use nedry_core::{Branch, Commit};

/// What Git allows for one line.
const MAX_LINE: usize = 65520;
/// The list of branches of the other side. Only the start of the first one is kept.
const MAX_LIST_BYTES: usize = 64 * 1024 * 1024;

pub struct Move<'a> {
    pub branch: &'a Branch,
    /// Where the other side has to have the branch now. `None`: it must not exist.
    pub old: Option<&'a Commit>,
    /// `None`: it is deleted.
    pub new: Option<&'a Commit>,
}

/// One line of the protocol: four hexadecimal digits with its length, and the text. `None` is the end of a list.
pub fn line(from: &mut impl BufRead) -> Result<Option<Vec<u8>>> {
    let bad = || Error::other("the other side does not speak like a Git server");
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

/// Moves, makes or deletes one branch or tag, and nothing else. `from` and `to` are the ends of `git-receive-pack` on the other side.
///
/// That side changes the branch only if it is still at `old`, so nobody else's commit is lost in between.
pub fn send(from: impl Read, mut to: impl Write, pack: &mut impl Read, change: &Move) -> Result<()> {
    let mut from = BufReader::new(from);
    let (mut total, mut offers) = (0usize, None);
    while let Some(text) = line(&mut from)? {
        total = total.saturating_add(text.len());
        if total > MAX_LIST_BYTES {
            return Err(Error::other("the repository has too many branches"));
        }
        // What the server can do comes once, after the first name.
        if offers.is_none() {
            let all = text.split(|b| *b == 0).nth(1).unwrap_or_default();
            offers = Some(String::from_utf8_lossy(all).into_owned());
        }
    }
    let offers = offers.unwrap_or_default();
    let has = |what: &str| offers.split_ascii_whitespace().any(|w| w == what);
    // Without the first one there is no way to know if it worked.
    if !has("report-status") {
        return Err(Error::other("the server does not say how a push ends"));
    }
    let Some(length) = change.new.or(change.old).map(|c| c.as_str().len()) else {
        return Err(Error::other("there is nothing to push"));
    };
    if change.new.is_none() && !has("delete-refs") {
        return Err(Error::other("the server does not delete branches"));
    }
    let format = if length == 64 { "object-format=sha256" } else { "object-format=sha1" };
    // An older server only knows sha1, and does not say it.
    let known = has(format) || (length == 40 && !offers.contains("object-format="));
    if !known || change.old.is_some_and(|old| old.as_str().len() != length) {
        return Err(Error::other("the repository uses another kind of commit names"));
    }
    let (none, name) = ("0".repeat(length), change.branch.full());
    let [old, new] = [change.old, change.new].map(|c| c.map_or(none.as_str(), Commit::as_str));
    let format = if has(format) { format!(" {format}") } else { String::new() };
    let delete = if change.new.is_none() { " delete-refs" } else { "" };
    let order = format!("{old} {new} {name}\0 report-status{format}{delete} agent=nedry");
    write!(to, "{:04x}{order}0000", order.len().saturating_add(4))?;
    // The server does not wait for a pack when there is nothing but a deletion.
    if change.new.is_some() {
        std::io::copy(pack, &mut to)?;
    }
    to.flush()?;
    // Otherwise, with half a pack, the server would wait for the rest and this for the server.
    drop(to);

    let said = |text: Vec<u8>| String::from_utf8_lossy(&text).trim_end().to_owned();
    let unpacked = line(&mut from)?.map(said).unwrap_or_default();
    if unpacked != "unpack ok" {
        return Err(refused(&unpacked));
    }
    let moved = line(&mut from)?.map(said).unwrap_or_default();
    if moved != format!("ok {name}") {
        return Err(refused(&moved));
    }
    match line(&mut from)? {
        None => Ok(()),
        Some(_) => Err(Error::other("the server answered about something else too")),
    }
}

/// `nedry git-push BRANCH OLD NEW SSH [ARGUMENTS]`, only for `nedryd`, in the unit that has the key. The pack comes in its input.
pub fn main(args: &[String]) -> i32 {
    match pushed(args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn pushed(args: &[String]) -> std::result::Result<(), String> {
    let [branch, old, new, ssh, rest @ ..] = args else { return Err("only nedryd uses this".into()) };
    let branch = Branch::try_from(branch.clone())?;
    let commit = |c: &String| if c == "none" { Ok(None) } else { Commit::try_from(c.clone()).map(Some) };
    let (old, new) = (commit(old)?, commit(new)?);
    let mut child = Command::new(ssh)
        .args(rest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{ssh}: {e}"))?;
    let (Some(to), Some(from), Some(errors)) = (child.stdin.take(), child.stdout.take(), child.stderr.take()) else {
        return Err("ssh did not start".into());
    };
    // Read all the time, or a server that says a lot would wait for ever.
    let errors = std::thread::spawn(move || {
        let (mut errors, mut said) = (errors, Vec::new());
        let _ = errors.by_ref().take(16 * 1024).read_to_end(&mut said);
        let _ = std::io::copy(&mut errors, &mut std::io::sink());
        String::from_utf8_lossy(&said).into_owned()
    });
    let change = Move { branch: &branch, old: old.as_ref(), new: new.as_ref() };
    let sent = send(from, to, &mut std::io::stdin().lock(), &change);
    if sent.is_err() {
        // It may still be waiting for something.
        let _ = child.kill();
    }
    let _ = child.wait();
    let said = errors.join().unwrap_or_default();
    sent.map_err(|e| {
        // Cut in the middle: the reason is in what `ssh` said.
        let cut = matches!(e.kind(), ErrorKind::UnexpectedEof | ErrorKind::BrokenPipe);
        let line = said.lines().map(str::trim).rfind(|l| !l.is_empty()).filter(|_| cut);
        line.map_or_else(|| e.to_string(), |l| format!("GitHub did not take it: {l}"))
    })
}

/// The other side chose the words: they go to a terminal.
fn refused(why: &str) -> Error {
    let plain: String = why.chars().filter(|c| !c.is_control()).take(300).collect();
    Error::other(format!("the server refused it: {plain}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::process::{Command, Stdio};

    fn commit(text: &str) -> Commit {
        Commit::try_from(text.to_owned()).unwrap()
    }

    fn sh(dir: &Path, script: &str) -> String {
        let mut git = Command::new("sh");
        git.args(["-ec", script]).current_dir(dir).env("HOME", dir).env("GIT_CONFIG_NOSYSTEM", "1");
        for who in ["AUTHOR", "COMMITTER"] {
            git.env(format!("GIT_{who}_NAME"), "x").env(format!("GIT_{who}_EMAIL"), "x@example.com");
        }
        let out = git.output().unwrap();
        assert!(out.status.success(), "{script}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    /// Pushes to a real `git receive-pack`.
    fn push(dir: &Path, repo: &str, change: &Move, pack: &[u8]) -> Result<()> {
        let mut server = Command::new("git")
            .args(["receive-pack", repo])
            .current_dir(dir)
            .env("HOME", dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let done = send(server.stdout.take().unwrap(), server.stdin.take().unwrap(), &mut &pack[..], change);
        server.wait().unwrap();
        done
    }

    #[test]
    #[ignore = "needs git: ./dev.sh --systemd"]
    fn a_real_git_server_takes_it_only_if_the_branch_did_not_move() {
        for format in ["sha1", "sha256"] {
            let dir = &std::env::temp_dir().join(format!("nedry-push-{}-{format}", std::process::id()));
            std::fs::create_dir_all(dir).unwrap();
            let commits = sh(
                dir,
                &format!(
                    "git init -q --object-format={format} -b main work; git init -q --object-format={format} --bare hub; cd work
                     seq 1000 > a; git add .; git commit -qm one; git push -q ../hub main:main main:bot/x; git rev-parse HEAD
                     seq 1001 > a; git commit -qam two; git rev-parse HEAD
                     printf '%s\\n^%s\\n' $(git rev-parse HEAD) $(git rev-parse HEAD~1) | git pack-objects --revs --stdout -q > ../pack"
                ),
            );
            let (one, two) = commits.split_once('\n').map(|(a, b)| (commit(a), commit(b))).unwrap();
            let pack = std::fs::read(dir.join("pack")).unwrap();
            let branch = |name: &str| Branch::try_from(name.to_owned()).unwrap();
            let at = |name: &str| sh(dir, &format!("git -C hub rev-parse -q --verify refs/heads/{name} || true"));
            let bot = branch("bot/x");

            // Half a pack, or a commit that is not in it, move nothing.
            let change = Move { branch: &bot, old: Some(&one), new: Some(&two) };
            assert!(push(dir, "hub", &change, pack.get(..pack.len() / 2).unwrap()).is_err());
            let ghost = commit(&"a".repeat(one.as_str().len()));
            assert!(push(dir, "hub", &Move { new: Some(&ghost), ..change }, &pack).is_err());
            assert_eq!(at("bot/x"), one.as_str());

            push(dir, "hub", &change, &pack).unwrap();
            assert_eq!((at("bot/x"), at("main")), (two.as_str().to_owned(), one.as_str().to_owned()));
            // It is not at `one` any more, and a branch that has to be new cannot be there.
            assert!(push(dir, "hub", &change, &pack).unwrap_err().to_string().contains("refused"));
            let main = branch("main");
            assert!(push(dir, "hub", &Move { branch: &main, old: None, new: Some(&two) }, &pack).is_err());
            assert_eq!(at("main"), one.as_str());

            let fresh = branch("bot/new");
            push(dir, "hub", &Move { branch: &fresh, old: None, new: Some(&two) }, &pack).unwrap();
            assert_eq!(at("bot/new"), two.as_str());

            // A tag of what is there: a pack without anything in it. And a branch is deleted only from where it was seen.
            let nothing = sh(dir, "git -C work pack-objects --stdout -q < /dev/null > none; echo none");
            let nothing = std::fs::read(dir.join(nothing)).unwrap();
            let tag = branch("refs/tags/v1");
            push(dir, "hub", &Move { branch: &tag, old: None, new: Some(&two) }, &nothing).unwrap();
            assert_eq!(sh(dir, "git -C hub rev-parse refs/tags/v1"), two.as_str());
            assert!(push(dir, "hub", &Move { branch: &tag, old: None, new: Some(&one) }, &nothing).is_err());
            assert!(push(dir, "hub", &Move { branch: &fresh, old: Some(&one), new: None }, b"").is_err());
            assert_eq!(at("bot/new"), two.as_str());
            push(dir, "hub", &Move { branch: &fresh, old: Some(&two), new: None }, b"").unwrap();
            assert_eq!((at("bot/new"), at("bot/x")), (String::new(), two.as_str().to_owned()));

            // The rules of the server win.
            sh(dir, "printf '#!/bin/sh\nexit 1\n' > hub/hooks/pre-receive; chmod +x hub/hooks/pre-receive");
            assert!(push(dir, "hub", &Move { branch: &main, old: Some(&one), new: Some(&two) }, &pack).is_err());
            assert_eq!(at("main"), one.as_str());
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn a_strange_server_is_an_error_and_never_a_success() {
        let (one, two, branch) = (commit(&"1".repeat(40)), commit(&"2".repeat(40)), Branch::try_from("x".to_owned()).unwrap());
        let change = Move { branch: &branch, old: Some(&one), new: Some(&two) };
        let packet = |text: &str| format!("{:04x}{text}", text.len() + 4);
        let hello = packet(&format!("{} refs/heads/x\0report-status delete-refs", "1".repeat(40))) + "0000";
        let good = hello.clone() + &packet("unpack ok\n") + &packet("ok refs/heads/x\n") + "0000";
        let try_it = |said: &str| {
            let mut sent = Vec::new();
            send(said.as_bytes(), &mut sent, &mut &b"PACK"[..], &change).map(|()| String::from_utf8(sent).unwrap())
        };
        let order = format!("{} {} refs/heads/x\0 report-status agent=nedry", "1".repeat(40), "2".repeat(40));
        assert_eq!(try_it(&good).unwrap(), format!("{}0000PACK", packet(&order)));
        let gone = Move { new: None, ..change };
        assert!(send(good.replace("delete-refs", "nothing").as_bytes(), Vec::new(), &mut &b""[..], &gone).is_err());
        for (from, to) in [
            ("unpack ok", "unpack no"),
            ("ok refs/heads/x", "ok refs/heads/y"),
            ("ok refs/heads/x", "ng refs/heads/x"),
            ("report-status", "nothing-status"),
            ("delete-refs", "object-format=sha256"),
        ] {
            let mut said = good.clone();
            let at = said.rfind(from).unwrap();
            said.replace_range(at..at + from.len(), to);
            assert!(try_it(&said).is_err(), "{to}");
        }
        for said in ["", "0000", "zzzz", "0001", "0003", "+004", "fff5", "ffff", "0009ab", &hello, &good[..good.len() - 4]] {
            assert!(try_it(said).is_err(), "{said:?}");
        }
        let ugly = hello + &packet("unpack \x1b[2Jgone");
        assert!(!try_it(&ugly).unwrap_err().to_string().contains('\x1b'));
    }
}
