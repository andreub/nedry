//! What a push brings, for the person who approves it. The requester sent the pack, so it is opened in an empty repository of
//! its own, in a process without network and without keys, and nothing that the requester says about it is believed.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufRead, Error, Read, Result, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use nedry_core::{Branch, ChangedFile, Commit, Look, NewCommit};
use serde::{Deserialize, Serialize};

const GIT: &str = "/usr/bin/git";
/// How many of them the page gets. It also gets how many there are.
const MAX_COMMITS: usize = 200;
const MAX_FILES: usize = 1000;
const MAX_TEXT: usize = 300;
/// For each of the two lists. All of it has to fit in the request.
const MAX_LIST_BYTES: usize = 100 * 1024;

/// How the branch is at GitHub.
#[derive(Debug)]
pub struct Theirs {
    /// `None` if GitHub does not have that branch.
    pub at: Option<Commit>,
    /// What the new commits are compared with: the branch, or the main one of the repository if the branch is new.
    /// For a new tag, its commit.
    pub base: Option<Commit>,
    /// For a new tag: a branch that has that commit as its last one.
    pub tip: Option<Branch>,
    /// It ends with `base` and its folders, without the files. They start after the first `start` bytes.
    file: File,
    start: u64,
    pub pack_bytes: u64,
}

impl Theirs {
    /// Two words, `none` or a commit, for a tag a branch too, and the pack in the next line.
    pub fn read(mut file: File) -> std::result::Result<Theirs, String> {
        let bad = || "GitHub's answer could not be read".to_owned();
        let mut head = Vec::new();
        file.rewind().and_then(|()| Read::by_ref(&mut file).take(400).read_to_end(&mut head)).map_err(|_| bad())?;
        let end = head.iter().position(|b| *b == b'\n').ok_or_else(bad)?;
        let words: Vec<_> = std::str::from_utf8(head.get(..end).unwrap_or_default()).map_err(|_| bad())?.split(' ').collect();
        let commit = |word: &str| if word == "none" { Ok(None) } else { Commit::try_from(word.to_owned()).map(Some) };
        match words.as_slice() {
            [at, base, tip @ ..] if tip.len() < 2 => {
                let tip = tip.first().map(|t| Branch::try_from((*t).to_owned())).transpose().map_err(|_| bad())?;
                let (at, base) = (commit(at)?, commit(base)?);
                // The only branch that is compared with another one is a new one.
                if at.is_some() && at != base {
                    return Err(bad());
                }
                let start = u64::try_from(end).map_err(|_| bad())?.saturating_add(1);
                let pack_bytes = file.metadata().map_err(|_| bad())?.len().saturating_sub(start);
                Ok(Theirs { at, base, tip, file, start, pack_bytes })
            }
            _ => Err(bad()),
        }
    }

    pub fn pack(&self) -> Result<impl Read + '_> {
        let mut file = &self.file;
        file.seek(SeekFrom::Start(self.start))?;
        Ok(file)
    }
}

/// Asks GitHub, through the `ssh` of `$GIT_SSH_COMMAND`. This one has the key that only reads.
/// `target` is the commit of a new tag, which GitHub has to have.
fn theirs(repo: &Path, address: &str, branch: &Branch, target: Option<&Commit>, to: &mut impl Write) -> Result<()> {
    let ssh = std::env::var("GIT_SSH_COMMAND").map_err(Error::other)?;
    let far = |git: &mut Command| {
        git.env("GIT_SSH_COMMAND", &ssh).env("GIT_SSH_VARIANT", "ssh").env("GIT_TERMINAL_PROMPT", "0");
        git.args(["-c", "protocol.version=2", "-c", "protocol.allow=never", "-c", "protocol.ssh.allow=always"]);
    };
    let name = branch.full();
    let other = if target.is_some() { "refs/heads/*" } else { "HEAD" };
    let mut list = Command::new(GIT);
    list.env_clear()
        .env("HOME", repo)
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    far(&mut list);
    let list = good(list.current_dir("/").args(["ls-remote", "--", address, other, &name]), "GitHub did not answer")?;
    let list = String::from_utf8_lossy(&list);
    let find = |name: &str| list.lines().filter_map(|l| l.split_once('\t')).find(|(_, n)| *n == name).map(|(id, _)| id);
    let commit = |id: Option<&str>| id.map(|id| Commit::try_from(id.to_owned())).transpose().map_err(Error::other);
    let (at, head) = (commit(find(&name))?, commit(find("HEAD"))?);
    let base = at.as_ref().or(target).or(head.as_ref());
    // The shortest name: `main` says more than a branch that is at the same place.
    let tips = list.lines().filter_map(|l| l.split_once('\t')).filter(|(id, _)| target.is_some_and(|t| t.as_str() == *id));
    let tips = tips.filter_map(|(_, n)| Branch::try_from(n.strip_prefix("refs/heads/")?.to_owned()).ok());
    let tip = tips.min_by_key(|b| b.as_str().len()).map_or(String::new(), |b| format!(" {b}"));
    let word = |c: Option<&Commit>| c.map_or("none", Commit::as_str).to_owned();
    writeln!(to, "{} {}{tip}", word(at.as_ref()), word(base))?;
    if target.is_some() && at.is_some() {
        // The tag is there already, and that is the answer.
        return to.flush();
    }
    let Some(base) = base.map(Commit::as_str) else { return to.flush() };

    init(repo, base)?;
    let mut fetch = git(repo);
    fetch.env("PATH", "/usr/bin:/bin");
    far(&mut fetch);
    fetch.args([
        "-c",
        "fetch.fsckObjects=true",
        "fetch",
        "-q",
        "--no-tags",
        "--no-write-fetch-head",
        "--depth=1",
        "--filter=blob:none",
    ]);
    let what = if target.is_some() {
        "GitHub does not have that commit: push its branch first"
    } else {
        "GitHub did not send the branch"
    };
    good(fetch.args(["--", address, base]), what)?;
    let folders = good(
        git(repo).args(["ls-tree", "-r", "-t", "-z", "--format=%(objecttype) %(objectname)", base]),
        "cannot list the folders",
    )?;
    let folders = String::from_utf8_lossy(&folders);
    let top = good(git(repo).args(["rev-parse", &format!("{base}^{{tree}}")]), "cannot list the folders")?;
    let mut all: BTreeSet<&str> = folders.split('\0').filter_map(|l| l.strip_prefix("tree ")).collect();
    let top = String::from_utf8_lossy(&top);
    all.extend([base, top.trim()]);
    let list = repo.join("objects.list");
    std::fs::write(&list, all.iter().flat_map(|o| [o, "\n"]).collect::<String>())?;
    let mut pack = git(repo);
    pack.args(["pack-objects", "-q", "--stdout", "--threads=1"]).stdin(std::fs::File::open(&list)?);
    let pack = pack.output()?;
    if !pack.status.success() {
        return Err(because("cannot pack the folders", &pack.stderr));
    }
    to.write_all(&pack.stdout)?;
    to.flush()
}

/// An empty repository for commits with names like that one.
fn init(repo: &Path, commit: &str) -> Result<()> {
    let format = if commit.len() == 64 { "sha256" } else { "sha1" };
    let mut init = Command::new(GIT);
    init.env_clear().env("HOME", repo).env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", "/dev/null");
    init.args(["init", "-q", "--bare", "--template=", &format!("--object-format={format}")]).arg(repo);
    good(&mut init, "cannot make a repository").map(drop)
}

fn git(repo: &Path) -> Command {
    let mut git = Command::new(GIT);
    // Nothing from the machine, and never the network to look for what is missing.
    git.env_clear()
        .env("HOME", repo)
        .env("LANG", "C.UTF-8")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    git.env("GIT_NO_LAZY_FETCH", "1").env("GIT_NO_REPLACE_OBJECTS", "1").env("GIT_ATTR_NOSYSTEM", "1");
    git.current_dir("/").arg("--git-dir").arg(repo);
    git
}

fn run(command: &mut Command) -> Result<Output> {
    command.stdin(Stdio::null()).output()
}

fn good(command: &mut Command, what: &str) -> Result<Vec<u8>> {
    let out = run(command)?;
    if out.status.success() { Ok(out.stdout) } else { Err(because(what, &out.stderr)) }
}

/// Git may repeat what the requester wrote, and this goes to a terminal.
fn because(what: &str, said: &[u8]) -> Error {
    let said = String::from_utf8_lossy(said);
    Error::other(format!("{what}: {}", plain(said.trim().lines().next_back().unwrap_or_default())))
}

fn plain(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(MAX_TEXT).collect()
}

/// Opens one pack. It has to be complete, and every object well formed.
fn open(repo: &Path, pack: &mut impl Read, limit: u64, what: &str) -> Result<()> {
    let mut index = git(repo);
    index.args(["index-pack", "--stdin", "--fsck-objects", "--threads=1"]).arg(format!("--max-input-size={limit}"));
    let mut index = index.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn()?;
    if let Some(mut to) = index.stdin.take() {
        // If Git ends before it reads everything, its own words say why.
        let _ = std::io::copy(&mut pack.take(limit.saturating_add(1)), &mut to).and_then(|_| to.flush());
    }
    let out = index.wait_with_output()?;
    if out.status.success() { Ok(()) } else { Err(because(what, &out.stderr)) }
}

/// Looks at `new`, which is in `pack`. `old` is where the branch is now and what GitHub sent about it: that commit and its
/// folders, without the files. `None` is a repository without commits.
pub fn look(repo: &Path, old: Option<(&Commit, &mut dyn Read)>, new: &Commit, pack: &mut impl Read, limit: u64) -> Result<Look> {
    init(repo, new.as_str())?;
    let old = match old {
        Some((commit, mut theirs)) => {
            open(repo, &mut theirs, MAX_PACK_BYTES, "what GitHub sent is not right")?;
            Some(commit.as_str())
        }
        None => None,
    };
    open(repo, pack, limit, "the pack is not right")?;
    let new = new.as_str();
    if good(git(repo).args(["cat-file", "-t", new]), "the commit is not in the pack")? != b"commit\n" {
        return Err(Error::other("what is pushed is not a commit"));
    }

    let older_missing = cut(repo, old)?;
    let range: Vec<String> = std::iter::once(new.to_owned()).chain(old.map(|o| format!("^{o}"))).collect();
    let count = good(git(repo).args(["rev-list", "--count"]).args(&range).arg("--"), MISSING)?;
    let commits_total = String::from_utf8_lossy(&count).trim().parse().map_err(Error::other)?;
    let commits = log(repo, &range, MAX_COMMITS)?;
    let advances = match old {
        Some(old) => run(git(repo).args(["merge-base", "--is-ancestor", old, new]))?.status.success(),
        None => true,
    };

    let empty = good(git(repo).args(["hash-object", "-t", "tree", "--stdin"]), "cannot compare")?;
    let before = old.map_or_else(|| String::from_utf8_lossy(&empty).trim().to_owned(), str::to_owned);
    // Without looking for files that were moved: that would need what is inside them.
    let mut diff = git(repo);
    diff.args(["diff-tree", "-r", "-z", "--name-status", "--no-renames", "--no-ext-diff", "--no-textconv"]);
    let diff = good(diff.arg(before).arg(new).arg("--"), MISSING)?;
    let words = fields(&diff);
    let all = words.chunks(2).map(|c| match c {
        [change, path] => Ok((change.chars().next().unwrap_or('?'), path)),
        _ => Err(Error::other("Git answered something else")),
    });
    let (mut files, mut files_total, mut workflows) = (Vec::new(), 0usize, false);
    let (mut room, mut whole) = (MAX_LIST_BYTES, true);
    for file in all {
        let (change, path) = file?;
        files_total = files_total.saturating_add(1);
        // GitHub only looks there, with these letters. More than that is a warning too many, and never one too few.
        workflows |= path.to_lowercase().starts_with(".github/");
        // The first one that does not fit ends the list: it never has a hole.
        whole = whole && files.len() < MAX_FILES && fits(&mut room, path.len());
        if whole {
            files.push(ChangedFile { change, path: path.clone() });
        }
    }
    Ok(Look { commits, commits_total, files, files_total, advances, older_missing, workflows, tip: None, message: None })
}

const MISSING: &str = "the pack does not have everything";

/// The commit that a branch loses its name for, or that a tag gives one to. It is in what GitHub sent.
fn last(repo: &Path, commit: &Commit, theirs: &mut impl Read) -> Result<Look> {
    init(repo, commit.as_str())?;
    open(repo, theirs, MAX_PACK_BYTES, "what GitHub sent is not right")?;
    let kind = good(git(repo).args(["cat-file", "-t", commit.as_str()]), NO_COMMIT)?;
    if kind != b"commit\n" {
        return Err(Error::other(NO_COMMIT));
    }
    cut(repo, None)?;
    let commits = log(repo, &[commit.as_str().to_owned()], 1)?;
    Ok(Look {
        commits,
        commits_total: 1,
        files: Vec::new(),
        files_total: 0,
        advances: false,
        older_missing: false,
        workflows: false,
        tip: None,
        message: None,
    })
}

/// GitHub has the object of a tag, for example, but under another name.
const NO_COMMIT: &str = "that is not a commit: make the tag again, with its own name";

/// What a tag with a text says, and which commit it names.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Tag {
    pub commit: Commit,
    pub message: String,
}

/// `new` has to be the only thing in the pack, and to have the same name inside as outside.
fn tag(repo: &Path, new: &Commit, name: &str, pack: &mut impl Read) -> Result<Tag> {
    init(repo, new.as_str())?;
    open(repo, pack, MAX_PACK_BYTES, "the pack is not right")?;
    let new = new.as_str();
    let not_here = "GitHub does not have that commit: push its branch first";
    if good(git(repo).args(["cat-file", "-t", new]), not_here)? != b"tag\n" {
        return Err(Error::other(not_here));
    }
    let text = good(git(repo).args(["cat-file", "tag", new]), "cannot read the tag")?;
    let text = String::from_utf8_lossy(&text);
    let (head, message) = text.split_once("\n\n").unwrap_or((&text, ""));
    let find = |what: &str| head.lines().find_map(|l| l.strip_prefix(what));
    if find("type ") != Some("commit") || find("tag ") != Some(name) {
        return Err(Error::other("the tag has another name inside, or is not of a commit"));
    }
    let commit = Commit::try_from(find("object ").unwrap_or_default().to_owned()).map_err(Error::other)?;
    // The signature is not something to read.
    let message = message.split("-----BEGIN ").next().unwrap_or_default();
    Ok(Tag { commit, message: message.trim().chars().filter(|c| !c.is_control() || *c == '\n').take(MAX_TEXT).collect() })
}

/// The first commits of that range, the last one first.
fn log(repo: &Path, range: &[String], max: usize) -> Result<Vec<NewCommit>> {
    let mut log = git(repo);
    log.args(["log", "-z", "--no-show-signature", "--no-mailmap", "--format=%H%x00%an%x00%s", &format!("--max-count={max}")]);
    let log = good(log.args(range).arg("--"), MISSING)?;
    let words = fields(&log);
    let commits = words
        .chunks(3)
        .map(|c| match c {
            [id, author, subject] => Ok(NewCommit {
                id: Commit::try_from(id.clone()).map_err(Error::other)?,
                author: plain(author),
                subject: plain(subject),
            }),
            _ => Err(Error::other("Git answered something else")),
        })
        .collect::<Result<Vec<_>>>()?;
    let mut room = MAX_LIST_BYTES;
    Ok(commits.into_iter().take_while(|c| fits(&mut room, c.author.len().saturating_add(c.subject.len()))).collect())
}

fn fits(room: &mut usize, bytes: usize) -> bool {
    let left = room.checked_sub(bytes);
    *room = left.unwrap_or(0);
    left.is_some()
}

/// Tells Git where its history ends: at the commits whose parents are not here. Fewer parents never make one commit look like it
/// comes after another. Says if it happens to some commit that is not `old`.
fn cut(repo: &Path, old: Option<&str>) -> Result<bool> {
    let mut all = git(repo);
    all.args(["cat-file", "--batch-all-objects", "--unordered", "--batch-check=%(objecttype) %(objectname)"]);
    let all = good(&mut all, "cannot list the commits")?;
    let all = String::from_utf8_lossy(&all);
    let commits: BTreeSet<&str> = all.lines().filter_map(|l| l.strip_prefix("commit ")).collect();
    let list = repo.join("commits");
    std::fs::write(&list, commits.iter().flat_map(|c| [c, "\n"]).collect::<String>())?;
    // With their parents, and without following them.
    let mut parents = git(repo);
    parents.args(["cat-file", "--batch"]).stdin(std::fs::File::open(&list)?).stderr(Stdio::null());
    let out = parents.output()?;
    if !out.status.success() {
        return Err(Error::other("cannot read the commits"));
    }
    let (mut ends, mut rest) = (Vec::new(), out.stdout.as_slice());
    for _ in &commits {
        let mut head = String::new();
        rest.read_line(&mut head)?;
        let mut words = head.split_ascii_whitespace();
        let (id, size) = (words.next().unwrap_or_default(), words.nth(1).and_then(|s| s.parse::<usize>().ok()));
        let (text, after) =
            size.and_then(|s| rest.split_at_checked(s)).ok_or_else(|| Error::other("Git answered something else"))?;
        // Up to the empty line: after it comes the message, that says anything.
        let parents = text.split(|b| *b == b'\n').take_while(|l| !l.is_empty()).filter_map(|l| l.strip_prefix(b"parent "));
        if parents.map(String::from_utf8_lossy).any(|p| !commits.contains(p.as_ref())) {
            ends.push(id.to_owned());
        }
        rest = after.get(1..).unwrap_or_default();
    }
    if !ends.is_empty() {
        std::fs::write(repo.join("shallow"), ends.iter().flat_map(|c| [c.as_str(), "\n"]).collect::<String>())?;
    }
    Ok(ends.iter().any(|c| Some(c.as_str()) != old))
}

/// Git ends each one with a zero, which cannot be in a name.
fn fields(text: &[u8]) -> Vec<String> {
    let text = text.strip_suffix(b"\0").unwrap_or(text);
    if text.is_empty() {
        return Vec::new();
    }
    text.split(|b| *b == 0).map(|t| String::from_utf8_lossy(t).into_owned()).collect()
}

/// Only for `nedryd`, each one in its unit, in a `/tmp` that disappears with it:
/// - `nedry git-look theirs ADDRESS BRANCH [COMMIT OF THE TAG]` writes what `Theirs::read` reads.
/// - `nedry git-look tag OBJECT NAME` reads a pack, and writes a `Tag`.
/// - `nedry git-look last COMMIT` reads what GitHub sent, and writes a `Look` with that commit alone.
/// - `nedry git-look pack NEW [OLD LENGTH]` writes a `Look`. The first `LENGTH` bytes that it reads are what GitHub sent, and
///   the rest is the pack.
pub fn main(args: &[String]) -> i32 {
    let commit = |text: &str| Commit::try_from(text.to_owned());
    let done = (|| {
        let mut input = std::io::stdin().lock();
        let repo = Path::new("/tmp/nedry-repo");
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        let found = match args.as_slice() {
            ["theirs", address, branch, target @ ..] if target.len() < 2 => {
                let branch = Branch::try_from((*branch).to_owned())?;
                let target = target.first().map(|t| commit(t)).transpose()?;
                return theirs(repo, address, &branch, target.as_ref(), &mut std::io::stdout().lock()).map_err(|e| e.to_string());
            }
            ["tag", new, name] => {
                let found = tag(repo, &commit(new)?, name, &mut input).map_err(|e| e.to_string())?;
                println!("{}", serde_json::to_string(&found).map_err(|e| e.to_string())?);
                return Ok(());
            }
            ["last", new] => last(repo, &commit(new)?, &mut input),
            ["pack", new] => look(repo, None, &commit(new)?, &mut input, MAX_PACK_BYTES),
            ["pack", new, old, length] => {
                let length: u64 = length.parse().map_err(|_| "not a length".to_owned())?;
                let mut theirs = Vec::new();
                input.by_ref().take(length.min(MAX_PACK_BYTES)).read_to_end(&mut theirs).map_err(|e| e.to_string())?;
                look(repo, Some((&commit(old)?, &mut theirs.as_slice())), &commit(new)?, &mut input, MAX_PACK_BYTES)
            }
            _ => return Err("only nedryd uses this".to_owned()),
        };
        let found = serde_json::to_string(&found.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        println!("{found}");
        Ok(())
    })();
    match done {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

/// For each of the two packs.
pub const MAX_PACK_BYTES: u64 = 100 * 1024 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(std::path::PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    impl Dir {
        fn new(name: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!("nedry-look-{}-{name}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }
        fn sh(&self, script: &str) -> Vec<u8> {
            let mut sh = Command::new("sh");
            sh.args(["-ec", script]).current_dir(&self.0).env("HOME", &self.0).env("GIT_CONFIG_NOSYSTEM", "1");
            for who in ["AUTHOR", "COMMITTER"] {
                sh.env(format!("GIT_{who}_NAME"), "Somebody").env(format!("GIT_{who}_EMAIL"), "x@example.com");
            }
            let out = sh.output().unwrap();
            assert!(out.status.success(), "{script}: {}", String::from_utf8_lossy(&out.stderr));
            out.stdout
        }
        fn commit(&self, name: &str) -> Commit {
            Commit::try_from(String::from_utf8(self.sh(&format!("git rev-parse {name}"))).unwrap().trim().to_owned()).unwrap()
        }
        /// As GitHub answers: one commit and its folders, without the files.
        fn theirs(&self, commit: &Commit) -> Vec<u8> {
            let id = commit.as_str();
            self.sh(&format!("{{ echo {id}; git rev-parse {id}^{{tree}}; git ls-tree -r -t {id} | awk '$2 == \"tree\" {{print $3}}'; }} | git pack-objects --stdout -q"))
        }
        fn pack(&self, revs: &str) -> Vec<u8> {
            self.sh(&format!("printf '%s\\n' {revs} | git pack-objects --revs --stdout -q"))
        }
        fn look(&self, old: Option<&Commit>, new: &Commit, pack: &[u8], limit: u64) -> Result<Look> {
            let repo = self.0.join("look");
            let _ = std::fs::remove_dir_all(&repo);
            let theirs = old.map(|o| self.theirs(o));
            let old = old.zip(theirs.as_deref());
            let mut theirs = old.map(|(_, t)| t).unwrap_or_default();
            look(&repo, old.map(|(o, _)| (o, &mut theirs as &mut dyn Read)), new, &mut &pack[..], limit)
        }
    }
    const LIMIT: u64 = 1 << 20;
    const START: &str = "mkdir -p dir .github/workflows; seq 1000 > a; echo b > dir/b; echo c > c; echo on > .github/workflows/t.yml; git add .; git commit -qm one; git tag one";

    #[test]
    #[ignore = "needs git: ./dev.sh --systemd"]
    fn it_says_what_a_push_brings_without_the_old_files() {
        for format in ["sha1", "sha256"] {
            let d = Dir::new(format);
            d.sh(&format!("git init -q --object-format={format} -b main .; {START}"));
            d.sh("echo x >> a; git rm -q c; git commit -qam 'two\n\nmore'; mkdir new; ln -s /etc/passwd new/link; git add new; git commit -qm three; git tag three");
            let (one, three) = (d.commit("one"), d.commit("three"));
            let found = d.look(Some(&one), &three, &d.pack("three ^one"), LIMIT).unwrap();
            let commits: Vec<_> = found.commits.iter().map(|c| (c.author.as_str(), c.subject.as_str())).collect();
            assert_eq!(commits, [("Somebody", "three"), ("Somebody", "two")]);
            assert_eq!(found.commits.first().unwrap().id, three);
            let files: Vec<_> = found.files.iter().map(|f| (f.change, f.path.as_str())).collect();
            assert_eq!(files, [('M', "a"), ('D', "c"), ('A', "new/link")]);
            assert!(found.advances && !found.workflows && found.commits_total == 2 && found.files_total == 3);

            // The first push to a repository without commits.
            let first = d.look(None, &one, &d.pack("one"), LIMIT).unwrap();
            assert!(first.workflows && first.advances && first.files_total == 4 && first.commits_total == 1, "{first:?}");
        }
    }

    #[test]
    #[ignore = "needs git: ./dev.sh --systemd"]
    fn what_loses_commits_or_changes_workflows_is_said() {
        let d = Dir::new("lost");
        d.sh(&format!("git init -q -b main .; {START}; echo 2 >> a; git commit -qam two; git tag two; git checkout -q one; echo 3 >> a; git commit -qam other; git tag other"));
        let (one, two, other) = (d.commit("one"), d.commit("two"), d.commit("other"));
        let found = d.look(Some(&two), &other, &d.pack("other ^two^"), LIMIT);
        // Without what comes before: it is not known if the branch loses something, so it is not a plain advance.
        assert!(found.is_ok_and(|f| !f.advances && f.older_missing));
        let found = d.look(Some(&two), &other, &d.pack("other"), LIMIT).unwrap();
        assert!(!found.advances && !found.older_missing && found.commits_total == 1);
        // Back to an older commit.
        assert!(!d.look(Some(&two), &one, &d.pack("one"), LIMIT).unwrap().advances);

        d.sh("git checkout -q two; git mv .github/workflows/t.yml .github/workflows/u.yml; git commit -qm w; git tag w");
        assert!(d.look(Some(&two), &d.commit("w"), &d.pack("w ^two"), LIMIT).unwrap().workflows);

        // A merge with something that the branch did not have.
        d.sh("git checkout -q two; git merge -q -s ours -m merge other; git tag merge");
        let found = d.look(Some(&two), &d.commit("merge"), &d.pack("merge ^two"), LIMIT).unwrap();
        assert!(found.advances && found.older_missing && found.commits_total == 2, "{found:?}");
        // A message cannot pass for the parent of its commit.
        d.sh(&format!(
            "git checkout -q one; echo 4 >> a; git commit -qam \"$(printf 'x\\n\\nparent {}')\"; git tag liar",
            two.as_str()
        ));
        let found = d.look(Some(&two), &d.commit("liar"), &d.pack("liar"), LIMIT).unwrap();
        assert!(!found.advances && !found.older_missing);
    }

    #[test]
    #[ignore = "needs git: ./dev.sh --systemd"]
    fn a_pack_that_is_not_right_is_refused() {
        let d = Dir::new("bad");
        d.sh(&format!("git init -q -b main .; {START}; echo 2 >> a; echo d > dir/d; git add .; git commit -qm two; git tag two; echo 3 >> a; git commit -qam three; git tag three"));
        let (one, two, three) = (d.commit("one"), d.commit("two"), d.commit("three"));
        let good = d.pack("two ^one");
        assert!(d.look(Some(&one), &two, &good, LIMIT).is_ok());
        let refused = |new: &Commit, pack: &[u8], limit: u64, why: &str| {
            let e = d.look(Some(&one), new, pack, limit).unwrap_err().to_string();
            assert!(e.contains(why), "{why}: {e}");
        };
        refused(&two, &good[..good.len() / 2], LIMIT, "the pack is not right");
        refused(&two, b"", LIMIT, "the pack is not right");
        refused(&two, b"not a pack at all", LIMIT, "the pack is not right");
        refused(&two, &good, 100, "the pack is not right");
        refused(&three, &good, LIMIT, "the commit is not in the pack");
        // The one in the middle is missing, and with it a folder.
        refused(&three, &d.pack("three ^two"), LIMIT, "the pack does not have everything");
        // A thin pack needs files that Nedry does not have.
        let thin = d.sh("printf 'two\\n^one\\n' | git pack-objects --revs --thin --stdout -q");
        assert!(thin.len() < good.len());
        refused(&two, &thin, LIMIT, "the pack is not right");
        // A folder without its content, and something that is not a commit.
        let only = d.sh("git rev-parse two | git pack-objects --stdout -q");
        refused(&two, &only, LIMIT, "the pack does not have everything");
        let tree = d.commit("two^{tree}");
        refused(&tree, &good, LIMIT, "what is pushed is not a commit");
        // A name that goes out of the repository, as in the attacks to `git clone`.
        d.sh("printf '100644 blob %s\\t.git\\n' $(git rev-parse two:c) | git mktree > t; git commit-tree -p one -m evil $(cat t) > e; git tag evil $(cat e)");
        refused(&d.commit("evil"), &d.pack("evil ^one"), LIMIT, "the pack is not right");
    }

    #[test]
    #[ignore = "needs git: ./dev.sh --systemd"]
    fn long_lists_are_cut_and_counted_and_text_is_plain() {
        let d = Dir::new("long");
        d.sh(&format!("git init -q -b main .; {START}; mkdir many; for i in $(seq 1100); do echo $i > many/$i; done; git add .; git commit -qm \"$(printf 'red \\033[31m')\"; for i in $(seq 220); do git commit -q --allow-empty -m $i; done; mkdir -p .GitHub; echo > zz; git add .; git commit -qm last; git tag last"));
        let found = d.look(Some(&d.commit("one")), &d.commit("last"), &d.pack("last ^one"), LIMIT).unwrap();
        assert_eq!((found.commits.len(), found.commits_total), (MAX_COMMITS, 222));
        assert_eq!((found.files.len(), found.files_total), (MAX_FILES, 1101));
        d.sh("git checkout -q one; git commit -q --allow-empty -m \"$(printf 'red \\033[31m')\"; git tag red");
        let red = d.look(Some(&d.commit("one")), &d.commit("red"), &d.pack("red ^one"), LIMIT).unwrap();
        assert_eq!(red.commits.first().unwrap().subject, "red [31m");
        assert!(red.files.is_empty());

        // Long names: the list ends, and the number stays.
        d.sh("git checkout -q one; n=$(printf 'n%.0s' $(seq 200)); mkdir -p $n/$n; for i in $(seq 400); do : > $n/$n/$i; done; mkdir -p .github; echo > .github/z; git add n* .github; git commit -qm names; git tag names");
        let found = d.look(Some(&d.commit("one")), &d.commit("names"), &d.pack("names ^one"), LIMIT).unwrap();
        assert!(found.files.len() < 300 && found.files_total == 401 && found.workflows, "{}", found.files.len());
    }
}
