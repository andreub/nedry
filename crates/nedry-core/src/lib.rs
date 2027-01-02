//! The request: what the requester asks, what the host builds from it, and the exact bytes that get signed.

mod pull;
mod version;

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use aws_lc_rs::{digest, hmac, rand};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

pub const APPROVE_CONTEXT: &[u8] = b"nedry/v1/approve";
pub const ENROLL_CONTEXT: &[u8] = b"nedry/v1/enroll";
pub const PAIR_CONTEXT: &[u8] = b"nedry/v1/pair";
pub const POLICY_CONTEXT: &[u8] = b"nedry/v1/policy";
/// A push to a repository.
pub const PUSH_CONTEXT: &[u8] = b"nedry/v1/push";
/// Access to a repository.
pub const ACCESS_CONTEXT: &[u8] = b"nedry/v1/access";
/// Something written on a pull request.
pub const PULL_CONTEXT: &[u8] = b"nedry/v1/pull";
/// What a host signs for the keeper, over the bytes that the approver signs too. Nobody can take one for the other.
pub const PUSH_HOST_CONTEXT: &[u8] = b"nedry/v1/push-host";
pub const ACCESS_HOST_CONTEXT: &[u8] = b"nedry/v1/access-host";
pub const PULL_HOST_CONTEXT: &[u8] = b"nedry/v1/pull-host";
/// A question about pull requests. Only the host signs it: nobody is asked.
pub const SEE_HOST_CONTEXT: &[u8] = b"nedry/v1/see-host";
pub const FORGET_CONTEXT: &[u8] = b"nedry/v1/forget";
pub const TRUST_CONTEXT: &[u8] = b"nedry/v1/trust";
pub const REMOVE_HOST_CONTEXT: &[u8] = b"nedry/v1/remove-host";
/// Orders that say when they were signed are good for this long, before and after (seconds).
pub const ORDER_SECONDS: u64 = 300;
/// How long a request waits, unless its rule says more.
pub const REQUEST_SECONDS: u64 = 300;
/// The most that a rule can give.
pub const MAX_REQUEST_SECONDS: u64 = 86_400;
pub const POLICY_SECONDS: u64 = 600;
/// Of each of the two files of a policy that comes from the hub.
pub const MAX_POLICY_BYTES: usize = 16 * 1024;
pub const MAX_ARGV_BYTES: usize = 32 * 1024;
pub const MAX_FILE_BYTES: usize = 256 * 1024;
pub const MAX_STEPS: usize = 20;
pub const MAX_FILES: usize = 20;
pub const MAX_REASON_CHARS: usize = 1000;
/// Header with the ids of the passkeys that may answer, separated by commas.
pub use pull::{AskPull, MAX_PULL_TEXT, PendingPull, PullAct, PullFacts, PullNow, PullWrite, check_title};
pub use version::{Fit, OLDEST_PROTOCOL, PROTOCOL, PROTOCOL_FAR, PROTOCOL_HEADER, PROTOCOL_LONG, PROTOCOL_TITLE, Speaks, about};

pub const CREDENTIALS_HEADER: &str = "x-nedry-credentials";
/// Largest JSON message accepted anywhere: the files in base64, plus everything else.
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Where programs without a path are looked up. The requester's own PATH is never used.
pub const PATH_DIRS: [&str; 6] = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"];
const ENV_ALLOWED: [&str; 4] = ["DEBIAN_FRONTEND", "LANG", "LC_ALL", "TZ"];

pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn unb64(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

pub fn sha256(parts: &[&[u8]]) -> Vec<u8> {
    let mut ctx = digest::Context::new(&digest::SHA256);
    for part in parts {
        ctx.update(part);
    }
    ctx.finish().as_ref().to_vec()
}

/// The SHA-256 of all that it reads, and how many bytes they were.
pub fn sha256_of(from: &mut impl std::io::Read) -> std::io::Result<(String, u64)> {
    let mut ctx = digest::Context::new(&digest::SHA256);
    let (mut buffer, mut total) = ([0u8; 16 * 1024], 0u64);
    loop {
        let n = from.read(&mut buffer)?;
        match buffer.get(..n) {
            Some(part) if n > 0 => ctx.update(part),
            _ => return Ok((hex(ctx.finish().as_ref()), total)),
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 32 random bytes in base64url. `None` only if the system has no randomness: the caller must stop.
pub fn random_id() -> Option<String> {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes).ok()?;
    Some(b64(&bytes))
}

/// The WebAuthn challenge, computed from the exact bytes that are signed. The context keeps uses apart: what was
/// signed to enroll a passkey is worthless as an approval.
pub fn challenge(context: &[u8], bytes: &[u8]) -> Vec<u8> {
    sha256(&[context, &[0], bytes])
}

/// Short code to tell requests apart. Not a security check.
pub fn code(request_bytes: &[u8]) -> String {
    code_in(APPROVE_CONTEXT, request_bytes)
}

/// The same for a new policy.
pub fn policy_code(change_bytes: &[u8]) -> String {
    code_in(POLICY_CONTEXT, change_bytes)
}

pub fn access_code(access_bytes: &[u8]) -> String {
    code_in(ACCESS_CONTEXT, access_bytes)
}

pub fn push_code(push_bytes: &[u8]) -> String {
    code_in(PUSH_CONTEXT, push_bytes)
}

pub fn pull_code(pull_bytes: &[u8]) -> String {
    code_in(PULL_CONTEXT, pull_bytes)
}

fn code_in(context: &[u8], bytes: &[u8]) -> String {
    hex(&challenge(context, bytes)).chars().take(8).collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub argv: Vec<String>,
    pub cwd: String,
}

/// What the CLI sends. Everything here is a claim made by the requester.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    pub steps: Vec<Step>,
    #[serde(default)]
    pub files: Vec<AskFile>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub reason: String,
    /// Name of the user that runs it. Without it, root.
    #[serde(default)]
    pub run_as: Option<String>,
    /// Name of another host, which decides and runs it. Without it, this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<String>,
}

/// To read a repository, which nobody has to approve if the policy allows it. After `Started`, everything that the CLI
/// sends is for Git on the other side.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskRead {
    pub git_read: Repo,
    /// Git can speak version 2 of its protocol.
    #[serde(default)]
    pub v2: bool,
}

/// To push. After `Ready`, the CLI sends the `pack_bytes` bytes of the pack. Somebody has to approve it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskPush {
    pub git_push: Repo,
    pub branch: Branch,
    /// Where the requester believes that the branch is. If it is not true any more, it has to look again.
    pub old: Option<Commit>,
    /// `null`: to delete the branch. It has to be said: without it, this is not a push.
    #[serde(deserialize_with = "Option::deserialize")]
    pub new: Option<Commit>,
    pub pack_bytes: u64,
    #[serde(default)]
    pub reason: String,
    /// To open a pull request too.
    #[serde(default)]
    pub pull_request: bool,
    /// Of the pull request. Without it, the one of the last commit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// To get access to a repository. Somebody has to approve it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskAccess {
    pub git_access: Repo,
    #[serde(default)]
    pub reason: String,
}

/// To read about pull requests, which nobody has to approve if the policy lets that requester read the repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskSee {
    pub git_see: Repo,
    pub what: Seen,
}

/// What can be read. Only numbers and fixed words, so nothing of the requester ends in an address of GitHub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Seen {
    /// The list of them.
    Pulls(PullState),
    /// One, with its comments and reviews.
    Pull(u64),
    /// One, without its comments: what is needed to write on it.
    Alone(u64),
    /// What the tests say of its last commit.
    Checks(u64),
    /// The end of the log of one job of GitHub Actions.
    Log(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PullState {
    Open,
    Closed,
    All,
}

/// `github:owner/name`, always in lowercase: GitHub makes no difference. It ends in a path and in a command of the other
/// side, so nothing else gets in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Repo {
    owner: String,
    name: String,
}

impl Repo {
    pub fn owner(&self) -> &str {
        &self.owner
    }
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl std::str::FromStr for Repo {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        let part = |t: &str| {
            let plain = t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
            t.len() <= 100 && plain && t.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        };
        let names = text.strip_prefix("github:").and_then(|t| t.split_once('/'));
        match names.map(|(owner, name)| (owner.to_ascii_lowercase(), name.to_ascii_lowercase())) {
            Some((owner, name)) if part(&owner) && part(&name) && !name.ends_with(".git") => Ok(Repo { owner, name }),
            _ => {
                Err(format!("not a repository: {:?} (for example github:owner/name)", text.chars().take(120).collect::<String>()))
            }
        }
    }
}
impl TryFrom<String> for Repo {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        text.parse()
    }
}
impl From<Repo> for String {
    fn from(repo: Repo) -> String {
        repo.to_string()
    }
}
impl std::fmt::Display for Repo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "github:{}/{}", self.owner, self.name)
    }
}

/// The name of a branch. Fewer names than Git allows: only plain letters, so that none looks like another one on the phone, and
/// nothing that Git or a shell could take for something else.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Branch(String);

impl Branch {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// The name of the tag, if it is one.
    pub fn tag(&self) -> Option<&str> {
        self.0.strip_prefix(TAGS)
    }
    /// The whole name, as Git writes it.
    pub fn full(&self) -> String {
        if self.tag().is_some() { self.0.clone() } else { format!("refs/heads/{}", self.0) }
    }
}
/// A tag is always written with its whole name, so nobody takes it for a branch.
const TAGS: &str = "refs/tags/";
impl TryFrom<String> for Branch {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
        let part = |t: &str| {
            t.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                && t.chars().all(plain)
                && !t.contains("..")
                && !t.ends_with('.')
                && !t.ends_with(".lock")
        };
        let name = text.strip_prefix(TAGS).unwrap_or(&text);
        // `refs/heads/x` would be another branch, `refs/heads/refs/heads/x`, that looks like `x`.
        if text.len() <= 200 && name.split('/').all(part) && !name.starts_with("refs/") && name != "HEAD" {
            Ok(Branch(text))
        } else {
            Err(format!("not a branch or a tag that Nedry can push: {:?}", text.chars().take(120).collect::<String>()))
        }
    }
}
impl From<Branch> for String {
    fn from(branch: Branch) -> String {
        branch.0
    }
}
impl std::fmt::Display for Branch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The name that Git gives to a commit: 40 or 64 hexadecimal digits, and never the one that means "none".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Commit(String);

impl Commit {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for Commit {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        let digits = text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if digits && matches!(text.len(), 40 | 64) && text.bytes().any(|b| b != b'0') {
            Ok(Commit(text))
        } else {
            Err("not a commit".into())
        }
    }
}
impl From<Commit> for String {
    fn from(commit: Commit) -> String {
        commit.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskFile {
    pub name: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Requester {
    /// Its account on this host. Nobody, if it asks from another one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    pub name: String,
    /// The host where it asks, if it is not this one. Only the hub says so: this host cannot check it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

impl Requester {
    pub fn local(uid: u32, name: String) -> Self {
        Requester { uid: Some(uid), name, from: None }
    }

    /// `bot`, or `bot@host-a` if it asks from there.
    pub fn label(&self) -> String {
        label(&self.name, self.from.as_deref())
    }
}

/// No name has an `@`, so a requester of another host is never taken for one of this host.
pub fn label(name: &str, from: Option<&str>) -> String {
    from.map_or_else(|| name.to_owned(), |host| format!("{name}@{host}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileCopy {
    pub name: String,
    pub sha256: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub v: u32,
    pub id: String,
    pub host: String,
    pub requester: Requester,
    pub run_as: String,
    pub steps: Vec<Step>,
    pub files: Vec<FileCopy>,
    pub env: BTreeMap<String, String>,
    pub reason: String,
    pub flags: BTreeSet<String>,
    pub rule: String,
    pub created_at: u64,
    pub expires_at: u64,
}

/// Facts that only the host knows.
pub struct HostFacts {
    pub host: String,
    pub requester: Requester,
    pub run_as: String,
    pub rule: String,
    pub flags: BTreeSet<String>,
    pub now: u64,
    /// How long it waits for an answer.
    pub seconds: u64,
}

/// A request waiting for an answer, with the bytes that get signed. It is not `Clone`: approving consumes it,
/// so one approval cannot run twice.
#[derive(Debug)]
pub struct PendingRequest {
    request: Request,
    bytes: Vec<u8>,
}

impl PendingRequest {
    pub fn request(&self) -> &Request {
        &self.request
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn into_request(self) -> Request {
        self.request
    }
}

/// Checks limits and resolves programs. Run it before deciding flags or policy.
pub fn check(mut ask: Ask) -> Result<Ask, String> {
    check_shape(&ask)?;
    for step in &mut ask.steps {
        let Some(program) = step.argv.first_mut() else {
            return Err("empty command".into());
        };
        *program = resolve(program, &step.cwd)?;
    }
    Ok(ask)
}

/// What can be checked on any host, without looking at its files.
pub fn check_shape(ask: &Ask) -> Result<(), String> {
    if ask.steps.is_empty() || ask.steps.len() > MAX_STEPS {
        return Err(format!("a request needs between 1 and {MAX_STEPS} steps"));
    }
    let argv_bytes = ask.steps.iter().flat_map(|s| &s.argv).fold(0usize, |n, a| n.saturating_add(a.len()));
    if argv_bytes > MAX_ARGV_BYTES {
        return Err("the command is too long to be reviewed".into());
    }
    if ask.reason.chars().count() > MAX_REASON_CHARS {
        return Err("the reason is too long".into());
    }
    if let Some(name) = ask.env.keys().find(|k| !ENV_ALLOWED.contains(&k.as_str())) {
        return Err(format!("environment variable not allowed: {name}"));
    }
    if ask.env.values().any(|v| v.len() > 200 || v.contains('\0')) {
        return Err("environment value not allowed".into());
    }
    check_files(&ask.files)?;
    for step in &ask.steps {
        if step.argv.iter().any(|a| a.contains('\0')) || step.cwd.contains('\0') {
            return Err("NUL characters are not allowed".into());
        }
        if !clean_absolute(&step.cwd) {
            return Err("the working directory must be an absolute path without '..'".into());
        }
        if step.argv.is_empty() {
            return Err("empty command".into());
        }
    }
    Ok(())
}

fn clean_absolute(path: &str) -> bool {
    let path = Path::new(path);
    path.is_absolute() && !path.components().any(|c| matches!(c, Component::ParentDir))
}

fn check_files(files: &[AskFile]) -> Result<(), String> {
    if files.len() > MAX_FILES {
        return Err("too many files".into());
    }
    let mut total = 0usize;
    let mut names = BTreeSet::new();
    for file in files {
        let ok = !file.name.is_empty()
            && file.name.len() <= 100
            && !file.name.starts_with('.')
            && file.name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
        if !ok || !names.insert(&file.name) {
            return Err(format!("file name not allowed: {:?}", file.name));
        }
        total = total.saturating_add(unb64(&file.content).ok_or("file content is not base64url")?.len());
    }
    if total > MAX_FILE_BYTES {
        return Err("the files are too long to be reviewed".into());
    }
    Ok(())
}

fn resolve(program: &str, cwd: &str) -> Result<String, String> {
    let candidates: Vec<PathBuf> = if program.contains('/') {
        vec![Path::new(cwd).join(program)]
    } else {
        PATH_DIRS.iter().map(|d| Path::new(d).join(program)).collect()
    };
    for path in candidates {
        let runnable = std::fs::metadata(&path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
        if runnable && let Some(text) = path.to_str() {
            return Ok(text.to_owned());
        }
    }
    Err(format!("program not found: {program}"))
}

/// The two programs that change the version of Nedry on a host, by the only path where they are looked for.
pub const UPDATE_HOST: &str = "/usr/local/sbin/nedry-update";
pub const UPDATE_HUB: &str = "/usr/local/sbin/nedry-hub-update";

/// The version and digest, if a checked ask does nothing but change the version of Nedry. Without the digest it is not one:
/// what runs would not be decided yet when somebody approves it.
pub fn update_of<'a>(steps: &'a [Step], files: usize, env: &BTreeMap<String, String>) -> Option<&'a str> {
    let [Step { argv, .. }] = steps else { return None };
    let [program, version] = argv.as_slice() else { return None };
    let (number, digest) = version.split_once("@sha256:")?;
    let parts: Vec<&str> = number.split('.').collect();
    let good = files == 0
        && env.is_empty()
        && [UPDATE_HOST, UPDATE_HUB].contains(&program.as_str())
        && parts.len() == 3
        && parts.iter().all(|p| (1..=4).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
        && digest.len() == 64
        && digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    good.then_some(version)
}

/// Turns a checked ask into the request. This is the only place where it is serialized.
pub fn build(ask: Ask, facts: HostFacts) -> Result<PendingRequest, String> {
    let id = random_id().ok_or("no randomness available")?;
    let mut files = Vec::new();
    for file in ask.files {
        let bytes = unb64(&file.content).ok_or("file content is not base64url")?;
        files.push(FileCopy { name: file.name, sha256: hex(&sha256(&[&bytes])), content: file.content });
    }
    let request = Request {
        v: 1,
        id,
        host: facts.host,
        requester: facts.requester,
        run_as: facts.run_as,
        steps: ask.steps,
        files,
        env: ask.env,
        reason: ask.reason,
        flags: facts.flags,
        rule: facts.rule,
        created_at: facts.now,
        expires_at: facts.now.saturating_add(facts.seconds.min(MAX_REQUEST_SECONDS)),
    };
    let bytes = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err("the request is too long".into());
    }
    Ok(PendingRequest { request, bytes })
}

/// What a push brings, as the host sees it in the pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Look {
    /// The new commits, the last one first.
    pub commits: Vec<NewCommit>,
    pub commits_total: usize,
    /// What changes from the old commit to the new one.
    pub files: Vec<ChangedFile>,
    pub files_total: usize,
    /// It only adds commits after the old one. Otherwise the branch loses some, or it cannot be proved that it does not.
    pub advances: bool,
    /// A commit comes after another one that is not in the pack, for example in a merge. GitHub has it, or refuses the push.
    pub older_missing: bool,
    /// It changes what GitHub runs with the secrets of the repository. Counted over every file, not only the ones above.
    pub workflows: bool,
    /// For a new tag: a branch that has its last commit there. Without one, it is not known where that commit is from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tip: Option<Branch>,
    /// What the tag says, if it says something.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewCommit {
    pub id: Commit,
    /// Whoever wrote the commit chose this name and this text.
    pub author: String,
    pub subject: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangedFile {
    /// `A` new, `M` changed, `D` deleted, `T` of another kind, such as a link.
    pub change: char,
    pub path: String,
}

/// What the approver of a push signs. The host makes it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Push {
    pub v: u32,
    pub id: String,
    pub host: String,
    pub requester: Requester,
    pub repo: Repo,
    pub branch: Branch,
    /// Where the branch has to be when it is pushed. `None`: it does not exist yet.
    pub old: Option<Commit>,
    /// `None`: the branch is deleted. For a tag, it may be the object of the tag, which names the commit.
    pub new: Option<Commit>,
    /// Exactly these bytes are sent.
    pub pack_sha256: String,
    pub pack_bytes: u64,
    pub look: Look,
    pub reason: String,
    /// After it, a pull request from that branch to the main one is opened, with the reason in it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pull_request: bool,
    /// Of the pull request, if the requester chose one. An older keeper refuses it instead of using another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub rule: String,
    pub created_at: u64,
    pub expires_at: u64,
}

impl Push {
    /// The title of the pull request that it opens. Without a chosen one, the last commit has it, which is signed too.
    pub fn pull_title(&self) -> &str {
        let commit = || self.look.commits.first().map(|c| c.subject.trim()).filter(|t| !t.is_empty());
        self.title.as_deref().or_else(commit).unwrap_or(self.branch.as_str())
    }

    /// The host looks at it before it asks, and the keeper before it pushes.
    pub fn check_title(pull_request: bool, title: Option<&str>) -> Result<(), String> {
        match title {
            Some(_) if !pull_request => Err("the title is for a pull request: ask for one too, with --pr".into()),
            Some(title) => check_title(title),
            None => Ok(()),
        }
    }
}

/// What the host knows about a push before it asks.
pub struct PushFacts {
    pub host: String,
    pub requester: Requester,
    pub repo: Repo,
    pub branch: Branch,
    pub old: Option<Commit>,
    pub new: Option<Commit>,
    pub pack_sha256: String,
    pub pack_bytes: u64,
    pub look: Look,
    pub reason: String,
    pub pull_request: bool,
    pub title: Option<String>,
    pub rule: String,
    pub now: u64,
}

/// Like [`PendingRequest`]: not `Clone`, and consumed by its only answer.
#[derive(Debug)]
pub struct PendingPush {
    push: Push,
    bytes: Vec<u8>,
}

impl PendingPush {
    pub fn new(facts: PushFacts) -> Result<PendingPush, String> {
        if facts.reason.chars().count() > MAX_REASON_CHARS {
            return Err("the reason is too long".into());
        }
        let push = Push {
            v: 1,
            id: random_id().ok_or("no randomness available")?,
            host: facts.host,
            requester: facts.requester,
            repo: facts.repo,
            branch: facts.branch,
            old: facts.old,
            new: facts.new,
            pack_sha256: facts.pack_sha256,
            pack_bytes: facts.pack_bytes,
            look: facts.look,
            reason: facts.reason,
            pull_request: facts.pull_request,
            title: facts.title,
            rule: facts.rule,
            created_at: facts.now,
            expires_at: facts.now.saturating_add(REQUEST_SECONDS),
        };
        let bytes = serde_json::to_vec(&push).map_err(|e| e.to_string())?;
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err("the push is too long to be reviewed".into());
        }
        Ok(PendingPush { push, bytes })
    }
    pub fn push(&self) -> &Push {
        &self.push
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn into_push(self) -> Push {
        self.push
    }
}

/// A new policy for one host. The host makes it, from its own active policy, and it is what the approver signs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyChange {
    pub v: u32,
    pub id: String,
    pub host: String,
    /// Hash of the files that were active when it was made. If they change before the answer, it is worth nothing.
    pub replaces: String,
    /// Complete content of the two files.
    pub policy: String,
    pub requesters: String,
    /// What each requester gains and loses, as the host sees it.
    pub changes: serde_json::Value,
    /// Where this host shows the same, without the hub.
    pub view: String,
    pub created_at: u64,
    pub expires_at: u64,
}

impl PolicyChange {
    /// One hash for both files. The length keeps text from moving from one to the other.
    pub fn hash(policy: &str, requesters: &str) -> String {
        hex(&sha256(&[policy.len().to_string().as_bytes(), &[0], policy.as_bytes(), requesters.as_bytes()]))
    }
}

/// Like [`PendingRequest`]: not `Clone`, and consumed by its only answer.
#[derive(Debug)]
pub struct PendingPolicy {
    change: PolicyChange,
    bytes: Vec<u8>,
}

impl PendingPolicy {
    /// `active` and `new` are the policy and the requesters.
    pub fn new(
        host: &str,
        active: (&str, &str),
        new: (&str, &str),
        changes: &impl Serialize,
        view: &str,
        now: u64,
    ) -> Result<PendingPolicy, String> {
        if new.0.len().max(new.1.len()) > MAX_POLICY_BYTES {
            return Err("the policy is too long to be reviewed".into());
        }
        let change = PolicyChange {
            v: 1,
            id: random_id().ok_or("no randomness available")?,
            host: host.to_owned(),
            replaces: PolicyChange::hash(active.0, active.1),
            policy: new.0.to_owned(),
            requesters: new.1.to_owned(),
            changes: serde_json::to_value(changes).map_err(|e| e.to_string())?,
            view: view.to_owned(),
            created_at: now,
            expires_at: now.saturating_add(POLICY_SECONDS),
        };
        let bytes = serde_json::to_vec(&change).map_err(|e| e.to_string())?;
        if bytes.len() > MAX_FILE_BYTES {
            return Err("the policy is too long to be reviewed".into());
        }
        Ok(PendingPolicy { change, bytes })
    }
    pub fn change(&self) -> &PolicyChange {
        &self.change
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn into_change(self) -> PolicyChange {
        self.change
    }
}

/// What the approver of the access to a repository signs. The host makes it, with everything that has to be set up at GitHub.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    pub v: u32,
    pub id: String,
    pub host: String,
    pub requester: Requester,
    pub repo: Repo,
    /// Those that it may ask to push to.
    pub branches: Vec<String>,
    pub reason: String,
    /// The name and the public part of the key that reads.
    pub key_title: String,
    pub read_key: String,
    /// Address of the host's own page with the same, to compare. Empty if it has none.
    pub view: String,
    /// Hash of the policy that was active when it was made, and of the one that comes with the approval.
    pub replaces: String,
    pub policy_sha256: String,
    pub created_at: u64,
    pub expires_at: u64,
}

/// A short name for the two public keys of a host, in base64url, to compare on two terminals.
pub fn host_key_id(es256: &str, mldsa65: &str) -> String {
    b64(&sha256(&[b"nedry/v1/host-key", &[0], es256.as_bytes(), b"\n", mldsa65.as_bytes()]))
}

/// Both signatures of a host over the bytes of an order. Base64url.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSeal {
    pub es256: String,
    pub mldsa65: String,
}

/// What a host says about itself to the keeper, through the terminal of the owner and never through the hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostTrust {
    pub v: u32,
    pub host: String,
    /// The keys with which the host signs its orders. Base64url, as all the others.
    pub es256: String,
    pub mldsa65: String,
    /// The page where its approvers sign.
    pub origin: String,
    pub rp_id: String,
    pub approvers: Vec<TrustedKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    pub approver: String,
    pub credential_id: String,
    pub es256: String,
    pub mldsa65: String,
    /// It may also give access to repositories.
    pub policy: bool,
}

/// The biggest push, for the host, the hub and the keeper.
pub const MAX_PACK: u64 = 20 * 1024 * 1024;

/// What the hub tells a host about the keeper, before somebody is asked to approve something that cannot be done.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KeeperState {
    /// It has its GitHub App.
    pub app: bool,
    /// It knows the keys of the host that asks.
    pub host: bool,
    /// Where it may push for that host: `owner/name`.
    #[serde(default)]
    pub repos: Vec<String>,
    pub error: Option<String>,
}

/// What a host sends to the keeper once it was approved. The pack of a push goes after it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Order {
    pub kind: OrderKind,
    /// The exact bytes that were signed, in base64url.
    pub bytes: String,
    pub host: HostSeal,
    pub answer: Assertion,
}

/// A question of a host for the keeper, which only reads.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    pub v: u32,
    pub host: String,
    /// Only for the log of the keeper.
    pub requester: String,
    pub repo: Repo,
    pub what: Seen,
    pub created_at: u64,
}

/// The same with the signature of the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedQuestion {
    /// The exact bytes that were signed, in base64url.
    pub bytes: String,
    pub host: HostSeal,
}

/// The longest answer to a question, as JSON. It fits in one message for the requester, in base64.
pub const MAX_SEEN: usize = 640 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderKind {
    Push,
    Access,
    Pull,
}

/// What the host knows about the access before it asks.
pub struct AccessFacts {
    pub host: String,
    pub requester: Requester,
    pub repo: Repo,
    pub branches: Vec<String>,
    pub reason: String,
    pub key_title: String,
    pub read_key: String,
    pub view: String,
    /// Hashes from [`PolicyChange::hash`].
    pub replaces: String,
    pub policy_sha256: String,
    pub now: u64,
}

/// Like [`PendingRequest`]: not `Clone`, and consumed by its only answer.
#[derive(Debug)]
pub struct PendingAccess {
    access: Access,
    bytes: Vec<u8>,
}

impl PendingAccess {
    pub fn new(facts: AccessFacts) -> Result<PendingAccess, String> {
        if facts.reason.chars().count() > MAX_REASON_CHARS {
            return Err("the reason is too long".into());
        }
        let access = Access {
            v: 1,
            id: random_id().ok_or("no randomness available")?,
            host: facts.host,
            requester: facts.requester,
            repo: facts.repo,
            branches: facts.branches,
            reason: facts.reason,
            key_title: facts.key_title,
            read_key: facts.read_key,
            view: facts.view,
            replaces: facts.replaces,
            policy_sha256: facts.policy_sha256,
            created_at: facts.now,
            expires_at: facts.now.saturating_add(POLICY_SECONDS),
        };
        let bytes = serde_json::to_vec(&access).map_err(|e| e.to_string())?;
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err("the access is too long to be reviewed".into());
        }
        Ok(PendingAccess { access, bytes })
    }
    pub fn access(&self) -> &Access {
        &self.access
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn into_access(self) -> Access {
        self.access
    }
}

/// The approver's answer. All fields are base64url.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    pub credential_id: String,
    pub client_data: String,
    pub authenticator_data: String,
    pub es256: String,
    pub mldsa65: String,
}

/// The public keys of a new passkey, and both signatures over the name of the hub, which prove that it works.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewPasskey {
    pub es256: String,
    pub mldsa65: String,
    pub assertion: Assertion,
}

/// A host that asks a person to add it, or to add their passkey to it. The link on its terminal carries a secret that the
/// hub never gets, only this id made from it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pairing {
    pub id: String,
    pub host: String,
    /// The name that the passkey will have on that host.
    pub approver: String,
}

/// The answer of the phone, on its way to the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Paired {
    /// Name of the device that created the passkey. Only to tell them apart.
    #[serde(default)]
    pub device: String,
    /// Signed over [`Pairing::text`].
    pub passkey: NewPasskey,
    /// Made with the secret of the link: it proves to the host that these keys come from whoever saw its terminal.
    pub mac: String,
}

impl Pairing {
    pub fn id_of(secret: &[u8]) -> String {
        b64(&sha256(&[b"nedry/v1/pair-id", &[0], secret]))
    }

    /// The bytes that the passkey signs. `token` is the hash of the token of the host, or for the page that gives access,
    /// [`host_key_id`].
    pub fn text(&self, hub: &str, token: &str) -> String {
        [hub, &self.host, token, &self.approver, &self.id].join("\n")
    }
}

impl Paired {
    fn covered(passkey: &NewPasskey) -> String {
        [passkey.assertion.credential_id.as_str(), &passkey.es256, &passkey.mldsa65].join("\n")
    }
    pub fn mac_of(secret: &[u8], passkey: &NewPasskey) -> String {
        b64(hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, secret), Self::covered(passkey).as_bytes()).as_ref())
    }
    /// In constant time.
    pub fn is_from(&self, secret: &[u8]) -> bool {
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
        unb64(&self.mac).is_some_and(|mac| hmac::verify(&key, Self::covered(&self.passkey).as_bytes(), &mac).is_ok())
    }
}

/// Short text to compare on the phone and on the terminal. It covers both keys and the credential.
pub fn fingerprint(credential_id: &str, es256: &[u8], mldsa65: &[u8]) -> String {
    groups(&sha256(&[credential_id.as_bytes(), es256, mldsa65]))
}

/// Code of a new host, to compare on the host and on the hub. It covers its name and (the hash of) its token.
pub fn host_code(name: &str, token_hash: &str) -> String {
    groups(&sha256(&[b"nedry/v1/host\0", name.as_bytes(), b"\0", token_hash.as_bytes()]))
}

/// The first 80 bits, in five groups.
fn groups(hash: &[u8]) -> String {
    let all: Vec<char> = hex(hash).chars().take(20).collect();
    all.chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join(" ")
}

/// Names of Linux users, as `useradd` accepts them.
pub fn valid_user(word: &str) -> bool {
    let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "_-".contains(c);
    word.len() <= 32 && word.starts_with(|c: char| c.is_ascii_lowercase() || c == '_') && word.chars().all(ok)
}

/// Names of hosts, approvers and devices.
pub fn valid_name(word: &str) -> bool {
    let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    word.len() <= 40 && word.starts_with(|c: char| c.is_ascii_lowercase()) && word.chars().all(ok)
}

/// Somebody removes a passkey: from the hub, and from every host that trusts it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Removal {
    /// The passkey that goes.
    pub id: String,
    /// When it was created on the hub, so that an old signature is good for nothing there if it comes back.
    pub created_at: u64,
    /// The passkey that says so: the same one, or an older one.
    pub by: NewPasskey,
}

impl Removal {
    /// The bytes that the passkey signs.
    pub fn text(&self, hub: &str) -> String {
        [hub, &self.id, &self.created_at.to_string()].join("\n")
    }
}

/// Somebody accepts one more passkey on the hosts that trust theirs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endorsement {
    /// The new one, as it was created: with its own signatures, which prove that it works.
    pub passkey: NewPasskey,
    /// Name of the device that created it. Only to tell them apart.
    #[serde(default)]
    pub device: String,
    /// When it was signed, so that nobody can use it later to bring back a passkey that was removed.
    pub at: u64,
    /// The passkey that says so.
    pub by: NewPasskey,
}

impl Endorsement {
    /// The bytes that the passkey signs.
    pub fn text(&self, hub: &str) -> String {
        let new = &self.passkey;
        [hub, &new.assertion.credential_id, &new.es256, &new.mldsa65, &self.at.to_string()].join("\n")
    }
}

/// Somebody removes a host from the hub.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRemoval {
    pub host: String,
    pub at: u64,
    pub by: NewPasskey,
}

impl HostRemoval {
    /// The bytes that the passkey signs.
    pub fn text(&self, hub: &str) -> String {
        [hub, &self.host, &self.at.to_string()].join("\n")
    }
}

/// What the hub sends to a host through its stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case", deny_unknown_fields)]
pub enum HubMessage {
    Assertion {
        id: String,
        assertion: Assertion,
    },
    Denied {
        id: String,
    },
    Forget {
        removal: Box<Removal>,
    },
    Trust {
        endorsement: Box<Endorsement>,
    },
    /// Somebody wants another policy for this host. It is only a proposal: the host makes its own request from it.
    Propose {
        id: String,
        policy: String,
        requesters: String,
    },
    /// Somebody asks for something here from another host. The host fetches it, because a line of the stream is short.
    Ask {
        id: String,
    },
    /// Nobody waits for that one any more.
    HangUp {
        id: String,
    },
}

/// A requester of the host that sends it asks for something on another host.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FarAsk {
    /// Random, made by the host that asks.
    pub id: String,
    pub on: String,
    pub who: String,
    pub ask: Ask,
}

/// The same, as the other host gets it: the hub says where it comes from.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FarAsked {
    pub from: String,
    pub who: String,
    pub ask: Ask,
}

/// What happens with it, on its way back. Sent again if the hub lost it, so `first` says where these go.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FarEvents {
    pub from: String,
    pub first: usize,
    pub events: Vec<CliEvent>,
}

/// The policy of a host, as it tells the hub: only to show it and to start the next one from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivePolicy {
    /// It takes new ones from the phone.
    pub signed: bool,
    pub policy: String,
    pub requesters: String,
    /// For a while already, it is not the one of the folder where its files come from. Only for a hub that knows it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub differs: bool,
    /// The one of that folder, if it is a valid policy. Anything else that is there stays on the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<FolderPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FolderPolicy {
    pub policy: String,
    pub requesters: String,
}

/// Why a host did not make a request from a proposal.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRefused {
    pub id: String,
    pub why: String,
}

/// What the daemon sends to the CLI, one JSON object per line.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum CliEvent {
    Pending {
        id: String,
        code: String,
        url: String,
    },
    /// How a notification channel went.
    Notified {
        channel: String,
        ok: bool,
    },
    /// The host waits for the pack of a push.
    Ready,
    /// It was approved, and from now on it runs.
    Started,
    Output {
        err: bool,
        data: String,
    },
    Done {
        exit: i32,
    },
    Refused {
        exit: i32,
        why: String,
    },
    Report {
        report: Box<Report>,
    },
}

/// Asks how things are. Nothing runs and nobody is told.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskReport {
    pub report: bool,
    /// Also the hosts of the hub. Only for whoever may ask for updates, and for root.
    #[serde(default)]
    pub hosts: bool,
}

/// How a host is, for `nedry status` and `nedry whoami`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub host: String,
    /// Of the service that is running, which may not be the program on the disk.
    pub version: String,
    pub hub: HubReport,
    /// Why everything is refused, or everything of this requester.
    pub locked: Option<String>,
    /// Why the rules cannot be read. Until then everything is refused.
    pub policy_error: Option<String>,
    /// The policy is not the one of `policy_folder`, or it cannot be compared. Everything still works.
    #[serde(default)]
    pub policy_note: Option<String>,
    /// The ones of whoever asks. Root sees all.
    pub waiting: Vec<WaitingReport>,
    /// Commands for other hosts that run, or whose end the hub does not have yet. A restart now would lose it. Only root sees it.
    #[serde(default)]
    pub undelivered: usize,
    /// Nobody, if root asks.
    pub requester: Option<Requester>,
    /// What the policy gives to that requester.
    pub can: Vec<Permission>,
    /// The module of GitHub is on in this host.
    #[serde(default)]
    pub github: bool,
    /// Only if it was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosts: Option<Vec<HostReport>>,
}

/// A host, as its hub sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostReport {
    pub name: String,
    pub connected: bool,
    /// Its version, if it has called since the hub started.
    pub version: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HubReport {
    pub connected: bool,
    /// Empty if it did not say it, as Nedry 0.2.0 and older do.
    pub version: String,
    pub protocol: u32,
    /// Why this host and that hub do not understand each other.
    pub mismatch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaitingReport {
    /// Nobody, if it is a new policy.
    pub requester: Option<String>,
    pub code: String,
    pub expires_at: u64,
}

/// One rule, as its requester sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permission {
    pub rule: String,
    /// `any` (a command), `updates` (of Nedry), `git-read` or `git-push`, as in the policy.
    pub can: String,
    pub run_as: Vec<String>,
    /// A host of before 0.7.0 does not say it.
    #[serde(default)]
    pub repos: Vec<Repo>,
    /// Only for `git-push`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub branches: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    pub approvers: Vec<String>,
    /// If a request of this rule waits longer than the usual minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_hours: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventKind {
    Pending,
    Running,
    Done,
    Failed,
    Denied,
    Expired,
    /// An approval arrived and did not verify. Nothing ran.
    Rejected,
    Test,
}

/// What `nedryd` tells `nedry-notify`. It has no field for the command, its output, the reason or the requester, so no
/// channel can leak them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub v: u32,
    pub kind: EventKind,
    pub id: String,
    pub host: String,
    pub code: String,
    pub expires_at: u64,
    pub approve_url: String,
    /// Only through this channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub only: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyReply {
    pub channel: String,
    pub ok: bool,
    pub why: Option<String>,
}

pub const EXIT_DENIED: i32 = 120;
pub const EXIT_EXPIRED: i32 = 121;
pub const EXIT_REFUSED: i32 = 122;
pub const EXIT_UNAVAILABLE: i32 = 123;

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(argv: &[&str]) -> Ask {
        Ask { steps: vec![Step { argv: argv.iter().map(|s| s.to_string()).collect(), cwd: "/".into() }], ..Ask::default() }
    }
    fn file(name: &str, bytes: &[u8]) -> AskFile {
        AskFile { name: name.into(), content: b64(bytes) }
    }

    #[test]
    fn programs_resolve_to_absolute_paths() {
        let checked = check(ask(&["ls", "-l"])).unwrap();
        assert!(checked.steps[0].argv[0].ends_with("bin/ls"));
        assert!(check(ask(&["no-such-program"])).is_err());
        assert!(check(ask(&["/etc/passwd"])).is_err(), "not executable");
    }

    #[test]
    fn limits_refuse() {
        assert!(check(Ask::default()).is_err());
        assert!(check(ask(&[])).is_err());
        assert!(check(ask(&["ls", &"x".repeat(MAX_ARGV_BYTES)])).is_err());
        assert!(check(ask(&["ls", "a\0b"])).is_err());
        let mut many = ask(&["ls"]);
        many.steps = vec![many.steps[0].clone(); MAX_STEPS + 1];
        assert!(check(many).is_err());
        let mut long = ask(&["ls"]);
        long.reason = "x".repeat(MAX_REASON_CHARS + 1);
        assert!(check(long).is_err());
        let mut cwd = ask(&["ls"]);
        cwd.steps[0].cwd = "/tmp/../root".into();
        assert!(check(cwd).is_err());
        let mut env = ask(&["ls"]);
        env.env.insert("LD_PRELOAD".into(), "/tmp/x.so".into());
        assert!(check(env).unwrap_err().contains("LD_PRELOAD"));
    }

    #[test]
    fn file_names_cannot_leave_the_job_directory() {
        for bad in ["", "..", "../x", "a/b", ".hidden", "a b"] {
            let mut a = ask(&["ls"]);
            a.files = vec![file(bad, b"x")];
            assert!(check(a).is_err(), "{bad:?}");
        }
        let mut twice = ask(&["ls"]);
        twice.files = vec![file("a", b"1"), file("a", b"2")];
        assert!(check(twice).is_err());
        let mut big = ask(&["ls"]);
        big.files = vec![file("a", &vec![0; MAX_FILE_BYTES + 1])];
        assert!(check(big).is_err());
    }

    #[test]
    fn unknown_fields_are_refused() {
        assert!(serde_json::from_str::<Ask>(r#"{"steps":[],"uid":0}"#).is_err());
    }

    #[test]
    fn a_repository_reads_back_what_it_writes() {
        assert_eq!("github:A/Web".parse::<Repo>().unwrap().to_string().parse::<Repo>().unwrap().to_string(), "github:a/web");
        for bad in ["github:a/web.git", "github:a/web.GIT", "github:a/web.Git"] {
            assert!(bad.parse::<Repo>().is_err(), "{bad}");
        }
    }

    #[test]
    fn a_permission_of_an_older_host_is_read() {
        let old = r#"{"rule":"bot-any","can":"any","run_as":["root"],"approvers":["admin"]}"#;
        assert!(serde_json::from_str::<Permission>(old).unwrap().repos.is_empty());
    }
}
