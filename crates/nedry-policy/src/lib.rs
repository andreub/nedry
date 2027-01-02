//! Who may ask for what. Anything this version does not understand makes the whole file invalid.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use nedry_core::{
    Ask, Branch, MAX_REQUEST_SECONDS, Permission, REQUEST_SECONDS, Repo, Requester, Step, label, unb64, update_of, valid_name,
    valid_user,
};
use serde::{Deserialize, Deserializer};

mod diff;
mod grant;
pub use diff::{Change, What, account_changes, changes};
pub use grant::{own_branches, with_access};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    version: u32,
    /// The requesters, instead of `requesters.yaml`. Absent when the key is absent; `requesters:` with nothing after it is
    /// present, not absent.
    #[serde(default, deserialize_with = "section")]
    requesters: Option<BTreeMap<String, RequesterEntry>>,
    rules: Vec<Rule>,
}

fn section<'de, D: Deserializer<'de>>(de: D) -> Result<Option<BTreeMap<String, RequesterEntry>>, D::Error> {
    BTreeMap::deserialize(de).map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    id: String,
    who: String,
    /// Only asked from that other host. Without it, only from this one.
    #[serde(default)]
    from: Option<String>,
    /// If the other host gets what the command prints, through the hub.
    #[serde(default)]
    return_output: Option<bool>,
    can: Can,
    /// How many hours its requests wait for an answer, instead of the usual minutes.
    #[serde(default)]
    wait_hours: Option<u64>,
    /// Names of users. Only for commands.
    #[serde(default)]
    run_as: Vec<String>,
    /// Only for `git-read` and `git-push`, each one with its whole name.
    #[serde(default)]
    repos: Vec<Repo>,
    /// Only for `git-push`.
    #[serde(default)]
    branches: Vec<Branches>,
    /// Only for `git-push`: names of new tags. Nobody moves or deletes one through Nedry.
    #[serde(default)]
    tags: Vec<Branches>,
    approval: Approval,
    #[serde(default)]
    approvers: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Can {
    /// Any command.
    Any,
    GitRead,
    GitPush,
    /// Only to change the version of Nedry, on a host or on the hub.
    Updates,
}

/// What somebody asks for, as the rules tell it apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wish {
    Command,
    Update,
}

impl Wish {
    /// Of a request whose programs are resolved: before that, a name without a path is not known to be an update.
    pub fn of(steps: &[Step], files: usize, env: &BTreeMap<String, String>) -> Self {
        if update_of(steps, files, env).is_some() { Wish::Update } else { Wish::Command }
    }
}

impl Can {
    fn name(self) -> &'static str {
        match self {
            Can::Any => "any",
            Can::Updates => "updates",
            Can::GitRead => "git-read",
            Can::GitPush => "git-push",
        }
    }
}

/// One branch or tag, or all that start in the same way: `bot/*`. Nothing else is a pattern.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
struct Branches {
    text: String,
    start: String,
    all: bool,
}

impl TryFrom<String> for Branches {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        let (start, all) = text.strip_suffix('*').map_or((text.as_str(), false), |start| (start, true));
        // With any letter in place of the `*` it has to be a branch.
        let example = if all { format!("{start}x") } else { start.to_owned() };
        if !Branch::try_from(example).is_ok_and(|b| b.tag().is_none()) {
            return Err(format!("not a name, or a start followed by *: {text:?}"));
        }
        Ok(Branches { start: start.to_owned(), all, text })
    }
}

impl Branches {
    fn has(&self, branch: &str) -> bool {
        if self.all { branch.starts_with(&self.start) } else { branch == self.start }
    }

    /// Whether some branch could be in both.
    fn meets(&self, other: &Branches) -> bool {
        self.has(&other.start) || other.has(&self.start)
    }
}

/// `auto` does not exist here, so a file that uses it is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Approval {
    Required,
    /// Only for reads.
    Never,
}

/// A read that the policy allows. Only `Policy::read` makes one.
#[derive(Debug, PartialEq, Eq)]
pub struct AllowedRead {
    repo: Repo,
    rule: String,
}

impl AllowedRead {
    pub fn repo(&self) -> &Repo {
        &self.repo
    }
    pub fn rule(&self) -> &str {
        &self.rule
    }
}

/// A push that the policy allows to ask for: the rule, and who may approve it.
#[derive(Debug, PartialEq, Eq)]
pub struct PushRule {
    pub rule: String,
    pub approvers: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Refused,
    /// The only way to run in this version.
    Required {
        rule: String,
        approvers: Vec<String>,
        /// Always true for a requester of this host.
        return_output: bool,
        /// How long it waits for an answer, in seconds.
        seconds: u64,
    },
}

impl Rule {
    fn label(&self) -> String {
        label(&self.who, self.from.as_deref())
    }

    fn covers(&self, wish: Wish) -> bool {
        match self.can {
            Can::Any => true,
            Can::Updates => wish == Wish::Update,
            // Neither is a command.
            Can::GitRead | Can::GitPush => false,
        }
    }

    fn seconds(&self) -> u64 {
        self.wait_hours.map_or(REQUEST_SECONDS, |h| h.saturating_mul(3600))
    }
}

impl Policy {
    /// Some rule needs the module of GitHub.
    pub fn uses_github(&self) -> bool {
        self.rules.iter().any(|r| matches!(r.can, Can::GitRead | Can::GitPush))
    }

    /// Every approver that some rule names.
    pub fn approvers(&self) -> std::collections::BTreeSet<&str> {
        self.rules.iter().flat_map(|r| r.approvers.iter().map(String::as_str)).collect()
    }

    pub fn parse(text: &str) -> Result<Policy, String> {
        let policy: Policy = serde_saphyr::from_str(text).map_err(|e| e.to_string())?;
        if policy.version != 1 {
            return Err("unknown policy version".into());
        }
        let mut ids = BTreeSet::new();
        for rule in &policy.rules {
            if rule.id.is_empty() || !ids.insert(&rule.id) {
                return Err(format!("rule id missing or repeated: {:?}", rule.id));
            }
            match (rule.can, rule.approval) {
                (Can::Any | Can::Updates, Approval::Required) => {
                    if rule.approvers.is_empty() || rule.run_as.is_empty() {
                        return Err(format!("rule {}: approvers and run_as cannot be empty", rule.id));
                    }
                    if !rule.repos.is_empty() {
                        return Err(format!("rule {}: repos is only for git-read and git-push", rule.id));
                    }
                }
                (Can::Any | Can::Updates, Approval::Never) => {
                    return Err(format!("rule {}: a command always needs approval: required", rule.id));
                }
                (Can::GitRead, Approval::Never) => {
                    if rule.repos.is_empty() || !rule.approvers.is_empty() || !rule.run_as.is_empty() {
                        return Err(format!("rule {}: git-read needs repos, and has no approvers and no run_as", rule.id));
                    }
                }
                (Can::GitRead, Approval::Required) => {
                    return Err(format!("rule {}: git-read only works with approval: never", rule.id));
                }
                (Can::GitPush, Approval::Required) => {
                    if rule.repos.is_empty()
                        || (rule.branches.is_empty() && rule.tags.is_empty())
                        || rule.approvers.is_empty()
                        || !rule.run_as.is_empty()
                    {
                        return Err(format!(
                            "rule {}: git-push needs repos, branches or tags, and approvers, and has no run_as",
                            rule.id
                        ));
                    }
                }
                (Can::GitPush, Approval::Never) => {
                    return Err(format!("rule {}: a push always needs approval: required", rule.id));
                }
            }
            if rule.can != Can::GitPush && !(rule.branches.is_empty() && rule.tags.is_empty()) {
                return Err(format!("rule {}: branches and tags are only for git-push", rule.id));
            }
            if matches!(rule.can, Can::GitRead | Can::GitPush) && (rule.from.is_some() || rule.wait_hours.is_some()) {
                return Err(format!(
                    "rule {}: {} is only for requesters of this host, without from and without wait_hours",
                    rule.id,
                    rule.can.name()
                ));
            }
            if rule.who.contains('@') {
                return Err(format!("rule {}: write the host in `from`, not in `who`", rule.id));
            }
            if rule.from.as_ref().is_some_and(|host| !valid_name(host)) {
                return Err(format!("rule {}: from is not the name of a host", rule.id));
            }
            if rule.wait_hours.is_some_and(|h| h == 0 || h > MAX_REQUEST_SECONDS / 3600) {
                return Err(format!("rule {}: wait_hours goes from 1 to 24", rule.id));
            }
            if rule.can == Can::Updates && rule.run_as != ["root"] {
                return Err(format!("rule {}: an update runs as root: run_as: [root]", rule.id));
            }
            if rule.from.is_none() && rule.return_output.is_some() {
                return Err(format!("rule {}: return_output is only for a rule with from", rule.id));
            }
            if let Some(user) = rule.run_as.iter().find(|u| !valid_user(u)) {
                return Err(format!("rule {}: run_as has a user name that is not valid: {user:?}", rule.id));
            }
        }
        policy.check_pushes()?;
        Ok(policy)
    }

    /// Each branch has one rule at most, so the order of the rules never decides who approves a push. And nobody pushes to what
    /// it cannot read: Nedry looks at the repository, with the key that only reads, before it asks.
    fn check_pushes(&self) -> Result<(), String> {
        // Each one is compared with the others, and shown one by one when a policy changes.
        let size = |r: &Rule| {
            let names = r.branches.len().saturating_add(r.tags.len());
            r.repos.len().saturating_mul(names).saturating_mul(r.approvers.len())
        };
        let all = self.rules.iter().filter(|r| r.can == Can::GitPush).map(size).fold(0, usize::saturating_add);
        if all > MAX_PUSHES {
            return Err(format!(
                "the git-push rules allow {all} combinations of repository, branch and approver: at most {MAX_PUSHES}"
            ));
        }
        let mut seen: Vec<(&str, &Repo, bool, &Branches)> = Vec::new();
        for rule in self.rules.iter().filter(|r| r.can == Can::GitPush) {
            for repo in &rule.repos {
                if self.read(&rule.who, repo).is_none() {
                    return Err(format!("rule {}: {} needs a git-read rule for {repo} too", rule.id, rule.who));
                }
                let all = rule.branches.iter().map(|b| (false, b)).chain(rule.tags.iter().map(|b| (true, b)));
                for (tag, branches) in all {
                    let same = |(w, r, t, b): &&(&str, &Repo, bool, &Branches)| {
                        *w == rule.who && *r == repo && *t == tag && b.meets(branches)
                    };
                    if let Some((.., other)) = seen.iter().find(same) {
                        let (a, b) = (&other.text, &branches.text);
                        return Err(format!(
                            "rule {}: {b:?} and {a:?} have {} in common in {repo}",
                            rule.id,
                            if tag { "tags" } else { "branches" }
                        ));
                    }
                    seen.push((&rule.who, repo, tag, branches));
                }
            }
        }
        Ok(())
    }

    /// Whether that requester may ask to push to some branch of that repository.
    pub fn pushes_to(&self, requester: &str, repo: &Repo) -> bool {
        self.rules.iter().any(|r| r.can == Can::GitPush && r.from.is_none() && r.who == requester && r.repos.contains(repo))
    }

    /// What it may ask to push to in that repository, as the rules say it: branches, and tags with `refs/tags/`.
    pub fn push_targets(&self, requester: &str, repo: &Repo) -> Vec<String> {
        let mine = |r: &&Rule| r.can == Can::GitPush && r.from.is_none() && r.who == requester && r.repos.contains(repo);
        self.rules
            .iter()
            .filter(mine)
            .flat_map(|r| {
                let tags = r.tags.iter().map(|t| format!("refs/tags/{}", t.text));
                r.branches.iter().map(|b| b.text.clone()).chain(tags)
            })
            .collect()
    }

    /// Whether that requester may ask to push to that branch.
    pub fn push(&self, requester: &str, repo: &Repo, branch: &Branch) -> Option<PushRule> {
        let rule = self.rules.iter().find(|r| {
            r.can == Can::GitPush
                && r.from.is_none()
                && r.who == requester
                && r.repos.contains(repo)
                && match branch.tag() {
                    Some(tag) => r.tags.iter().any(|t| t.has(tag)),
                    None => r.branches.iter().any(|b| b.has(branch.as_str())),
                }
        })?;
        Some(PushRule { rule: rule.id.clone(), approvers: rule.approvers.clone() })
    }

    /// The first rule that lets that requester ask to push something to that repository. With it, it may ask to write on its pull
    /// requests too, and the same people approve that.
    pub fn pull_rule(&self, requester: &str, repo: &Repo) -> Option<PushRule> {
        let mine = |r: &&Rule| r.can == Can::GitPush && r.from.is_none() && r.who == requester && r.repos.contains(repo);
        let rule = self.rules.iter().find(mine)?;
        Some(PushRule { rule: rule.id.clone(), approvers: rule.approvers.clone() })
    }

    /// Every rule of this host that lets somebody push to that repository: branches, tags and approvers.
    pub fn push_rules(&self, repo: &Repo) -> impl Iterator<Item = (Vec<&str>, Vec<&str>, &[String])> {
        fn texts(list: &[Branches]) -> Vec<&str> {
            list.iter().map(|b| b.text.as_str()).collect()
        }
        let mine = self.rules.iter().filter(move |r| r.can == Can::GitPush && r.repos.contains(repo));
        mine.map(|r| (texts(&r.branches), texts(&r.tags), r.approvers.as_slice()))
    }

    /// Whether some rule is for `bot@host-a`, or for `bot`, here or on any other host.
    pub fn names(&self, label: &str) -> bool {
        self.rules.iter().any(|r| r.label() == label || r.who == label)
    }

    /// The first rule for that requester, that user and what it asks for decides. No rule, no permission.
    pub fn decide(&self, who: &Requester, run_as: &str, wish: Wish) -> Decision {
        let mine = |r: &&Rule| r.who == who.name && r.from == who.from && r.run_as.iter().any(|u| u == run_as);
        match self.rules.iter().filter(mine).find(|r| r.covers(wish)) {
            Some(rule) => Decision::Required {
                rule: rule.id.clone(),
                approvers: rule.approvers.clone(),
                return_output: rule.return_output.unwrap_or(true),
                seconds: rule.seconds(),
            },
            None => Decision::Refused,
        }
    }

    /// Whether that requester of this host may ask for updates of Nedry here, or was given only that.
    pub fn may_update(&self, requester: &str) -> bool {
        self.rules.iter().any(|r| r.who == requester && r.from.is_none() && r.can == Can::Updates)
    }

    /// What each rule gives that requester of this host, for `nedry whoami`. As in `decide`, only the first rule for a user counts.
    pub fn permissions(&self, requester: &str) -> Vec<Permission> {
        let mut seen = BTreeSet::new();
        let mut found = Vec::new();
        for r in self.rules.iter().filter(|r| r.who == requester && r.from.is_none()) {
            let run_as: Vec<_> = r
                .run_as
                .iter()
                // One for any command leaves nothing for the ones after it.
                .filter(|u| !seen.contains(&(u.as_str(), Can::Any)) && seen.insert((u.as_str(), r.can)))
                .cloned()
                .collect();
            if !run_as.is_empty() || !r.repos.is_empty() {
                found.push(Permission {
                    rule: r.id.clone(),
                    can: r.can.name().into(),
                    run_as,
                    repos: r.repos.clone(),
                    branches: r.branches.iter().map(|b| b.text.clone()).collect(),
                    tags: r.tags.iter().map(|b| b.text.clone()).collect(),
                    approvers: r.approvers.clone(),
                    wait_hours: r.wait_hours,
                });
            }
        }
        found
    }

    /// Whether that requester may read that repository without asking.
    pub fn read(&self, requester: &str, repo: &Repo) -> Option<AllowedRead> {
        let rule = self
            .rules
            .iter()
            .find(|r| r.can == Can::GitRead && r.from.is_none() && r.who == requester && r.repos.contains(repo))?;
        Some(AllowedRead { repo: repo.clone(), rule: rule.id.clone() })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequesterEntry {
    user: String,
}

/// Name of each requester and its uid. `passwd` is the content of `/etc/passwd`.
pub fn parse_requesters(text: &str, passwd: &str) -> Result<BTreeMap<String, u32>, String> {
    let entries: BTreeMap<String, RequesterEntry> = serde_saphyr::from_str(text).map_err(|e| e.to_string())?;
    check_requesters(entries, passwd)
}

/// The same checks for `requesters.yaml` and for the section of `policy.yaml`.
fn check_requesters(entries: BTreeMap<String, RequesterEntry>, passwd: &str) -> Result<BTreeMap<String, u32>, String> {
    let mut found = BTreeMap::new();
    let mut uids = BTreeSet::new();
    for (name, entry) in entries {
        // It is part of the path of a socket, which cannot be longer than 107 bytes.
        if name.len() > 32 {
            return Err(format!("requester name longer than 32 letters: {name:?}"));
        }
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
            return Err(format!("requester name not allowed: {name:?}"));
        }
        let uid = entry.user.parse().ok().or_else(|| uid_of(&entry.user, passwd));
        let uid = uid.ok_or_else(|| format!("{name}: user not found"))?;
        if uid == 0 {
            return Err(format!("{name}: root cannot be a requester"));
        }
        if !uids.insert(uid) {
            return Err(format!("{name}: another requester already has this user"));
        }
        found.insert(name, uid);
    }
    Ok(found)
}

/// Whether `policy.yaml` has the `requesters:` section.
pub fn has_section(policy: &str) -> Result<bool, String> {
    Ok(Policy::parse(policy).map_err(|e| format!("policy.yaml: {e}"))?.requesters.is_some())
}

/// Who may ask, from the two texts of a host. Without the section of `policy.yaml`, it is `requesters.yaml`; `requesters` is
/// empty when that file does not exist. `passwd` is the content of `/etc/passwd`.
pub fn requesters_of(policy: &str, requesters: &str, passwd: &str) -> Result<BTreeMap<String, u32>, String> {
    let parsed = Policy::parse(policy).map_err(|e| format!("policy.yaml: {e}"))?;
    if !requesters.is_empty() && requesters.trim().is_empty() {
        return Err("requesters.yaml has only spaces: delete it, or write the requesters in policy.yaml".into());
    }
    match (parsed.requesters, requesters.is_empty()) {
        (Some(_), false) => {
            Err("policy.yaml has a requesters section, and there is a requesters.yaml too: leave only one".into())
        }
        (Some(section), true) => check_requesters(section, passwd).map_err(|e| format!("policy.yaml: requesters: {e}")),
        (None, false) => parse_requesters(requesters, passwd).map_err(|e| format!("requesters.yaml: {e}")),
        (None, true) => Err("nobody may ask: policy.yaml has no requesters section, and there is no requesters.yaml. \
             If only other hosts ask here, write `requesters: {}`"
            .into()),
    }
}

/// A user of this host that can run commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
}

/// Looks it up by name, never by number: the approver must see the name that the policy has.
pub fn account(name: &str, passwd: &str) -> Result<Account, String> {
    let line = passwd.lines().find(|l| l.split(':').next() == Some(name)).ok_or(format!("there is no user called {name}"))?;
    let fields: Vec<&str> = line.split(':').collect();
    let [_, _, uid, gid, _, home, ..] = fields.as_slice() else { return Err(format!("{name}: line of passwd not understood")) };
    let number = |text: &str| text.parse::<u32>().map_err(|_| format!("{name}: line of passwd not understood"));
    let found = Account { name: name.into(), uid: number(uid)?, gid: number(gid)?, home: home.to_string() };
    if found.uid == 0 && name != "root" {
        return Err(format!("{name} is root with another name"));
    }
    Ok(found)
}

/// Whether that user can work in the folder. Without it, an approval would be wasted on a command that cannot start.
/// It looks at owner, group and mode, not at ACLs. `groups` is the content of `/etc/group`.
pub fn can_enter(who: &Account, groups: &str, dir: &str) -> Result<(), String> {
    let real = Path::new(dir).canonicalize().map_err(|_| format!("there is no folder {dir}"))?;
    if !real.is_dir() {
        return Err(format!("{dir} is not a folder"));
    }
    let mut mine = BTreeSet::from([who.gid]);
    for line in groups.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if let [_, _, gid, members, ..] = fields.as_slice()
            && members.split(',').any(|m| m == who.name)
        {
            mine.extend(gid.parse::<u32>().ok());
        }
    }
    let open = |p: &Path| {
        std::fs::metadata(p).is_ok_and(|m| {
            let bit = if m.uid() == who.uid {
                0o100
            } else if mine.contains(&m.gid()) {
                0o010
            } else {
                0o001
            };
            m.mode() & bit != 0
        })
    };
    match who.uid == 0 || real.ancestors().all(open) {
        true => Ok(()),
        false => Err(format!("{} cannot enter {dir}: choose another folder with --dir", who.name)),
    }
}

fn uid_of(user: &str, passwd: &str) -> Option<u32> {
    let mut fields = passwd.lines().map(|l| l.split(':')).find_map(|mut f| (f.next() == Some(user)).then_some(f))?;
    fields.nth(1)?.parse().ok()
}

fn base_name(program: &str) -> &str {
    program.rsplit('/').next().unwrap_or(program)
}

const SHELLS: [&str; 6] = ["sh", "bash", "dash", "zsh", "ksh", "fish"];
const INTERACTIVE: [&str; 11] = ["su", "sudo", "visudo", "vipw", "vi", "vim", "nano", "emacs", "ed", "screen", "tmux"];

/// Programs that would leave root open with no further control. It prevents mistakes; it is not a barrier.
pub fn refused_program(step: &Step) -> Option<String> {
    let name = base_name(step.argv.first()?);
    let shell_without_script = SHELLS.contains(&name) && !step.argv.iter().skip(1).any(|a| !a.starts_with('-'));
    (INTERACTIVE.contains(&name) || shell_without_script).then(|| format!("{name} would open an uncontrolled root session"))
}

/// Programs that obey a file of the folder where they run, without naming it.
const READS_FOLDER: [&str; 35] = [
    "make",
    "gmake",
    "ninja",
    "cmake",
    "just",
    "task",
    "rake",
    "bundle",
    "composer",
    "gradle",
    "gradlew",
    "mvn",
    "cargo",
    "go",
    "npm",
    "npx",
    "yarn",
    "pnpm",
    "bun",
    "pip",
    "pip3",
    "uv",
    "tox",
    "pytest",
    "git",
    "docker-compose",
    "terraform",
    "tofu",
    "ansible",
    "ansible-playbook",
    "vagrant",
    "helmfile",
    "kustomize",
    "direnv",
    "mise",
];

/// The parts of a command or a script that can be a name or a path.
fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || "._/-+".contains(c))).filter(|w| !w.is_empty())
}

/// Whether what runs depends on what is in its folder: one of those programs, also inside a script or behind `env` or
/// `sh -c`, a script that is not attached, or a path that starts there. A wrong yes is one more warning; a wrong no still
/// leaves the folder in the details.
fn reads_folder(text: &str) -> bool {
    // A line that goes on in the next one is one line.
    text.replace("\\\n", " ").lines().any(|line| {
        let (mut docker, mut python, mut shell) = (false, false, false);
        words(line).any(|word| {
            let name = base_name(word);
            let short = word.strip_prefix('-').filter(|w| !w.starts_with('-'));
            let found = READS_FOLDER.contains(&name)
                || docker && ["compose", "build", "buildx"].contains(&word)
                || word.starts_with("./")
                || word.starts_with("../")
                // A module, or code that can import one.
                || python && short.is_some_and(|w| w.contains(['m', 'c']))
                || (python || shell) && !word.starts_with(['-', '/']);
            docker |= ["docker", "podman", "nerdctl"].contains(&name);
            // `sh -c` has no script, and an absolute path is looked at as any other argument.
            shell = SHELLS.contains(&name) || ["source", "."].contains(&word) || shell && short.is_some_and(|w| !w.contains('c'));
            python = name.starts_with("python") || python && word.starts_with('-');
            found
        })
    })
}

/// More words than these are not looked at one by one: the folder counts as read.
const MAX_WORDS: usize = 5000;
/// Combinations in the `git-push` rules of a policy.
const MAX_PUSHES: usize = 2000;

/// Warnings for the approver. They can be evaded: no flag never means "safe".
/// `uid` is the account of the requester, if it has one here.
pub fn flags(ask: &Ask, uid: Option<u32>) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let names: BTreeSet<String> = ask.files.iter().map(|f| format!("{{{}}}", f.name)).collect();
    let scripts: String = ask
        .files
        .iter()
        .filter_map(|f| unb64(&f.content))
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .collect::<Vec<_>>()
        .join("\n");
    let in_scripts: BTreeSet<&str> = words(&scripts).collect();
    for step in &ask.steps {
        let line = step.argv.join(" ");
        let program = step.argv.first().map_or("", |p| base_name(p));
        let mut add = |flag: &str, when: bool| {
            if when {
                found.insert(flag.to_owned());
            }
        };
        add("inline-shell", SHELLS.contains(&program) && step.argv.iter().any(|a| a.starts_with('-') && a.contains('c')));
        add("network-exec", (line.contains("curl") || line.contains("wget")) && line.contains('|'));
        add("package-install", ["apt", "apt-get", "dpkg", "npm", "pip", "pip3"].contains(&program) && line.contains("install"));
        add(
            "docker-privileged",
            program == "docker" && (line.contains("--privileged") || line.contains("docker.sock") || line.contains("-v /:")),
        );
        let guarded = ["nedry", "sudoers", "pam.d", "authorized_keys", "/etc/ssh", "/etc/passwd", "/etc/shadow", "nftables"];
        let user_tools = ["useradd", "usermod", "userdel", "passwd", "chpasswd", "gpasswd"];
        add("guardrail", user_tools.contains(&program) || guarded.iter().any(|g| line.contains(g)));
        // Every command has a folder, and most of them read nothing there. In red each time, it would teach to ignore the red.
        let folder = writable_by(Path::new(&step.cwd), uid);
        // Without the attached files, which are copies.
        let own = step.argv.iter().filter(|a| !names.contains(*a)).map(String::as_str).collect::<Vec<_>>().join(" ");
        let named: BTreeSet<&str> = words(&own).chain(in_scripts.iter().copied()).collect();
        let matters = folder && (named.len() > MAX_WORDS || reads_folder(&own) || reads_folder(&scripts));
        add("mutable-folder", folder && !matters);
        let args = step.argv.iter().filter(|a| !names.contains(*a)).map(String::as_str);
        // Also the ones inside `sh -c` and in the scripts.
        let paths = args.chain(named.into_iter().take(MAX_WORDS)).chain(matters.then_some(step.cwd.as_str()));
        let open: BTreeSet<_> = paths
            .map(|p| Path::new(&step.cwd).join(p))
            .filter(|p| writable_by(p, uid))
            .map(|p| p.display().to_string())
            .collect();
        add("mutable-input", !open.is_empty());
        // Which ones, because a warning that never says it ends up ignored.
        for path in open.iter().filter(|p| p.len() <= 300).take(5) {
            add(&format!("mutable-input:{path}"), true);
        }
    }
    found
}

/// True if the path, or a directory above it, belongs to that user or can be written by anyone.
fn writable_by(path: &Path, uid: Option<u32>) -> bool {
    path.exists()
        && path.ancestors().any(|p| {
            std::fs::metadata(p).is_ok_and(|m| {
                let sticky_dir = m.is_dir() && m.mode() & 0o1000 != 0;
                uid == Some(m.uid()) || (m.mode() & 0o002 != 0 && !sticky_dir && !m.file_type().is_symlink())
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "version: 1\nrules:\n  - id: bot-any\n    who: bot\n    can: any\n    run_as: [root]\n    approval: required\n    approvers: [admin]\n";

    fn step(argv: &[&str]) -> Step {
        Step { argv: argv.iter().map(|s| s.to_string()).collect(), cwd: "/".into() }
    }

    fn me(name: &str) -> Requester {
        Requester::local(1002, name.into())
    }

    /// A rule for here says nothing of who asks from another host, and the other way round.
    #[test]
    fn who_asks_from_another_host_needs_its_own_rule() {
        let far = |name: &str, host: &str| Requester { uid: None, name: name.into(), from: Some(host.into()) };
        let text = GOOD.replace("who: bot", "who: bot\n    from: host-b\n    return_output: false");
        let policy = Policy::parse(&text).unwrap();
        let expected = Decision::Required {
            rule: "bot-any".into(),
            approvers: vec!["admin".into()],
            return_output: false,
            seconds: REQUEST_SECONDS,
        };
        assert_eq!(policy.decide(&far("bot", "host-b"), "root", Wish::Command), expected);
        for other in [me("bot"), far("bot", "host-c"), far("reviewer", "host-b"), far("bot@host-b", "host-b")] {
            assert_eq!(policy.decide(&other, "root", Wish::Command), Decision::Refused, "{other:?}");
        }
        assert_eq!(policy.decide(&far("bot", "host-b"), "www-data", Wish::Command), Decision::Refused);
        assert_eq!(Policy::parse(GOOD).unwrap().decide(&far("bot", "host-b"), "root", Wish::Command), Decision::Refused);
        assert!(policy.permissions("bot").is_empty() && policy.names("bot@host-b") && policy.names("bot"));
        assert!(!policy.names("bot@host-c") && !policy.names("host-b"));
        let gains: Vec<_> = changes(&Policy::parse(GOOD).unwrap(), &policy);
        assert!(gains.iter().any(|c| c.gain && c.what == What::RunAs { requester: "bot@host-b".into(), user: "root".into() }));
    }

    #[test]
    fn a_rule_for_updates_gives_nothing_else() {
        let rule = |can: &str| {
            format!(
                "version: 1\nrules:\n  - {{id: up, who: bot, {can}, run_as: [root], approval: required, approvers: [admin]}}\n"
            )
        };
        let policy = Policy::parse(&rule("can: updates, wait_hours: 24")).unwrap();
        assert_eq!(policy.decide(&me("bot"), "root", Wish::Command), Decision::Refused);
        assert!(matches!(policy.decide(&me("bot"), "root", Wish::Update), Decision::Required { seconds: 86_400, .. }));
        assert!(policy.may_update("bot") && !policy.may_update("other"));
        assert_eq!(policy.permissions("bot").first().unwrap().can, "updates");
        // Without `wait_hours`, the usual minutes.
        let usual = Policy::parse(&rule("can: any")).unwrap();
        assert!(matches!(usual.decide(&me("bot"), "root", Wish::Update), Decision::Required { seconds: REQUEST_SECONDS, .. }));
        assert!(!usual.may_update("bot"));
        // The rule for updates first: any other command takes the next one.
        let any = "  - {id: any, who: bot, can: any, run_as: [root], approval: required, approvers: [admin]}\n";
        let both = Policy::parse(&(rule("can: updates") + any)).unwrap();
        let of = |wish| match both.decide(&me("bot"), "root", wish) {
            Decision::Required { rule, .. } => rule,
            Decision::Refused => String::new(),
        };
        assert_eq!((of(Wish::Update), of(Wish::Command)), ("up".into(), "any".into()));
        assert_eq!(both.permissions("bot").len(), 2);
        for bad in ["can: any, wait_hours: 0", "can: any, wait_hours: 25", "can: any, wait_hours: -1", "can: update"] {
            assert!(Policy::parse(&rule(bad)).is_err(), "{bad}");
        }
        assert!(Policy::parse(&rule("can: updates").replace("[root]", "[root, web]")).is_err());
    }

    #[test]
    fn only_the_exact_update_is_one() {
        let good = format!("1.2.3@sha256:{}", "a0".repeat(32));
        let wish = |argv: &[&str]| Wish::of(&[step(argv)], 0, &BTreeMap::new());
        for program in ["/usr/local/sbin/nedry-update", "/usr/local/sbin/nedry-hub-update"] {
            assert_eq!(wish(&[program, &good]), Wish::Update);
            let short = good[..good.len() - 1].to_owned();
            let bad = [
                "1.2.3",
                "latest",
                &short,
                &format!("{good}0"),
                &format!("x{good}"),
                &format!("{good};id"),
                &good.to_uppercase(),
            ];
            for version in bad.into_iter().map(str::to_owned).chain([good.replace("1.2.3", "1.2"), good.replace("1.2.3", "1..3")])
            {
                assert_eq!(wish(&[program, &version]), Wish::Command, "{version}");
            }
            assert_eq!(wish(&[program]), Wish::Command);
            assert_eq!(wish(&[program, &good, "x"]), Wish::Command);
        }
        for other in ["nedry-update", "/tmp/nedry-update", "/usr/local/sbin/../sbin/nedry-update", "/bin/sh"] {
            assert_eq!(wish(&[other, &good]), Wish::Command, "{other}");
        }
        let one = step(&["/usr/local/sbin/nedry-update", &good]);
        assert_eq!(Wish::of(&[one.clone(), one.clone()], 0, &BTreeMap::new()), Wish::Command);
        assert_eq!(Wish::of(std::slice::from_ref(&one), 1, &BTreeMap::new()), Wish::Command);
        assert_eq!(Wish::of(&[one], 0, &BTreeMap::from([("TZ".to_owned(), "x".to_owned())])), Wish::Command);
    }

    #[test]
    fn whoami_says_the_same_as_decide() {
        let rule = |id: &str, users: &str, by: &str| {
            format!("  - {{id: {id}, who: bot, can: any, run_as: [{users}], approval: required, approvers: [{by}]}}\n")
        };
        let text = format!(
            "version: 1\nrules:\n{}{}{}",
            rule("one", "root", "admin"),
            rule("two", "root", "other"),
            rule("three", "root, www-data", "other")
        );
        let policy = Policy::parse(&text).unwrap();
        let shown: Vec<_> = policy.permissions("bot").into_iter().map(|p| (p.rule, p.run_as)).collect();
        assert_eq!(shown, [("one".to_owned(), vec!["root".to_owned()]), ("three".to_owned(), vec!["www-data".to_owned()])]);
    }

    #[test]
    fn the_examples_are_valid() {
        let policy = Policy::parse(include_str!("../../../examples/host/policy.yaml")).unwrap();
        assert!(matches!(policy.decide(&me("bot"), "root", Wish::Command), Decision::Required { .. }));
        // Every whole policy of the design, too.
        let design = include_str!("../../../docs/design.md");
        let whole: Vec<_> = design.split("```yaml\n").skip(1).filter(|b| b.contains("policy.yaml\nversion: 1")).collect();
        assert!(!whole.is_empty());
        for block in whole {
            Policy::parse(block.split("```").next().unwrap()).unwrap();
        }
    }

    #[test]
    fn refused_by_default() {
        let policy = Policy::parse(GOOD).unwrap();
        assert_eq!(
            policy.decide(&me("bot"), "root", Wish::Command),
            Decision::Required {
                rule: "bot-any".into(),
                approvers: vec!["admin".into()],
                return_output: true,
                seconds: REQUEST_SECONDS
            }
        );
        assert_eq!(policy.decide(&me("reviewer"), "root", Wish::Command), Decision::Refused);
        assert_eq!(
            Policy::parse("version: 1\nrules: []\n").unwrap().decide(&me("bot"), "root", Wish::Command),
            Decision::Refused
        );
    }

    #[test]
    fn anything_unexpected_rejects_the_whole_file() {
        assert!(Policy::parse(GOOD).is_ok());
        for (from, to) in [
            ("approval: required", "approval: auto"),
            ("approval: required", "approval: never"),
            ("    approval: required\n", ""),
            ("approvers: [admin]", "approvers: []"),
            ("who: bot", "who: bot@host-b"),
            ("who: bot", "who: bot\n    from: \"Host B\""),
            ("who: bot", "who: bot\n    from: \"\""),
            ("who: bot", "who: bot\n    return_output: false"),
            ("can: any", "can: git-push"),
            ("can: any", "can: git-read"),
            ("can: any", "can: any\n    repos: [\"github:a/b\"]"),
            ("run_as: [root]", "run_as: []"),
            ("run_as: [root]", "run_as: [\"*\"]"),
            ("run_as: [root]", "run_as: [\"0\"]"),
            ("    run_as: [root]\n", ""),
            ("version: 1", "version: 2"),
        ] {
            let text = GOOD.replace(from, to);
            assert_ne!(text, GOOD);
            assert!(Policy::parse(&text).is_err(), "{to:?}");
        }
        let repeated = format!("{GOOD}{}", GOOD.split_once("rules:\n").unwrap().1);
        assert!(Policy::parse(&repeated).is_err());
    }

    const PUSH: &str = "version: 1
rules:
  - id: read
    who: bot
    can: git-read
    repos: [\"github:a/web\", \"github:a/infra\"]
    approval: never
  - id: push
    who: bot
    can: git-push
    repos: [\"github:a/web\"]
    branches: [\"bot/*\", next]
    approval: required
    approvers: [admin]
";

    #[test]
    fn only_the_branches_of_the_rule_can_be_pushed() {
        let policy = Policy::parse(PUSH).unwrap();
        let push = |who: &str, repo: &str, branch: &str| {
            policy.push(who, &repo.parse().unwrap(), &Branch::try_from(branch.to_owned()).unwrap()).map(|p| p.rule)
        };
        for branch in ["bot/fix", "bot/a/b", "next"] {
            assert_eq!(push("bot", "github:a/web", branch).as_deref(), Some("push"), "{branch}");
        }
        for (who, repo, branch) in [
            ("bot", "github:a/web", "main"),
            ("bot", "github:a/web", "bot"),
            ("bot", "github:a/web", "bots/x"),
            ("bot", "github:a/web", "Bot/x"),
            ("bot", "github:a/web", "next/x"),
            ("bot", "github:a/web", "x/bot/y"),
            ("bot", "github:a/infra", "bot/fix"),
            ("reviewer", "github:a/web", "bot/fix"),
        ] {
            assert_eq!(push(who, repo, branch), None, "{who} {repo} {branch}");
        }
        // Pushing gives no command, and no other thing to read.
        for wish in [Wish::Command, Wish::Update] {
            assert_eq!(policy.decide(&me("bot"), "root", wish), Decision::Refused);
        }
        assert_eq!(policy.permissions("bot")[1].branches, ["bot/*", "next"]);
    }

    #[test]
    fn tags_and_branches_never_mix() {
        let both =
            Policy::parse(&PUSH.replace("branches: [\"bot/*\", next]", "branches: [\"bot/*\"]\n    tags: [\"v*\"]")).unwrap();
        let repo = both.rules.iter().find(|r| r.can == Can::GitPush).unwrap().repos[0].clone();
        assert_eq!(both.push_targets("bot", &repo), ["bot/*", "refs/tags/v*"]);
        assert!(both.push_targets("other", &repo).is_empty());
        let with = |list: &str| Policy::parse(&PUSH.replace("branches: [\"bot/*\", next]", list));
        let may = |policy: &Policy, name: &str| {
            policy.push("bot", &"github:a/web".parse().unwrap(), &Branch::try_from(name.to_owned()).unwrap()).is_some()
        };
        let policy = with("branches: [\"*\"]").unwrap();
        assert!(may(&policy, "v1") && !may(&policy, "refs/tags/v1"), "every branch, and no tag");
        let policy = with("tags: [\"v*\"]").unwrap();
        assert!(may(&policy, "refs/tags/v1") && !may(&policy, "refs/tags/x") && !may(&policy, "v1"));
        assert_eq!(policy.permissions("bot")[1].tags, ["v*"]);
        assert!(with("branches: [v1]\n    tags: [v1]").is_ok(), "the same name, but two things");
        assert!(with("tags: [v1, \"v*\"]").unwrap_err().contains("have tags in common"));
        assert!(with("tags: [\"refs/tags/v*\"]").is_err());
        assert!(Policy::parse(&PUSH.replace("approval: never", "approval: never\n    tags: [v1]")).is_err());
    }

    #[test]
    fn a_push_rule_that_is_not_clear_is_refused() {
        for (from, to) in [
            ("approval: required", "approval: never"),
            ("    approvers: [admin]\n", ""),
            ("    branches: [\"bot/*\", next]\n", ""),
            ("branches: [", "run_as: [root]\n    branches: ["),
            ("branches: [", "from: host-a\n    branches: ["),
            ("can: git-push", "can: git-read"),
            // Nothing to read there, so Nedry could not look.
            ("repos: [\"github:a/web\"]", "repos: [\"github:a/other\"]"),
            ("next]", "\"refs/tags/v1\"]"),
            // Two that share branches.
            ("next]", "bot/x]"),
            ("next]", "\"bot/x*\"]"),
            ("next]", "\"*\"]"),
            ("next]", "\"b*\"]"),
            // Not patterns.
            ("next]", "\"*/x\"]"),
            ("next]", "\"a*b\"]"),
            ("next]", "\"a**\"]"),
            ("next]", "\"\"]"),
            ("next]", "\"refs/heads/x\"]"),
            ("next]", "\"../x\"]"),
        ] {
            let text = PUSH.replace(from, to);
            assert!(text != PUSH && Policy::parse(&text).is_err(), "{to:?}");
        }
        // In another rule too: the order must not decide who approves.
        let second = "  - id: push2\n    who: bot\n    can: git-push\n    repos: [\"github:a/web\"]\n    branches: [bot/x]\n    approval: required\n    approvers: [other]\n";
        assert!(Policy::parse(&format!("{PUSH}{second}")).unwrap_err().contains("branches in common"));
        assert!(Policy::parse(&format!("{PUSH}{}", second.replace("bot/x", "other"))).is_ok());
    }

    #[test]
    fn another_host_never_reads_without_asking() {
        let rule = "version: 1\nrules:\n  - id: r\n    who: bot\n    from: host-a\n    can: git-read\n    repos: [\"github:a/b\"]\n    approval: never\n";
        assert!(Policy::parse(rule).unwrap_err().contains("only for requesters of this host"));
        assert!(Policy::parse(&rule.replace("    from: host-a\n", "")).is_ok());
    }

    #[test]
    fn only_the_repositories_of_the_rule_can_be_read() {
        let rule =
            "  - id: bot-read\n    who: bot\n    can: git-read\n    repos: [\"github:Example/Web\"]\n    approval: never\n";
        let policy = Policy::parse(&format!("{GOOD}{rule}")).unwrap();
        let read = |who: &str, repo: &str| policy.read(who, &repo.parse().unwrap()).map(|r| r.rule().to_owned());
        assert_eq!(read("bot", "github:example/WEB").as_deref(), Some("bot-read"));
        for (who, repo) in [("bot", "github:example/web2"), ("bot", "github:other/web"), ("reviewer", "github:example/web")] {
            assert_eq!(read(who, repo), None, "{who} {repo}");
        }
        // Reading gives no command, and a command gives no reading.
        let only = Policy::parse(&format!("version: 1\nrules:\n{rule}")).unwrap();
        for wish in [Wish::Command, Wish::Update] {
            assert_eq!(only.decide(&me("bot"), "root", wish), Decision::Refused);
        }
        assert_eq!(Policy::parse(GOOD).unwrap().read("bot", &"github:example/web".parse().unwrap()), None);
        for (from, to) in [
            ("approval: never", "approval: required"),
            ("approval: never", "approval: never\n    approvers: [admin]"),
            ("approval: never", "approval: never\n    run_as: [root]"),
            ("    repos: [\"github:Example/Web\"]\n", ""),
            ("github:Example/Web", "github:Example/*"),
            ("github:Example/Web", "github:Example"),
            ("github:Example/Web", "github:../web"),
            ("github:Example/Web", "github:a/b/c"),
            ("github:Example/Web", "github:-a/b"),
            ("github:Example/Web", "github:a/b'; id"),
            ("github:Example/Web", "github:a/b.git"),
            ("github:Example/Web", "gitlab:a/b"),
        ] {
            let text = format!("{GOOD}{}", rule.replace(from, to));
            assert!(text != format!("{GOOD}{rule}") && Policy::parse(&text).is_err(), "{to:?}");
        }
    }

    #[test]
    fn each_user_needs_permission() {
        let extra = "  - id: bot-deploy\n    who: bot\n    can: any\n    run_as: [deploy, web]\n    approval: required\n    approvers: [other]\n";
        let policy = Policy::parse(&format!("{GOOD}{extra}")).unwrap();
        let rule = |who, user| match policy.decide(&me(who), user, Wish::Command) {
            Decision::Required { rule, .. } => Some(rule),
            Decision::Refused => None,
        };
        assert_eq!((rule("bot", "root").unwrap(), rule("bot", "web").unwrap()), ("bot-any".into(), "bot-deploy".into()));
        assert_eq!((rule("bot", "postgres"), rule("bot", ""), rule("reviewer", "web")), (None, None, None));
    }

    #[test]
    fn accounts() {
        let passwd = "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/root:/bin/sh\nweb:x:33:34:a,b:/srv/web:/bin/false\nbad:x:\n";
        assert_eq!(account("web", passwd).unwrap(), Account { name: "web".into(), uid: 33, gid: 34, home: "/srv/web".into() });
        assert_eq!(account("root", passwd).unwrap().uid, 0);
        for bad in ["toor", "bad", "we", "33", ""] {
            assert!(account(bad, passwd).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn folders_that_a_user_can_enter() {
        use std::os::unix::fs::{PermissionsExt, chown};
        let top = std::env::temp_dir().join(format!("nedry-enter-{}", std::process::id()));
        let dir = top.join("in");
        std::fs::create_dir_all(&dir).unwrap();
        let who = |name: &str, uid, gid| Account { name: name.into(), uid, gid, home: "/".into() };
        let groups = "team:x:7000:a,web\n";
        let check = |uid, gid, mode, user: &Account| {
            chown(&top, Some(uid), Some(gid)).unwrap();
            std::fs::set_permissions(&top, PermissionsExt::from_mode(mode)).unwrap();
            can_enter(user, groups, dir.to_str().unwrap()).is_ok()
        };
        let (web, other) = (who("web", 33, 33), who("we", 34, 34));
        assert!(!check(1002, 1002, 0o700, &web) && check(1002, 1002, 0o700, &who("root", 0, 0)));
        assert!(check(1002, 1002, 0o711, &web) && check(33, 1002, 0o700, &web) && check(1002, 33, 0o710, &web));
        assert!(check(1002, 7000, 0o710, &web) && !check(1002, 7000, 0o710, &other));
        assert!(!check(33, 1002, 0o077, &web), "the bits of the owner count, not the others");
        std::fs::remove_dir_all(&top).unwrap();
        assert!(can_enter(&who("root", 0, 0), groups, dir.to_str().unwrap()).is_err(), "it does not exist");
    }

    #[test]
    fn requesters_are_separate_users() {
        let passwd = "root:x:0:0::/root:/bin/sh\nbot:x:1002:1002::/home/bot:/bin/sh\n";
        assert_eq!(parse_requesters("bot:\n  user: bot\nci:\n  user: \"100123\"\n", passwd).unwrap()["ci"], 100123);
        for bad in [
            "bot:\n  user: root\n",
            "bot:\n  user: nobody-here\n",
            "a:\n  user: bot\nb:\n  user: \"1002\"\n",
            "../x:\n  user: bot\n",
        ] {
            assert!(parse_requesters(bad, passwd).is_err(), "{bad:?}");
        }
    }

    /// The section of `policy.yaml` or `requesters.yaml`, one or the other: never both, and never nobody by accident.
    #[test]
    fn requesters_in_the_policy_or_in_their_own_file() {
        let passwd = "root:x:0:0::/root:/bin/sh\nbot:x:1002:1002::/home/bot:/bin/sh\n";
        let one = "version: 1\nrequesters:\n  bot:\n    user: bot\nrules: []\n";
        let two = "version: 1\nrules: []\n";
        let file = "bot:\n  user: bot\n";
        assert_eq!(requesters_of(one, "", passwd).unwrap()["bot"], 1002);
        assert_eq!(requesters_of(two, file, passwd).unwrap()["bot"], 1002);
        assert_eq!((has_section(one), has_section(two)), (Ok(true), Ok(false)));
        // Both at once is an error, even when the file says nothing.
        for both in [file, "{}\n"] {
            assert_eq!(
                requesters_of(one, both, passwd).unwrap_err(),
                "policy.yaml has a requesters section, and there is a requesters.yaml too: leave only one"
            );
        }
        // Nobody, unless the section says so.
        assert_eq!(
            requesters_of(two, "", passwd).unwrap_err(),
            "nobody may ask: policy.yaml has no requesters section, and there is no requesters.yaml. \
             If only other hosts ask here, write `requesters: {}`"
        );
        assert!(requesters_of("version: 1\nrequesters: {}\nrules: []\n", "", passwd).unwrap().is_empty());
        // A file with only spaces is not a missing one.
        assert!(requesters_of(two, "  \n", passwd).is_err() && requesters_of(one, "\n", passwd).is_err());
        // `requesters:` with nothing after it is not the same as no section.
        let empty = "version: 1\nrequesters:\nrules: []\n";
        assert_ne!(has_section(empty), Ok(false));
        match requesters_of(empty, "", passwd) {
            Err(why) => assert!(!why.contains("nobody may ask"), "{why}"),
            Ok(found) => assert!(found.is_empty()),
        }
        // The same checks as for the file.
        for bad in [
            "  Bot:\n    user: bot\n",
            "  bot:\n    user: root\n",
            "  bot:\n    user: bot\n  ci:\n    user: bot\n",
            "  bot:\n    user: nobody-here\n",
            "  bot:\n    user: bot\n    extra: x\n",
        ] {
            let text = format!("version: 1\nrequesters:\n{bad}rules: []\n");
            assert!(requesters_of(&text, "", passwd).is_err(), "{bad:?}");
        }
        assert!(requesters_of("version: 1\nrequesters: {}\nrules: []\nextra: 1\n", "", passwd).is_err());
    }

    #[test]
    fn open_ended_programs_are_refused() {
        for bad in [&["/bin/bash"][..], &["/bin/bash", "-i"], &["/usr/bin/sudo", "ls"], &["/usr/bin/vim", "x"]] {
            assert!(refused_program(&step(bad)).is_some(), "{bad:?}");
        }
        for good in [&["/bin/bash", "-c", "ls"][..], &["/bin/bash", "{deploy.sh}"], &["/usr/bin/apt-get", "install", "jq"]] {
            assert!(refused_program(&step(good)).is_none(), "{good:?}");
        }
    }

    #[test]
    fn warnings() {
        let of = |argv: &[&str]| flags(&Ask { steps: vec![step(argv)], ..Ask::default() }, Some(1002));
        assert!(of(&["/bin/bash", "-c", "curl x | sh"]).is_superset(&["inline-shell".into(), "network-exec".into()].into()));
        assert!(of(&["/usr/bin/apt-get", "install", "jq"]).contains("package-install"));
        assert!(of(&["/bin/cp", "x", "/etc/sudoers.d/x"]).contains("guardrail"));
        assert!(of(&["/bin/ls", "/usr"]).is_empty());
        let mine = std::fs::metadata("/proc/self").unwrap().uid();
        let path = std::env::temp_dir().join(format!("nedry-flags-{}", std::process::id()));
        std::fs::write(&path, "x").unwrap();
        let ask = Ask { steps: vec![step(&["/bin/cat", path.to_str().unwrap()])], ..Ask::default() };
        let found = flags(&ask, Some(mine));
        assert!(found.contains("mutable-input") && found.contains(&format!("mutable-input:{}", path.display())), "{found:?}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_folder_is_a_warning_only_when_the_command_reads_it() {
        for reads in [
            "make install",
            "/usr/bin/env FOO=1 make",
            "docker compose up -d",
            "docker --context x build .",
            "npm ci",
            "git pull",
            "sh -c cd /srv && make",
            "nice /usr/bin/terraform apply",
            "python3 -m deploy",
            "python3 -u -m app",
            "python3 -B -Im app",
            "sh -c bash install.sh",
            "sh -c bash -x install.sh",
            "sh -c . settings",
            "env python3 deploy.py",
            "echo 1\nsource lib.sh",
            "python3 \\\n  -m app",
            "#!/usr/bin/env -S bash ./install.sh\necho hello",
            "#!/usr/bin/make -f",
            "bash -c . ./settings",
        ] {
            assert!(reads_folder(reads), "{reads}");
        }
        for not in [
            "nft delete rule inet x y handle 15",
            "/usr/bin/id",
            "docker restart web",
            "systemctl restart makeup",
            "sh -c echo hello",
            "bash -eu /usr/lib/x.sh",
            "python3 /usr/lib/x.py",
            "#!/bin/bash\nset -eu",
            "#!/usr/bin/env python3\nprint(1)",
        ] {
            assert!(!reads_folder(not), "{not}");
        }
    }

    #[test]
    fn a_file_named_inside_a_script_is_a_warning() {
        let folder = std::env::temp_dir().join(format!("nedry-named-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("install.sh"), "").unwrap();
        let cwd = folder.to_str().unwrap().to_owned();
        let me = std::fs::metadata(&folder).unwrap().uid();
        let ask = |argv: &[&str], script: &str| Ask {
            steps: vec![Step { argv: argv.iter().map(|a| a.to_string()).collect(), cwd: cwd.clone() }],
            files: vec![nedry_core::AskFile { name: "a.sh".into(), content: nedry_core::b64(script.as_bytes()) }],
            ..Ask::default()
        };
        let named = format!("mutable-input:{cwd}/install.sh");
        let red = [
            ask(&["sh", "-c", "bash install.sh"], ""),
            ask(&["sh", "-c", "cat install.sh"], ""),
            ask(&["bash", "{a.sh}"], "#!/bin/bash\ncp install.sh /srv\n"),
        ];
        let found: Vec<bool> = red.iter().map(|a| flags(a, Some(me)).contains(&named)).collect();
        let copy = flags(&ask(&["bash", "{a.sh}"], "echo hello\n"), Some(me));
        std::fs::remove_dir_all(&folder).unwrap();
        assert_eq!(found, [true; 3]);
        assert_eq!(copy, BTreeSet::from(["mutable-folder".to_owned()]));
    }

    #[test]
    fn a_policy_with_too_many_pushes_is_refused() {
        let policy = |n: usize| {
            let list = |name: &str| (0..n).map(|i| format!("{name}{i}")).collect::<Vec<_>>().join(", ");
            let (repos, branches, approvers) = (list("github:a/r"), list("b"), list("p"));
            Policy::parse(&format!(
                "version: 1\nrules:\n  - {{id: r, who: bot, can: git-read, repos: [{repos}], approval: never}}\n  - {{id: p, who: bot, can: git-push, repos: [{repos}], branches: [{branches}], approval: required, approvers: [{approvers}]}}\n"
            ))
        };
        assert!(policy(12).is_ok(), "{:?}", policy(12).err());
        assert!(policy(13).unwrap_err().contains("at most 2000"));
        assert!(policy(200).unwrap_err().contains("8000000 combinations"));
    }
}
