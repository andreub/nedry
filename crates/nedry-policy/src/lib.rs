//! Who may ask for what. Anything this version does not understand makes the whole file invalid.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use nedry_core::{Ask, Permission, Repo, Step, valid_user};
use serde::Deserialize;

mod diff;
pub use diff::{Change, What, account_changes, changes};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    version: u32,
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    id: String,
    who: String,
    can: Can,
    /// Names of users. Only for commands.
    #[serde(default)]
    run_as: Vec<String>,
    /// Only for `git-read`, each one with its whole name.
    #[serde(default)]
    repos: Vec<Repo>,
    approval: Approval,
    #[serde(default)]
    approvers: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Can {
    /// Any command.
    Any,
    GitRead,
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

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Refused,
    /// The only way to run in this version.
    Required {
        rule: String,
        approvers: Vec<String>,
    },
}

impl Policy {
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
                (Can::Any, Approval::Required) => {
                    if rule.approvers.is_empty() || rule.run_as.is_empty() {
                        return Err(format!("rule {}: approvers and run_as cannot be empty", rule.id));
                    }
                    if !rule.repos.is_empty() {
                        return Err(format!("rule {}: repos is only for git-read", rule.id));
                    }
                }
                (Can::Any, Approval::Never) => {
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
            }
            if let Some(user) = rule.run_as.iter().find(|u| !valid_user(u)) {
                return Err(format!("rule {}: run_as has a user name that is not valid: {user:?}", rule.id));
            }
        }
        Ok(policy)
    }

    /// The first rule for that requester and that user decides. No rule, no permission.
    pub fn decide(&self, requester: &str, run_as: &str) -> Decision {
        let runs = |r: &&Rule| r.can == Can::Any && r.who == requester && r.run_as.iter().any(|u| u == run_as);
        match self.rules.iter().find(runs) {
            Some(rule) => Decision::Required { rule: rule.id.clone(), approvers: rule.approvers.clone() },
            None => Decision::Refused,
        }
    }

    /// Every rule of that requester, for `nedry whoami`.
    pub fn permissions(&self, requester: &str) -> Vec<Permission> {
        let mine = self.rules.iter().filter(|r| r.who == requester);
        mine.map(|r| Permission {
            rule: r.id.clone(),
            can: if r.can == Can::Any { "any" } else { "git-read" }.into(),
            run_as: r.run_as.clone(),
            repos: r.repos.clone(),
            approvers: r.approvers.clone(),
        })
        .collect()
    }

    /// Whether that requester may read that repository without asking.
    pub fn read(&self, requester: &str, repo: &Repo) -> Option<AllowedRead> {
        let rule = self.rules.iter().find(|r| r.can == Can::GitRead && r.who == requester && r.repos.contains(repo))?;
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
    let mut found = BTreeMap::new();
    let mut uids = BTreeSet::new();
    for (name, entry) in entries {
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

/// Warnings for the approver. They can be evaded: no flag never means "safe".
pub fn flags(ask: &Ask, uid: u32) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let names: BTreeSet<String> = ask.files.iter().map(|f| format!("{{{}}}", f.name)).collect();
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
        let paths = step.argv.iter().filter(|a| !names.contains(*a)).chain([&step.cwd]);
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
fn writable_by(path: &Path, uid: u32) -> bool {
    path.exists()
        && path.ancestors().any(|p| {
            std::fs::metadata(p).is_ok_and(|m| {
                let sticky_dir = m.is_dir() && m.mode() & 0o1000 != 0;
                m.uid() == uid || (m.mode() & 0o002 != 0 && !sticky_dir && !m.file_type().is_symlink())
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

    #[test]
    fn the_examples_are_valid() {
        let policy = Policy::parse(include_str!("../../../examples/host/policy.yaml")).unwrap();
        assert!(matches!(policy.decide("bot", "root"), Decision::Required { .. }));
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
        assert_eq!(policy.decide("bot", "root"), Decision::Required { rule: "bot-any".into(), approvers: vec!["admin".into()] });
        assert_eq!(policy.decide("reviewer", "root"), Decision::Refused);
        assert_eq!(Policy::parse("version: 1\nrules: []\n").unwrap().decide("bot", "root"), Decision::Refused);
    }

    #[test]
    fn anything_unexpected_rejects_the_whole_file() {
        assert!(Policy::parse(GOOD).is_ok());
        for (from, to) in [
            ("approval: required", "approval: auto"),
            ("approval: required", "approval: never"),
            ("    approval: required\n", ""),
            ("approvers: [admin]", "approvers: []"),
            ("approvers: [admin]", "approvers: [admin]\n    from: host-b"),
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
        assert_eq!(only.decide("bot", "root"), Decision::Refused);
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
        let rule = |who, user| match policy.decide(who, user) {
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
        let of = |argv: &[&str]| flags(&Ask { steps: vec![step(argv)], ..Ask::default() }, 1002);
        assert!(of(&["/bin/bash", "-c", "curl x | sh"]).is_superset(&["inline-shell".into(), "network-exec".into()].into()));
        assert!(of(&["/usr/bin/apt-get", "install", "jq"]).contains("package-install"));
        assert!(of(&["/bin/cp", "x", "/etc/sudoers.d/x"]).contains("guardrail"));
        assert!(of(&["/bin/ls", "/usr"]).is_empty());
        let mine = std::fs::metadata("/proc/self").unwrap().uid();
        let path = std::env::temp_dir().join(format!("nedry-flags-{}", std::process::id()));
        std::fs::write(&path, "x").unwrap();
        let ask = Ask { steps: vec![step(&["/bin/cat", path.to_str().unwrap()])], ..Ask::default() };
        let found = flags(&ask, mine);
        assert!(found.contains("mutable-input") && found.contains(&format!("mutable-input:{}", path.display())), "{found:?}");
        std::fs::remove_file(path).unwrap();
    }
}
