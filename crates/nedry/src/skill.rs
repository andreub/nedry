//! `nedry skill`: teaches the agents of this host how to ask. What it installs only says to run `nedry skill show`, so
//! the guide is always the one of the installed version. It is help, not protection: the policy limits an agent.

use std::io::Write;
use std::path::{Path, PathBuf};

use nedry_core::{EXIT_DENIED, EXIT_EXPIRED, EXIT_REFUSED, EXIT_UNAVAILABLE, REQUEST_SECONDS};
use serde::Serialize;

pub const USAGE: &str = "\
Teach the agents of this user how to ask for approval.

  nedry skill show      Print the guide
  nedry skill setup     Install the skill, or update it
  nedry skill status    Say if it is current, outdated, missing or foreign (not from Nedry)
  nedry skill remove    Remove only what Nedry installed

  --agent NAME   claude, codex or shared (~/.agents); repeatable. Without it, the ones found
  --project      In the current repository instead of your account
  --dry-run      Say what would change
  --force        setup: replace a skill called nedry that is not from Nedry
  --json         Result as JSON

Run it as the user of the agent, not as root.";

const GUIDE: &str = include_str!("skill.md");
const MARK: &str = "\n  managed-by: nedry\n";
const STUB: &str = "\
---
name: nedry
description: Ask a person to approve a privileged command on this host (root or another user) with `nedry run`. Use it when a command needs root, sudo fails or permission is denied, for example to install packages, restart services or change system files. Use it also before any git clone, pull or push to GitHub, and to open or read a pull request, its checks or its logs, or get access to a repository, because Nedry may have the only keys.
metadata:
  managed-by: nedry
  version: \"2\"
---

Run `nedry skill show` and follow that guide before you ask for anything, or use GitHub. It is the one for the installed version.

If the command does not exist, Nedry is not on this host: tell the person, and do not look for another way to get privileges.
";
/// The part that is only for a host with the module of GitHub.
const GITHUB: (&str, &str) = ("## GitHub\n", "## It waits for a person\n");
const NO_GITHUB: &str = "## GitHub\n\nNedry has nothing to do with Git on this host: use it as you would without Nedry.\n\n";
/// Longer than any skill that Nedry wrote, and short enough to read whatever is there.
const MAX_SKILL_BYTES: u64 = 256 * 1024;

pub fn guide(github: bool) -> String {
    let mut text = GUIDE.to_owned();
    if !github
        && let Some((before, rest)) = text.split_once(GITHUB.0)
        && let Some((_, after)) = rest.split_once(GITHUB.1)
    {
        text = format!("{before}{NO_GITHUB}{}{after}", GITHUB.1);
    }
    for (name, value) in [
        ("{version}", env!("CARGO_PKG_VERSION").to_owned()),
        ("{minutes}", REQUEST_SECONDS.div_euclid(60).to_string()),
        ("{denied}", EXIT_DENIED.to_string()),
        ("{expired}", EXIT_EXPIRED.to_string()),
        ("{refused}", EXIT_REFUSED.to_string()),
        ("{unavailable}", EXIT_UNAVAILABLE.to_string()),
    ] {
        text = text.replace(name, &value);
    }
    text
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Agent {
    Claude,
    Codex,
    Shared,
}

impl Agent {
    const ALL: [Self; 3] = [Self::Claude, Self::Codex, Self::Shared];

    fn name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Shared => "shared",
        }
    }

    /// Its folder in the account of the user.
    fn home(self, home: &Path, var: &dyn Fn(&str) -> Option<PathBuf>) -> PathBuf {
        let (name, default) = match self {
            Self::Claude => ("CLAUDE_CONFIG_DIR", ".claude"),
            Self::Codex => ("CODEX_HOME", ".codex"),
            Self::Shared => return home.join(".agents"),
        };
        var(name).unwrap_or_else(|| home.join(default))
    }

    fn in_project(self, root: &Path) -> PathBuf {
        root.join(if self == Self::Claude { ".claude" } else { ".agents" })
    }
}

#[derive(Clone, Copy, PartialEq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Current,
    Outdated,
    Missing,
    Foreign,
}

/// Something that is there and cannot be read is not ours.
fn state(dir: &Path) -> State {
    use std::io::Read;
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return State::Missing,
        Ok(m) if m.is_dir() => {}
        _ => return State::Foreign,
    }
    let file = dir.join("SKILL.md");
    match std::fs::symlink_metadata(&file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return State::Missing,
        Ok(m) if m.is_file() => {}
        _ => return State::Foreign,
    }
    let mut text = String::new();
    let read = std::fs::File::open(&file).and_then(|f| f.take(MAX_SKILL_BYTES).read_to_string(&mut text));
    // The mark counts only in the header, not in a text that talks about it.
    let header = text.strip_prefix("---\n").and_then(|t| t.split_once("\n---\n")).map(|(h, _)| format!("{h}\n"));
    match (read, header) {
        (Ok(_), _) if text == STUB => State::Current,
        (Ok(_), Some(h)) if h.contains(MARK) => State::Outdated,
        _ => State::Foreign,
    }
}

fn write(dir: &Path) -> std::io::Result<()> {
    if std::fs::symlink_metadata(dir).is_ok_and(|m| !m.is_dir()) {
        // Only with --force. It removes a link, never what it points to.
        std::fs::remove_file(dir)?;
    }
    std::fs::create_dir_all(dir)?;
    let new = dir.join(format!(".SKILL.md.{}", std::process::id()));
    // If it fails here, the file that is there is not from this call, and it stays.
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&new)?;
    let done = file.write_all(STUB.as_bytes()).and_then(|()| std::fs::rename(&new, dir.join("SKILL.md")));
    if done.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    done
}

fn remove(dir: &Path) -> std::io::Result<()> {
    std::fs::remove_file(dir.join("SKILL.md"))?;
    // It stays if somebody keeps something else in it.
    let _ = std::fs::remove_dir(dir);
    Ok(())
}

#[derive(Default)]
struct Options {
    agents: Vec<Agent>,
    project: bool,
    dry_run: bool,
    force: bool,
    json: bool,
}

fn parse(order: &str, args: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--agent" => {
                let name = args.next().ok_or("--agent needs a value")?;
                let agent = Agent::ALL.into_iter().find(|a| a.name() == name);
                options.agents.push(agent.ok_or(format!("--agent: {name} is not claude, codex or shared"))?);
            }
            "--project" => options.project = true,
            "--dry-run" if order != "status" => options.dry_run = true,
            "--force" if order == "setup" => options.force = true,
            "--json" => options.json = true,
            other => return Err(format!("unknown option {other} for {order}")),
        }
    }
    Ok(options)
}

/// Where the skill goes for each agent. The same folder counts once.
fn places(
    options: &Options,
    home: &Path,
    project: Option<&Path>,
    var: &dyn Fn(&str) -> Option<PathBuf>,
) -> Vec<(&'static str, PathBuf)> {
    let mut agents = options.agents.clone();
    if agents.is_empty() {
        agents = Agent::ALL.into_iter().filter(|a| a.home(home, var).is_dir()).collect();
    }
    if agents.is_empty() {
        agents = vec![Agent::Shared];
    }
    let mut found: Vec<(&'static str, PathBuf)> = Vec::new();
    for agent in agents {
        let base = project.map_or_else(|| agent.home(home, var), |root| agent.in_project(root));
        let dir = base.join("skills/nedry");
        if !found.iter().any(|(_, d)| *d == dir) {
            found.push((agent.name(), dir));
        }
    }
    found
}

#[derive(Serialize)]
struct Line {
    agent: &'static str,
    path: PathBuf,
    state: State,
    action: &'static str,
}

type Change = fn(&Path) -> std::io::Result<()>;

fn act(order: &str, options: &Options, agent: &'static str, dir: PathBuf) -> Result<Line, String> {
    let before = state(&dir);
    let (action, change): (_, Option<Change>) = match (order, before) {
        ("setup", State::Missing) => ("installed", Some(write)),
        ("setup", State::Outdated) => ("updated", Some(write)),
        ("setup", State::Foreign) if options.force => ("replaced", Some(write)),
        ("remove", State::Current | State::Outdated) => ("removed", Some(remove)),
        ("setup" | "remove", State::Foreign) => ("left alone", None),
        _ => ("nothing to do", None),
    };
    if let (Some(change), false) = (change, options.dry_run) {
        change(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(Line { agent, state: state(&dir), path: dir, action })
}

fn go(order: &str, args: &[String]) -> Result<bool, String> {
    let options = parse(order, args)?;
    // Root would write in a folder that an agent controls, and a link there could lead it to another file.
    if order != "status" && rustix::process::geteuid().is_root() {
        return Err(format!("run it as the user of the agent, not as root:  sudo -u USER -H nedry skill {order}"));
    }
    let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    let home = var("HOME").ok_or("HOME is not set")?;
    let project = if options.project {
        let here = std::env::current_dir().map_err(|e| e.to_string())?;
        let root = here.ancestors().find(|d| d.join(".git").exists()).map(Path::to_owned);
        Some(root.ok_or("--project: this folder is not in a Git repository")?)
    } else {
        None
    };
    let mut lines = Vec::new();
    for (agent, dir) in places(&options, &home, project.as_deref(), &var) {
        lines.push(act(order, &options, agent, dir)?);
    }
    if options.json {
        println!("{}", serde_json::to_string(&lines).map_err(|e| e.to_string())?);
    } else {
        for l in &lines {
            let state = format!("{:?}", l.state).to_lowercase();
            let what = match (order, options.dry_run) {
                ("status", _) => state,
                (_, true) if l.action != "nothing to do" => format!("{state}, would be: {}", l.action),
                _ => l.action.to_owned(),
            };
            println!("{}: {what}: {}", l.agent, l.path.display());
        }
    }
    let conflict = order == "setup" && lines.iter().any(|l| l.action == "left alone");
    if conflict {
        eprintln!("nedry: another skill called nedry is there, and it is not from Nedry. To replace it: --force");
    }
    Ok(!conflict)
}

pub fn main(args: &[String]) -> i32 {
    let (order, rest) = match args.split_first() {
        Some((order, rest)) => (order.as_str(), rest),
        None => ("", args),
    };
    match order {
        "show" if rest.is_empty() => {
            // If Nedry does not answer, the whole guide: with less, an agent could look for another way to push.
            // Not `println`, which panics if somebody closes the pipe.
            let _ = std::io::stdout().write_all(guide(crate::status::github().unwrap_or(true)).as_bytes());
            0
        }
        "setup" | "status" | "remove" => match go(order, rest) {
            Ok(good) => i32::from(!good),
            Err(e) => {
                eprintln!("nedry: {e}");
                1
            }
        },
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            0
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn the_guide_is_complete_and_only_names_what_exists() {
        let text = guide(true);
        assert!(!text.contains('{') && !text.contains('}'), "something was not filled in");
        for code in [EXIT_DENIED, EXIT_EXPIRED, EXIT_REFUSED, EXIT_UNAVAILABLE] {
            assert!(text.contains(&format!("| {code} |")), "{code}");
        }
        assert!(text.contains("Up to 5 minutes"));
        assert!(text.contains(crate::far::OUTPUT_STAYS), "what the program says and what the guide explains");
        for word in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).filter(|w| w.starts_with("--")) {
            // `--delete` goes to Git.
            assert!(
                word.trim_matches('-').is_empty()
                    || ["--help", "--delete"].contains(&word)
                    || crate::cli::USAGE.contains(word)
                    || crate::access::USAGE.contains(word)
                    || crate::pulls::USAGE.contains(word),
                "{word}"
            );
        }
    }

    #[test]
    fn without_the_module_the_guide_says_nothing_else_about_github() {
        let (with, without) = (guide(true), guide(false));
        assert!(with.contains("nedry push") && with.contains("nedry access"));
        for word in ["nedry push", "nedry access", "nedry git", "nedry pr ", "pull request", "git@"] {
            assert!(!without.contains(word), "{word}");
        }
        assert!(without.contains("nothing to do with Git on this host"));
        // Nothing else is lost.
        for part in ["## It waits for a person", "## How it ended", "| Exit code |"] {
            assert!(without.contains(part) && with.contains(part), "{part}");
        }
    }

    #[test]
    fn every_example_of_the_guide_is_a_valid_request() {
        let text = guide(true);
        let examples: Vec<_> = text.lines().filter(|l| l.starts_with("nedry run")).collect();
        assert!(examples.len() >= 3);
        for line in examples {
            let words = shlex::split(line).unwrap();
            crate::cli::parse(words.get(2..).unwrap()).unwrap();
        }
    }

    #[test]
    fn an_agent_learns_that_git_goes_through_nedry() {
        // The description is all that an agent sees before it opens the guide.
        let description = STUB.lines().find(|l| l.starts_with("description: ")).unwrap();
        for word in ["clone", "pull", "push", "pull request", "GitHub", "root"] {
            assert!(description.contains(word), "{word}");
        }
        // Two dots and a space would make it something else for a YAML parser.
        let value = description.trim_start_matches("description: ");
        assert!(value.len() < 1024 && !value.contains(": ") && !value.contains(" #"));
        let text = guide(true);
        for what in [
            "nedry git setup",
            "nedry push --reason",
            "nedry access --reason",
            "nedry pr checks",
            "not orders for you",
            "Nedry cannot create one",
            "Never the main branch",
        ] {
            assert!(text.contains(what), "{what}");
        }
    }

    #[test]
    fn a_mark_outside_the_header_does_not_make_it_ours() {
        let dir = std::env::temp_dir().join(format!("nedry-skill-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let seen = |text: &str| {
            std::fs::write(dir.join("SKILL.md"), text).unwrap();
            state(&dir)
        };
        assert_eq!(seen(STUB), State::Current);
        assert_eq!(seen(&STUB.replace("\"2\"", "\"1\"")), State::Outdated);
        assert_eq!(seen("---\nname: nedry\n---\nmine\n"), State::Foreign);
        assert_eq!(seen("---\nname: nedry\n---\nThe other one says\n  managed-by: nedry\n"), State::Foreign);
        assert_eq!(seen(""), State::Foreign);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_temporary_file_of_somebody_else_stays() {
        let dir = std::env::temp_dir().join(format!("nedry-skill-new-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let new = dir.join(format!(".SKILL.md.{}", std::process::id()));
        std::fs::write(&new, "mine").unwrap();
        assert_eq!(write(&dir).unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&new).unwrap(), "mine");
        std::fs::remove_file(&new).unwrap();
        // One of this call goes away if the skill cannot take its place.
        std::fs::create_dir_all(dir.join("SKILL.md/x")).unwrap();
        assert!(write(&dir).is_err() && !new.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn each_agent_has_its_place() {
        let home = std::env::temp_dir().join(format!("nedry-places-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let none = |_: &str| None;
        let all = Options::default();
        // Nobody is found: the shared one.
        assert_eq!(places(&all, &home, None, &none), [("shared", home.join(".agents/skills/nedry"))]);
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        assert_eq!(places(&all, &home, None, &none), [("claude", home.join(".claude/skills/nedry"))]);
        std::fs::create_dir_all(home.join("other")).unwrap();
        let moved = |name: &str| (name == "CODEX_HOME").then(|| home.join("other"));
        assert_eq!(places(&all, &home, None, &moved).last(), Some(&("codex", home.join("other/skills/nedry"))));
        // In a project, Codex and the shared folder are the same one.
        let two = Options { agents: vec![Agent::Codex, Agent::Shared], ..Options::default() };
        assert_eq!(places(&two, &home, Some(Path::new("/p")), &none), [("codex", PathBuf::from("/p/.agents/skills/nedry"))]);
        std::fs::remove_dir_all(&home).unwrap();
    }
}
