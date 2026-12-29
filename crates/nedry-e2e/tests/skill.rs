//! `nedry skill` as the user of an agent.

mod common;

use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Output};

use common::*;

struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("nedry-skill-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let home = Self(dir);
        home.dir(".claude/skills/other");
        home.put(".claude/skills/other/SKILL.md", "other");
        home.own();
        home
    }

    fn dir(&self, name: &str) {
        std::fs::create_dir_all(self.0.join(name)).unwrap();
    }

    fn put(&self, name: &str, text: &str) {
        std::fs::write(self.0.join(name), text).unwrap();
    }

    fn own(&self) {
        assert!(Command::new("chown").args(["-R", &BOT.to_string()]).arg(&self.0).status().unwrap().success());
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join(name)).unwrap()
    }

    fn command(&self, line: &str) -> Command {
        let mut c = Command::new(binary("nedry"));
        c.arg("skill").args(line.split_whitespace()).env_clear().env("HOME", &self.0).current_dir(&self.0);
        c
    }

    fn run(&self, line: &str) -> Output {
        self.command(line).uid(BOT).gid(BOT).output().unwrap()
    }

    fn says(&self, line: &str, good: bool, what: &str) {
        let out = self.run(line);
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() == good && text.contains(what), "{line}\n{text}");
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const SKILL: &str = ".claude/skills/nedry/SKILL.md";

#[test]
fn it_installs_updates_and_removes_only_its_own() {
    let h = Home::new("own");
    h.says("status", true, "claude: missing");
    h.says("setup --dry-run", true, "would be: installed");
    h.says("status", true, "claude: missing");
    h.says("setup", true, "claude: installed");
    let text = h.read(SKILL);
    assert!(text.contains("nedry skill show") && text.starts_with("---\nname: nedry\n"), "{text}");
    let (id, inode) = (h.0.join(SKILL), |p: &PathBuf| std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(p).unwrap()));
    let before = inode(&id);
    h.says("setup", true, "nothing to do");
    assert_eq!(inode(&id), before, "it was written again");

    h.put(SKILL, &text.replace("version: \"1\"", "version: \"0\"").replace("Run `nedry", "Use `nedry"));
    h.says("status --json", true, r#""state":"outdated""#);
    h.says("setup", true, "claude: updated");
    assert_eq!(h.read(SKILL), text);

    h.says("remove --dry-run", true, "would be: removed");
    h.says("status", true, "claude: current");
    h.says("remove", true, "claude: removed");
    h.says("remove", true, "nothing to do");
    assert!(!h.0.join(".claude/skills/nedry").exists());
    assert_eq!(h.read(".claude/skills/other/SKILL.md"), "other");
}

#[test]
fn it_leaves_a_foreign_skill_alone() {
    let h = Home::new("foreign");
    h.dir(".claude/skills/nedry");
    h.put(SKILL, "---\nname: nedry\n---\nmine\n");
    h.own();
    h.says("status", true, "claude: foreign");
    h.says("setup", false, "--force");
    h.says("remove", true, "left alone");
    assert!(h.read(SKILL).ends_with("mine\n"));
    h.says("setup --force", true, "claude: replaced");
    h.says("status", true, "claude: current");

    // A link is foreign, and --force replaces the link and not what is behind it.
    std::fs::remove_dir_all(h.0.join(".claude/skills/nedry")).unwrap();
    h.dir("elsewhere");
    h.put("elsewhere/SKILL.md", "theirs");
    symlink(h.0.join("elsewhere"), h.0.join(".claude/skills/nedry")).unwrap();
    h.own();
    h.says("setup", false, "left alone");
    h.says("remove", true, "left alone");
    h.says("setup --force", true, "replaced");
    assert_eq!(h.read("elsewhere/SKILL.md"), "theirs");
}

#[test]
fn it_refuses_root_and_what_it_does_not_know() {
    let h = Home::new("root");
    for order in ["setup", "remove", "setup --force"] {
        let out = h.command(order).output().unwrap();
        assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("not as root"));
    }
    assert!(!h.0.join(".claude/skills/nedry").exists());
    h.says("setup --agent emacs", false, "emacs is not claude");
    h.says("setup --wat", false, "unknown option --wat");
    h.says("status --force", false, "unknown option --force");
    h.says("setup --project", false, "not in a Git repository");
    // It cannot write: it says where.
    std::fs::set_permissions(h.0.join(".claude/skills"), PermissionsExt::from_mode(0o555)).unwrap();
    h.says("setup", false, ".claude/skills/nedry");
}

#[test]
fn each_agent_and_a_project() {
    let h = Home::new("agents");
    h.says("setup --agent codex --agent shared", true, "codex: installed");
    assert_eq!(h.read(".codex/skills/nedry/SKILL.md"), h.read(".agents/skills/nedry/SKILL.md"));
    h.dir("config");
    h.dir("repo/.git");
    h.dir("repo/deep");
    h.own();
    let out = h.command("setup --agent claude").env("CLAUDE_CONFIG_DIR", h.0.join("config")).uid(BOT).gid(BOT).output().unwrap();
    assert!(out.status.success() && h.0.join("config/skills/nedry/SKILL.md").exists() && !h.0.join(SKILL).exists());
    let out = h.command("setup --project").current_dir(h.0.join("repo/deep")).uid(BOT).gid(BOT).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(h.0.join("repo/.claude/skills/nedry/SKILL.md").exists() && h.0.join("repo/.agents/skills/nedry/SKILL.md").exists());
    assert!(String::from_utf8_lossy(&h.run("show").stdout).contains("| 120 |"));
}
