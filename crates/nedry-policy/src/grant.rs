//! Adds to the text of a policy the two rules that give a requester one repository. The rest of the text stays as somebody
//! wrote it, with its comments.

use nedry_core::{Repo, valid_name};

use crate::Policy;

/// The branches that access gives: its own ones, and never the main one, `main` or whatever its name is.
pub fn own_branches(who: &str) -> String {
    format!("{who}/*")
}

/// The policy with access to `repo` for `who`, a requester of this host: it reads without asking, and pushes to its own
/// branches when one of `approvers` says so. The same text if it has both already. Whatever
/// this cannot do in a safe way is refused, to be written by hand.
pub fn with_access(text: &str, who: &str, repo: &Repo, approvers: &[&str]) -> Result<String, String> {
    let old = Policy::parse(text)?;
    if approvers.is_empty() || !approvers.iter().chain([&who]).all(|name| valid_name(name)) {
        return Err("access needs a requester and somebody who approves its pushes".into());
    }
    let mut rules = Vec::new();
    if old.read(who, repo).is_none() {
        rules.push(serde_json::json!({
            "id": format!("{who} reads {repo}"), "who": who, "can": "git-read", "repos": [repo], "approval": "never",
        }));
    }
    if !old.pushes_to(who, repo) {
        rules.push(serde_json::json!({
        "id": format!("{who} pushes to {repo}"), "who": who, "can": "git-push", "repos": [repo],
        "branches": [own_branches(who)], "approval": "required", "approvers": approvers,
        }));
    }
    // The rules are there, and only the keeper may not know it.
    if rules.is_empty() {
        return Ok(text.to_owned());
    }
    let new_text =
        inserted(text, &rules).ok_or("the rules of the policy are not written as a list with one rule after another")?;
    // The text was changed without understanding all of YAML. This is what makes it safe: the same requesters, the same rules
    // in the same order, and after them only the new ones.
    let new = Policy::parse(&new_text)?;
    let shown = |p: &Policy, count: usize| p.rules.get(..count).map(|rules| format!("{:?} {rules:?}", p.requesters));
    let before = old.rules.len();
    let as_expected = new.rules.len() == before.saturating_add(rules.len())
        && shown(&new, before) == shown(&old, before)
        && new.read(who, repo).is_some()
        && new.pushes_to(who, repo);
    if as_expected { Ok(new_text) } else { Err("the new rules cannot be added to this policy without changing it".into()) }
}

/// The rules after the last one of the list, each in one line: JSON is YAML too.
fn inserted(text: &str, rules: &[serde_json::Value]) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    // A policy that has no rule yet, such as the one of a host that refuses everything.
    if let Some((at, rest)) = lines.iter().enumerate().find_map(|(at, l)| Some((at, without_rules(l)?))) {
        let mut out: Vec<String> = lines.iter().map(|l| (*l).to_owned()).collect();
        let added = [format!("rules:{rest}")].into_iter().chain(rules.iter().map(|rule| format!("  - {rule}")));
        out.splice(at..=at, added);
        return Some(out.join("\n") + "\n");
    }
    let start = lines.iter().position(|l| l.strip_prefix("rules:").is_some_and(blank))?.checked_add(1)?;
    let inside = |line: &&&str| blank(line) || line.starts_with([' ', '-']);
    let length = lines.iter().skip(start).take_while(inside).count();
    let block = lines.get(start..start.checked_add(length)?)?;
    let first = block.iter().find(|l| !blank(l))?;
    let indent = first.strip_suffix(first.trim_start()).filter(|_| first.trim_start().starts_with("- "))?;
    let end = start.checked_add(block.iter().rposition(|l| !blank(l))?)?.checked_add(1)?;
    let mut out: Vec<String> = lines.get(..end)?.iter().map(|l| (*l).to_owned()).collect();
    out.extend(rules.iter().map(|rule| format!("{indent}- {rule}")));
    out.extend(lines.get(end..)?.iter().map(|l| (*l).to_owned()));
    Some(out.join("\n") + "\n")
}

/// What comes after `rules: []`, if that is the line.
fn without_rules(line: &str) -> Option<&str> {
    line.strip_prefix("rules:")?.trim_start().strip_prefix("[]").filter(|rest| blank(rest))
}

/// Nothing, or only a comment.
fn blank(text: &str) -> bool {
    let text = text.trim_start();
    text.is_empty() || text.starts_with('#')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{What, changes};

    const RUN: &str = "  # Everything, with approval.\n  - id: any\n    who: bot\n    can: any\n    run_as: [root]\n    approval: required\n    approvers: [admin]\n";

    fn web() -> Repo {
        "github:example/web".parse().unwrap()
    }

    #[test]
    fn it_adds_reading_and_its_own_branches_and_keeps_the_rest_of_the_text() {
        for (head, tail) in [
            ("version: 1\nrules:\n", ""),
            ("version: 1\nrules: # who may do what\n", "\n# The end\n"),
            ("version: 1\nrules:\n", "requesters:\n  bot:\n    user: bot\n"),
            ("version: 1\nrequesters:\n  bot: {user: bot}\n\nrules:\n", "\n\n"),
        ] {
            let text = format!("{head}{RUN}{tail}");
            let new = with_access(&text, "bot", &web(), &["admin"]).unwrap();
            let kept: Vec<_> = new.lines().filter(|l| !l.contains("github:example/web")).collect();
            assert_eq!(kept, text.lines().collect::<Vec<_>>());
            let (old, new) = (Policy::parse(&text).unwrap(), Policy::parse(&new).unwrap());
            let gained: Vec<_> = changes(&old, &new).into_iter().map(|c| (c.gain, c.what)).collect();
            let (requester, repo) = ("bot".to_owned(), "github:example/web".to_owned());
            let push = What::Push {
                requester: requester.clone(),
                repo: repo.clone(),
                branches: "bot/*".into(),
                approver: "admin".into(),
            };
            assert_eq!(gained.len(), 2);
            assert!(gained.contains(&(true, What::Read { requester, repo })) && gained.contains(&(true, push)));
            for (branch, may) in [("bot/fix", true), ("main", false), ("other/fix", false)] {
                assert_eq!(new.push("bot", &web(), &branch.to_owned().try_into().unwrap()).is_some(), may, "{branch}");
            }
        }
    }

    #[test]
    fn a_policy_without_any_rule_gets_its_first_ones() {
        for rules in ["rules: []", "rules:  [] # nothing yet"] {
            let text = format!("version: 1\n{rules}\nrequesters:\n  bot:\n    user: bot\n");
            let new = with_access(&text, "bot", &web(), &["admin"]).unwrap();
            let policy = Policy::parse(&new).unwrap();
            assert_eq!((policy.rules.len(), policy.pushes_to("bot", &web())), (2, true), "{new}");
            assert_eq!(new.contains("# nothing yet"), rules.contains('#'));
        }
    }

    #[test]
    fn a_second_repository_and_a_repository_that_it_reads_already() {
        let text = with_access(&format!("version: 1\nrules:\n{RUN}"), "bot", &web(), &["admin"]).unwrap();
        assert_eq!(with_access(&text, "bot", &web(), &["admin"]).unwrap(), text, "there is nothing to add");
        let text = with_access(&text, "bot", &"github:example/other".parse().unwrap(), &["admin", "guest"]).unwrap();
        assert_eq!(Policy::parse(&text).unwrap().rules.len(), 5);

        let read = "- { id: r, who: bot, can: git-read, repos: [github:example/web], approval: never }\n";
        let text = with_access(&format!("version: 1\nrules:\n{read}"), "bot", &web(), &["admin"]).unwrap();
        assert_eq!(Policy::parse(&text).unwrap().rules.len(), 2);
    }

    #[test]
    fn what_it_does_not_understand_is_refused() {
        let flow = "version: 1\nrules: [{ id: r, who: bot, can: any, run_as: [root], approval: required, approvers: [admin] }]\n";
        assert!(with_access(flow, "bot", &web(), &["admin"]).unwrap_err().contains("list"));
        let good = format!("version: 1\nrules:\n{RUN}");
        assert!(with_access(&format!("{good}rules:\n{RUN}"), "bot", &web(), &["admin"]).is_err());
        for (who, approvers) in [("bot", vec![]), ("bot", vec!["ad min"]), ("b\n- x", vec!["admin"]), ("", vec!["admin"])] {
            assert!(with_access(&good, who, &web(), &approvers).is_err(), "{who:?}");
        }
    }
}
