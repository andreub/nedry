//! What a new policy changes, compared with the active one. Only effective permissions count: the first rule for a
//! requester and a user decides, as in `Policy::decide`. Pure functions: nothing is read or written.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{Can, Policy};

/// One difference. `gain` is true when the new policy allows more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub gain: bool,
    /// Every gain is serious, except reading a repository; a loss never is.
    pub serious: bool,
    pub what: What,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum What {
    /// Appears in or disappears from the rules.
    Requester { name: String },
    /// May now ask, or no longer, to run any command as that user.
    RunAs { requester: String, user: String },
    /// Which account of the host asks with that name.
    Account { requester: String, account: String },
    /// May read that repository without asking.
    Read { requester: String, repo: String },
    /// May ask to push to those branches, and who may approve it.
    Push { requester: String, repo: String, branches: String, approver: String },
    /// Who may approve it.
    Approver { requester: String, user: String, approver: String },
    /// What the command prints leaves this host, through the hub. Only for who asks from another one.
    Output { requester: String, user: String },
}

struct Grant {
    approvers: BTreeSet<String>,
    /// The output goes to another host.
    output: bool,
}

/// What each (requester, user) pair has, as `decide` answers it.
type Grants = BTreeMap<(String, String), Grant>;

fn grants(policy: &Policy) -> Grants {
    let mut grants = Grants::new();
    for rule in policy.rules.iter().filter(|r| r.can == Can::Any) {
        for user in &rule.run_as {
            // The first rule for the pair decides; a later one has no effect.
            grants.entry((rule.label(), user.clone())).or_insert_with(|| Grant {
                approvers: rule.approvers.iter().cloned().collect(),
                output: rule.from.is_some() && rule.return_output.unwrap_or(true),
            });
        }
    }
    grants
}

fn requesters(policy: &Policy) -> BTreeSet<String> {
    policy.rules.iter().map(crate::Rule::label).collect()
}

fn reads(policy: &Policy) -> BTreeSet<(String, String)> {
    let rules = policy.rules.iter().filter(|r| r.can == Can::GitRead);
    rules.flat_map(|r| r.repos.iter().map(|repo| (r.who.clone(), repo.to_string()))).collect()
}

/// No two rules share a branch, so each pattern has only one rule.
fn pushes(policy: &Policy) -> BTreeSet<(String, String, String, String)> {
    let rules = policy.rules.iter().filter(|r| r.can == Can::GitPush);
    let one = |r: &crate::Rule| {
        let mut found = Vec::new();
        for repo in &r.repos {
            let tags = r.tags.iter().map(|t| format!("refs/tags/{}", t.text));
            for branches in r.branches.iter().map(|b| b.text.clone()).chain(tags) {
                for approver in &r.approvers {
                    found.push((r.who.clone(), repo.to_string(), branches.clone(), approver.clone()));
                }
            }
        }
        found
    };
    rules.flat_map(one).collect()
}

fn change(gain: bool, what: What) -> Change {
    Change { gain, serious: gain, what }
}

/// The differences from the active policy to a new one: serious gains first, then other gains, then losses; inside
/// each group by requester, user and approver.
pub fn changes(old: &Policy, new: &Policy) -> Vec<Change> {
    let (before, after) = (grants(old), grants(new));
    let (names_before, names_after) = (requesters(old), requesters(new));
    let mut found = Vec::new();
    for name in names_after.difference(&names_before) {
        found.push(change(true, What::Requester { name: name.clone() }));
    }
    for name in names_before.difference(&names_after) {
        found.push(change(false, What::Requester { name: name.clone() }));
    }
    let output = |requester: &str, user: &str| What::Output { requester: requester.into(), user: user.into() };
    for ((requester, user), grant) in &after {
        let previous = before.get(&(requester.clone(), user.clone()));
        if previous.is_none() {
            found.push(change(true, run_as(requester, user)));
        }
        if grant.output && !previous.is_some_and(|p| p.output) {
            found.push(change(true, output(requester, user)));
        }
        let new = grant.approvers.iter().filter(|a| !previous.is_some_and(|p| p.approvers.contains(*a)));
        found.extend(new.map(|a| change(true, approver(requester, user, a))));
    }
    for ((requester, user), grant) in &before {
        let Some(now) = after.get(&(requester.clone(), user.clone())) else {
            found.push(change(false, run_as(requester, user)));
            continue;
        };
        if grant.output && !now.output {
            found.push(change(false, output(requester, user)));
        }
        found.extend(grant.approvers.difference(&now.approvers).map(|a| change(false, approver(requester, user, a))));
    }
    let (before, after) = (reads(old), reads(new));
    let read = |gain, (requester, repo): &(String, String)| Change {
        gain,
        serious: false,
        what: What::Read { requester: requester.clone(), repo: repo.clone() },
    };
    found.extend(after.difference(&before).map(|r| read(true, r)));
    found.extend(before.difference(&after).map(|r| read(false, r)));
    let (before, after) = (pushes(old), pushes(new));
    let push = |gain, (requester, repo, branches, approver): &(String, String, String, String)| {
        let (requester, repo) = (requester.clone(), repo.clone());
        change(gain, What::Push { requester, repo, branches: branches.clone(), approver: approver.clone() })
    };
    found.extend(after.difference(&before).map(|p| push(true, p)));
    found.extend(before.difference(&after).map(|p| push(false, p)));
    found.sort_by(|a, b| order(a).cmp(&order(b)));
    found
}

/// The same for `requesters.yaml`: the account of each requester, by name. Another account is a loss and a gain.
pub fn account_changes(old: &BTreeMap<String, String>, new: &BTreeMap<String, String>) -> Vec<Change> {
    let gone = |a: &BTreeMap<String, String>, b: &BTreeMap<String, String>, gain| {
        a.iter()
            .filter(|(name, account)| b.get(*name) != Some(*account))
            .map(|(name, account)| change(gain, What::Account { requester: name.clone(), account: account.clone() }))
            .collect::<Vec<_>>()
    };
    [gone(new, old, true), gone(old, new, false)].concat()
}

fn run_as(requester: &str, user: &str) -> What {
    What::RunAs { requester: requester.into(), user: user.into() }
}

fn approver(requester: &str, user: &str, approver: &str) -> What {
    What::Approver { requester: requester.into(), user: user.into(), approver: approver.into() }
}

/// Sort key: the group (serious gain, other gain, loss), then requester, user and approver.
fn order(c: &Change) -> (u8, &str, &str, &str) {
    let group = match (c.gain, c.serious) {
        (true, true) => 0,
        (true, false) => 1,
        (false, _) => 2,
    };
    let (requester, user, approver) = match &c.what {
        What::Requester { name } => (name.as_str(), "", ""),
        What::Read { requester, repo } => (requester.as_str(), "", repo.as_str()),
        What::Push { requester, repo, branches, .. } => (requester.as_str(), repo.as_str(), branches.as_str()),
        What::RunAs { requester, user } | What::Output { requester, user } => (requester.as_str(), user.as_str(), ""),
        What::Account { requester, account } => (requester.as_str(), "", account.as_str()),
        What::Approver { requester, user, approver } => (requester.as_str(), user.as_str(), approver.as_str()),
    };
    (group, requester, user, approver)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The demonstration of the project page must not say something else than a host.
    #[test]
    fn the_site_shows_what_a_host_computes() {
        for page in [include_str!("../../../site/index.html"), include_str!("../../../site/es/index.html")] {
            let data = page.split(r#"id="pol-data">"#).nth(1).unwrap().split("</script>").next().unwrap();
            let data: serde_json::Value = serde_json::from_str(data).unwrap();
            let policy = |v: &serde_json::Value| Policy::parse(v["policy"].as_str().unwrap()).unwrap();
            let accounts = |v: &serde_json::Value| -> BTreeMap<String, String> {
                policy(v).requesters.unwrap().into_iter().map(|(name, one)| (name, one.user)).collect()
            };
            let scenarios = data["scenarios"].as_array().unwrap();
            assert_eq!(scenarios.len(), 3);
            for one in scenarios {
                // As `compare` of nedryd does.
                let mut all = account_changes(&accounts(&data), &accounts(one));
                all.extend(changes(&policy(&data), &policy(one)));
                all.sort_by_key(|c| !c.gain);
                let real: Vec<_> = all
                    .into_iter()
                    .map(|c| {
                        let mut shown = serde_json::to_value(c.what).unwrap();
                        shown["gain"] = c.gain.into();
                        shown
                    })
                    .collect();
                assert_eq!(serde_json::Value::from(real), one["changes"]);
            }
        }
    }

    #[test]
    fn branches_that_can_be_pushed() {
        let policy = |branches: &str, approvers: &str| {
            let read = "  - id: r\n    who: bot\n    can: git-read\n    repos: [\"github:a/b\"]\n    approval: never\n";
            let push = "  - id: p\n    who: bot\n    can: git-push\n    repos: [\"github:a/b\"]\n    approval: required\n";
            let rest = format!("    branches: [{branches}]\n    approvers: [{approvers}]\n");
            Policy::parse(&format!("version: 1\nrules:\n{read}{push}{rest}")).unwrap()
        };
        let push = |gain, branches: &str, approver: &str| Change {
            gain,
            serious: gain,
            what: What::Push {
                requester: "bot".into(),
                repo: "github:a/b".into(),
                branches: branches.into(),
                approver: approver.into(),
            },
        };
        let old = policy("\"bot/*\"", "admin");
        assert_eq!(changes(&old, &policy("\"*\"", "admin")), [push(true, "*", "admin"), push(false, "bot/*", "admin")]);
        assert_eq!(changes(&old, &policy("\"bot/*\"", "admin, other")), [push(true, "bot/*", "other")]);
        assert_eq!(changes(&old, &old), []);
    }

    #[test]
    fn repositories_that_can_be_read() {
        let policy = |repos: &str| {
            let rule = format!("  - id: r\n    who: bot\n    can: git-read\n    repos: [{repos}]\n    approval: never\n");
            Policy::parse(&format!("version: 1\nrules:\n{rule}")).unwrap()
        };
        let (old, new) = (policy("\"github:a/b\", \"github:a/c\""), policy("\"github:A/B\", \"github:a/d\""));
        let read =
            |gain, repo: &str| Change { gain, serious: false, what: What::Read { requester: "bot".into(), repo: repo.into() } };
        assert_eq!(changes(&old, &new), [read(true, "github:a/d"), read(false, "github:a/c")]);
        assert_eq!(changes(&old, &old), []);
    }

    #[test]
    fn another_account_behind_the_same_name_is_a_gain() {
        let map = |list: &[(&str, &str)]| list.iter().map(|(a, b)| ((*a).to_owned(), (*b).to_owned())).collect();
        let account = |gain, requester: &str, account: &str| {
            change(gain, What::Account { requester: requester.into(), account: account.into() })
        };
        let old: BTreeMap<_, _> = map(&[("bot", "bot"), ("ci", "ci")]);
        assert_eq!(account_changes(&old, &old), []);
        assert_eq!(
            account_changes(&old, &map(&[("bot", "mallory")])),
            [account(true, "bot", "mallory"), account(false, "bot", "bot"), account(false, "ci", "ci")]
        );
    }
    use crate::Decision;

    fn rule(id: &str, who: &str, users: &[&str], approvers: &[&str]) -> String {
        format!(
            "  - id: {id}\n    who: {who}\n    can: any\n    run_as: [{}]\n    approval: required\n    approvers: [{}]\n",
            users.join(", "),
            approvers.join(", ")
        )
    }

    fn policy(rules: &[String]) -> Policy {
        let body = if rules.is_empty() { "rules: []\n".to_owned() } else { format!("rules:\n{}", rules.concat()) };
        Policy::parse(&format!("version: 1\n{body}")).unwrap()
    }

    fn gain(what: What) -> Change {
        Change { gain: true, serious: true, what }
    }

    fn loss(what: What) -> Change {
        Change { gain: false, serious: false, what }
    }

    fn requester(name: &str) -> What {
        What::Requester { name: name.into() }
    }

    fn base() -> Vec<String> {
        vec![rule("bot-root", "bot", &["root"], &["admin"])]
    }

    /// It has to be seen before signing: the output of what runs here would leave this host.
    #[test]
    fn output_that_starts_to_leave_the_host_is_a_gain() {
        let far = |more: &str| {
            policy(&[rule("a", "bot", &["root"], &["admin"]).replace("can: any", &format!("can: any\n    from: host-a{more}"))])
        };
        let (kept, sent) = (far("\n    return_output: false"), far(""));
        let output = || What::Output { requester: "bot@host-a".into(), user: "root".into() };
        assert_eq!(changes(&kept, &sent), [gain(output())]);
        assert_eq!(changes(&sent, &kept), [loss(output())]);
        assert!(changes(&sent, &far("\n    return_output: true")).is_empty());
        assert!(changes(&policy(&[]), &sent).contains(&gain(output())));
        assert!(!changes(&policy(&[]), &kept).contains(&gain(output())));
        // The first rule decides, so a later one changes nothing.
        let later = rule("b", "bot", &["root"], &["admin"]).replace("can: any", "can: any\n    from: host-a");
        let first =
            rule("a", "bot", &["root"], &["admin"]).replace("can: any", "can: any\n    from: host-a\n    return_output: false");
        assert!(changes(&kept, &policy(&[first, later])).is_empty());
    }

    #[test]
    fn the_same_policy_gives_nothing() {
        let p = policy(&base());
        assert!(changes(&p, &p).is_empty());
        assert!(changes(&policy(&[]), &policy(&[])).is_empty());
    }

    #[test]
    fn renamed_and_reordered_rules_give_nothing() {
        let old = policy(&[rule("a", "bot", &["root"], &["admin", "other"]), rule("b", "web", &["deploy"], &["admin"])]);
        let new = policy(&[rule("z", "web", &["deploy"], &["admin"]), rule("y", "bot", &["root"], &["other", "admin"])]);
        assert!(changes(&old, &new).is_empty());
        assert!(changes(&new, &old).is_empty());
    }

    #[test]
    fn a_shadowed_rule_gives_nothing_until_the_shadow_goes() {
        let mut shadowed = base();
        shadowed.push(rule("bot-root-again", "bot", &["root"], &["other"]));
        let (plain, with_shadow) = (policy(&base()), policy(&shadowed));
        assert!(changes(&plain, &with_shadow).is_empty());
        assert!(changes(&with_shadow, &plain).is_empty());

        let only_shadow = policy(&[rule("bot-root-again", "bot", &["root"], &["other"])]);
        assert_eq!(
            changes(&with_shadow, &only_shadow),
            vec![
                gain(What::Approver { requester: "bot".into(), user: "root".into(), approver: "other".into() }),
                loss(What::Approver { requester: "bot".into(), user: "root".into(), approver: "admin".into() }),
            ]
        );
    }

    #[test]
    fn a_new_requester_gains_everything_it_is_given() {
        let mut more = base();
        more.push(rule("reviewer-web", "reviewer", &["web"], &["other"]));
        assert_eq!(
            changes(&policy(&base()), &policy(&more)),
            vec![
                gain(requester("reviewer")),
                gain(What::RunAs { requester: "reviewer".into(), user: "web".into() }),
                gain(What::Approver { requester: "reviewer".into(), user: "web".into(), approver: "other".into() }),
            ]
        );
    }

    #[test]
    fn a_new_user_and_a_new_approver_are_gains() {
        let user = policy(&[base(), vec![rule("bot-www", "bot", &["www-data"], &["admin"])]].concat());
        assert_eq!(
            changes(&policy(&base()), &user),
            vec![
                gain(What::RunAs { requester: "bot".into(), user: "www-data".into() }),
                gain(What::Approver { requester: "bot".into(), user: "www-data".into(), approver: "admin".into() }),
            ]
        );
        let approver = policy(&[rule("bot-root", "bot", &["root"], &["admin", "other"])]);
        assert_eq!(
            changes(&policy(&base()), &approver),
            vec![gain(What::Approver { requester: "bot".into(), user: "root".into(), approver: "other".into() })]
        );
    }

    #[test]
    fn losses_are_not_serious() {
        let old = policy(&[
            rule("bot-root", "bot", &["root", "www-data"], &["admin", "other"]),
            rule("reviewer-web", "reviewer", &["web"], &["other"]),
        ]);
        let new = policy(&[rule("bot-root", "bot", &["root"], &["admin"])]);
        assert_eq!(
            changes(&old, &new),
            vec![
                loss(What::Approver { requester: "bot".into(), user: "root".into(), approver: "other".into() }),
                // A pair that disappears reports only its user, not each approver.
                loss(What::RunAs { requester: "bot".into(), user: "www-data".into() }),
                loss(requester("reviewer")),
                loss(What::RunAs { requester: "reviewer".into(), user: "web".into() }),
            ]
        );
    }

    /// A small generator from a counter, so that the test needs no random number crate.
    fn generated(seed: u64) -> Vec<String> {
        const REQUESTERS: [&str; 3] = ["bot", "reviewer", "web"];
        const USERS: [&[&str]; 7] = [
            &["root"],
            &["www-data"],
            &["deploy"],
            &["root", "www-data"],
            &["root", "deploy"],
            &["www-data", "deploy"],
            &["root", "www-data", "deploy"],
        ];
        const APPROVERS: [&[&str]; 7] = [
            &["admin"],
            &["other"],
            &["third"],
            &["admin", "other"],
            &["admin", "third"],
            &["other", "third"],
            &["admin", "other", "third"],
        ];
        let mut state = seed.wrapping_add(1).wrapping_mul(6_364_136_223_846_793_005);
        let mut pick = |n: usize| {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(state >> 33).unwrap_or(0).checked_rem(n).unwrap_or(0)
        };
        let count = pick(4);
        (0..count)
            .map(|i| {
                let who = REQUESTERS.get(pick(3)).copied().unwrap_or("bot");
                let users = USERS.get(pick(7)).copied().unwrap_or(&["root"]);
                let approvers = APPROVERS.get(pick(7)).copied().unwrap_or(&["admin"]);
                rule(&format!("r{i}"), who, users, approvers)
            })
            .collect()
    }

    fn effective(p: &Policy, who: &str, user: &str) -> Option<BTreeSet<String>> {
        match p.decide(&nedry_core::Requester::local(1002, who.into()), user) {
            Decision::Required { approvers, .. } => Some(approvers.into_iter().collect()),
            Decision::Refused => None,
        }
    }

    /// (gain, requester, user) of each RunAs change.
    fn run_as_of(list: &[Change]) -> Vec<(bool, String, String)> {
        let mut found: Vec<_> = list
            .iter()
            .filter_map(|c| match &c.what {
                What::RunAs { requester, user } => Some((c.gain, requester.clone(), user.clone())),
                _ => None,
            })
            .collect();
        found.sort();
        found
    }

    #[test]
    fn changes_are_empty_exactly_when_the_decisions_are_the_same() {
        let mut kinds = Vec::new();
        for seed in 0..600_u64 {
            let first = generated(seed.wrapping_mul(2));
            // Three kinds of pair: the same rules; the same rules renamed and reversed; a new policy.
            let second = match seed.checked_rem(3) {
                Some(0) => first.clone(),
                Some(1) => first.iter().rev().map(|r| r.replacen("  - id: ", "  - id: renamed-", 1)).collect(),
                _ => generated(seed.wrapping_mul(2).wrapping_add(1)),
            };
            let (a, b) = (policy(&first), policy(&second));
            let mut equal = true;
            for who in ["bot", "reviewer", "web"] {
                for user in ["root", "www-data", "deploy"] {
                    equal &= effective(&a, who, user) == effective(&b, who, user);
                }
            }
            assert_eq!(changes(&a, &b).is_empty(), equal, "seed {seed}");
            let forward = run_as_of(&changes(&a, &b));
            let mut backward: Vec<_> = run_as_of(&changes(&b, &a)).into_iter().map(|(g, r, u)| (!g, r, u)).collect();
            backward.sort();
            assert_eq!(forward, backward, "seed {seed}");
            kinds.push(equal);
        }
        let same = kinds.iter().filter(|e| **e).count();
        let different = kinds.iter().filter(|e| !**e).count();
        assert!(same > 20 && different > 20, "the generator must give both kinds: {same} and {different}");
    }
}
