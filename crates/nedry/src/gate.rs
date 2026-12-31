//! The gate of a repository: the workflow that does the approved pushes there. See `docs/design.md`.

use nedry_approval::PinnedKey;
use nedry_core::{Repo, hex, sha256};
use nedry_policy::Policy;

const WORKFLOW: &str = include_str!("../gate/gate.yml");
const GATE: &str = include_str!("../gate/gate.sh");
/// Longer than any request waits, and enough for a slow start of the workflow.
const SECONDS: u64 = 900;
/// What comes before the point of a P-256 key in the format of a PEM file.
const SPKI: [u8; 26] = [48, 89, 48, 19, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7, 3, 66, 0];

/// The file for `.github/workflows/nedry.yml`: what the policy allows in that repository, and the passkeys that approve it.
/// Whoever reads the repository reads it, so it has no names and no address of the hub.
pub fn workflow(policy: &Policy, pinned: &[PinnedKey], repo: &Repo, origin: &str, rp_id: &str) -> Result<String, String> {
    let mut rules = Vec::new();
    for (branches, tags, approvers) in policy.push_rules(repo) {
        let keys: Vec<_> = pinned.iter().filter(|k| approvers.contains(&k.approver)).map(|k| pem(&k.es256)).collect();
        if keys.is_empty() {
            return Err(format!("no approver of a rule for {repo} has a passkey here"));
        }
        rules.push(serde_json::json!({ "branches": branches, "tags": tags, "keys": keys }));
    }
    if rules.is_empty() {
        return Err(format!("no rule of the policy lets anybody push to {repo}"));
    }
    let hash = |text: &str| hex(&sha256(&[text.as_bytes()]));
    let settings =
        serde_json::json!({ "origin_sha256": hash(origin), "rp_sha256": hash(rp_id), "seconds": SECONDS, "rules": rules });
    // Inside of quotes of YAML, and never the start of an expression of GitHub.
    let settings = settings.to_string().replace('\'', "''").replace('$', "\\u0024");
    let gate: Vec<_> = GATE.lines().map(|l| if l.is_empty() { String::new() } else { format!("          {l}") }).collect();
    Ok(WORKFLOW.replace("@@GATE@@", &gate.join("\n")).replace("@@SETTINGS@@", &settings))
}

/// The inside of a PEM file, with the usual alphabet.
fn pem(point: &[u8]) -> String {
    let mut text = nedry_core::b64(&[&SPKI[..], point].concat()).replace('-', "+").replace('_', "/");
    while !text.len().is_multiple_of(4) {
        text.push('=');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pinned(approver: &str) -> PinnedKey {
        let es256 = nedry_testkey::SoftKey::new().es256_public();
        PinnedKey { approver: approver.into(), credential_id: "id".into(), es256, mldsa65: Vec::new(), policy: false }
    }
    fn made(rules: &str, pinned: &[PinnedKey]) -> Result<String, String> {
        let policy = Policy::parse(&format!("version: 1\nrules:\n{READ}{rules}")).unwrap();
        workflow(&policy, pinned, &"github:example/web".parse().unwrap(), "https://hub.example", "hub.example")
    }
    const READ: &str =
        "  - { id: read, who: bot, can: git-read, repos: [github:example/web, github:example/other], approval: never }\n";
    const RULE: &str = "  - { id: push, who: bot, can: git-push, repos: [github:example/web], branches: ['bot/*', docs], \
        tags: ['v*'], approval: required, approvers: [admin] }\n";
    const OTHER: &str = "  - { id: other, who: bot, can: git-push, repos: [github:example/other], branches: ['secret/*'], \
        approval: required, approvers: [admin] }\n";

    #[test]
    fn the_workflow_has_the_gate_and_what_the_policy_allows_there() {
        let keys = [pinned("admin"), pinned("guest")];
        let text = made(&format!("{RULE}{OTHER}"), &keys).unwrap();
        assert!(!text.contains("@@") && !text.contains("hub.example") && !text.contains("secret/"));
        let yaml: serde_json::Value = serde_saphyr::from_str(&text).unwrap();
        let push = &yaml["jobs"]["push"];
        let settings: serde_json::Value = serde_json::from_str(push["env"]["SETTINGS"].as_str().unwrap()).unwrap();
        let rule = &settings["rules"][0];
        assert_eq!(rule["branches"], serde_json::json!(["bot/*", "docs"]));
        assert_eq!(rule["tags"], serde_json::json!(["v*"]));
        // Only the passkeys of its approvers.
        assert_eq!(rule["keys"], serde_json::json!([pem(&keys[0].es256)]));
        assert_eq!(settings["rules"].as_array().unwrap().len(), 1);
        // The same script that has the tests, and it is the last thing that runs.
        let last = push["steps"].as_array().unwrap().last().unwrap()["run"].as_str().unwrap();
        assert!(last.trim_end().ends_with(GATE.trim_end()));
        // Nothing that somebody sends is written in a command.
        for step in push["steps"].as_array().unwrap().iter().chain(yaml["jobs"]["part"]["steps"].as_array().unwrap()) {
            assert!(!step["run"].as_str().unwrap_or_default().contains("${{"));
        }
    }

    #[test]
    fn nobody_to_approve_or_nothing_allowed_makes_no_gate() {
        assert!(made(RULE, &[pinned("guest")]).unwrap_err().contains("passkey"));
        assert!(made(OTHER, &[pinned("admin")]).unwrap_err().contains("no rule"));
    }
}
