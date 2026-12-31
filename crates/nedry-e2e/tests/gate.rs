//! The gate of a repository, against a real Git server in a folder. GitHub is not here: what it adds is the token of the run.

use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use nedry_core::{Branch, Commit, Look, PUSH_CONTEXT, PendingPush, PushFacts, Requester, b64, hex, sha256, unb64};
use nedry_testkey::{Forge, SoftKey};
use serde_json::{Value, json};

const ORIGIN: &str = "https://hub.example";
const RP: &str = "hub.example";
/// What comes before the point of a P-256 key in the format of a PEM file.
const SPKI: [u8; 26] = [48, 89, 48, 19, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7, 3, 66, 0];

struct Place {
    dir: PathBuf,
    admin: SoftKey,
    guest: SoftKey,
    main: String,
    new: String,
    pack: Vec<u8>,
}

/// An answer that was tampered with in one way.
#[derive(Default)]
struct Bad<'a> {
    request: Option<&'a dyn Fn(Vec<u8>) -> Vec<u8>>,
    pack: Option<Vec<u8>>,
    forge: Forge,
    from: Option<&'a str>,
    signer: Option<&'a SoftKey>,
    /// GitHub does it, or not, and the answer is lost.
    lost: bool,
}

fn sh(dir: &Path, script: &str) -> Vec<u8> {
    let done = Command::new("bash").args(["-euc", script]).current_dir(dir).output().unwrap();
    assert!(done.status.success(), "{script}: {}", String::from_utf8_lossy(&done.stderr));
    done.stdout
}
fn line(dir: &Path, script: &str) -> String {
    String::from_utf8(sh(dir, script)).unwrap().trim().to_owned()
}
fn pem(key: &SoftKey) -> String {
    let der = [&SPKI[..], &key.es256_public()].concat();
    // The usual alphabet, not the one of addresses.
    let text = b64(&der).replace('-', "+").replace('_', "/");
    format!("{text}{}", "=".repeat((4 - text.len() % 4) % 4))
}
fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

impl Place {
    fn new(name: &str) -> Place {
        let dir = std::env::temp_dir().join(format!("nedry-gate-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        sh(
            &dir,
            "git config --file who user.name bot; git config --file who user.email bot@example.invalid
            git init -q --bare -b main server.git; git init -q -b main work; cd work; export GIT_CONFIG_GLOBAL=$PWD/../who
            echo one >a; git add a; git commit -qm one; git push -q ../server.git main
            echo two >a; git commit -qam two",
        );
        let (main, new) = (line(&dir, "git -C work rev-parse HEAD^"), line(&dir, "git -C work rev-parse HEAD"));
        let pack = sh(&dir, "cd work; printf '%s\\n^%s\\n' $(git rev-parse HEAD HEAD^) | git pack-objects --revs --stdout -q");
        Place { dir, admin: SoftKey::new(), guest: SoftKey::new(), main, new, pack }
    }
    fn at(&self, name: &str) -> String {
        line(&self.dir, &format!("git -C server.git rev-parse -q --verify {name} || true"))
    }
    fn push(&self, branch: &str, old: Option<&str>, new: Option<&str>) -> Vec<u8> {
        let commit = |c: &str| serde_json::from_value::<Commit>(json!(c)).unwrap();
        let facts = PushFacts {
            host: "host-a".into(),
            requester: Requester { name: "bot".into(), uid: Some(1000), from: None },
            repo: "github:example/web".parse().unwrap(),
            branch: serde_json::from_value::<Branch>(json!(branch)).unwrap(),
            old: old.map(commit),
            new: new.map(commit),
            pack_sha256: hex(&sha256(&[self.pack_of(new)])),
            pack_bytes: self.pack_of(new).len() as u64,
            look: serde_json::from_value::<Look>(json!({ "commits": [], "commits_total": 0, "files": [], "files_total": 0,
                "advances": true, "older_missing": false, "workflows": false }))
            .unwrap(),
            reason: "Corrección \"de\" <b>la</b> \\ página\t🦖\u{7f}\u{2028}".into(),
            pull_request: false,
            rule: "push".into(),
            now: now(),
        };
        PendingPush::new(facts).unwrap().bytes().to_vec()
    }
    fn pack_of(&self, new: Option<&str>) -> &[u8] {
        if new.is_some() { &self.pack } else { &[] }
    }
    /// Whether it pushed, and what it said.
    fn gate(&self, request: Vec<u8>, bad: Bad) -> (bool, String) {
        let deletes = serde_json::from_slice::<Value>(&request).is_ok_and(|r| r["new"].is_null());
        let forge = Forge {
            challenge: bad.forge.challenge.clone().or_else(|| Some(nedry_core::challenge(PUSH_CONTEXT, &request))),
            ..bad.forge
        };
        let answer = bad.signer.unwrap_or(&self.admin).sign(&request, ORIGIN, RP, &forge);
        let run = self.dir.join("run");
        let _ = std::fs::remove_dir_all(&run);
        std::fs::create_dir(&run).unwrap();
        let write = |name: &str, bytes: &[u8]| std::fs::write(run.join(name), bytes).unwrap();
        write("request", &bad.request.map_or_else(|| request.clone(), |f| f(request.clone())));
        write("client", &unb64(&answer.client_data).unwrap());
        write("auth", &unb64(&answer.authenticator_data).unwrap());
        write("sig", &unb64(&answer.es256).unwrap());
        write("pack", &bad.pack.unwrap_or_else(|| if deletes { Vec::new() } else { self.pack.clone() }));
        let settings = json!({ "origin_sha256": hex(&sha256(&[ORIGIN.as_bytes()])), "rp_sha256": hex(&sha256(&[RP.as_bytes()])), "seconds": 900, "rules": [
            { "branches": ["bot/*", "docs"], "keys": [pem(&self.admin)] },
            { "branches": ["guest/*"], "tags": ["v*"], "keys": [pem(&self.guest), pem(&self.admin)] },
        ]});
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../nedry/gate/gate.sh");
        let mut path = std::env::var("PATH").unwrap();
        if bad.lost {
            let git = line(&self.dir, "command -v git");
            std::fs::create_dir(run.join("bin")).unwrap();
            write("bin/git", format!("#!/bin/sh\n{git} \"$@\" || exit\n[ \"$1\" != push ]\n").as_bytes());
            sh(&run, "chmod 755 bin/git");
            path = format!("{}:{path}", run.join("bin").display());
        }
        let done = Command::new("bash")
            .arg(script)
            .env_clear()
            .env("PATH", path)
            .env("HOME", &run)
            .env("SETTINGS", settings.to_string())
            // As GitHub says it: with the capital letters that its owner chose.
            .env("REPO", "Example/Web")
            .env("MAIN", "main")
            .env("REF", bad.from.unwrap_or("refs/heads/main"))
            .env("REMOTE", self.dir.join("server.git"))
            .current_dir(&run)
            .stdin(Stdio::null())
            .process_group(0)
            .output()
            .unwrap();
        let said = [done.stdout, done.stderr].concat();
        (done.status.success(), String::from_utf8_lossy(&said).into_owned())
    }
}
impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn change(request: &[u8], field: &str, value: Value) -> Vec<u8> {
    let mut request: Value = serde_json::from_slice(request).unwrap();
    request[field] = value;
    serde_json::to_vec(&request).unwrap()
}

#[test]
#[ignore = "needs git and jq: ./dev.sh --systemd"]
fn it_does_the_push_that_was_approved() {
    let p = Place::new("good");
    let (main, new) = (p.main.as_str(), p.new.as_str());
    let good = |request: Vec<u8>, signer: &SoftKey| {
        let (ok, said) = p.gate(request, Bad { signer: Some(signer), ..Bad::default() });
        assert!(ok, "{said}");
    };
    good(p.push("bot/fix", None, Some(new)), &p.admin);
    assert_eq!(p.at("refs/heads/bot/fix"), new);
    // Each rule has its own approvers.
    good(p.push("guest/fix", None, Some(new)), &p.guest);
    good(p.push("guest/other", None, Some(new)), &p.admin);
    // A branch that is there already moves on.
    sh(&p.dir, "git -C server.git branch docs main");
    good(p.push("docs", Some(main), Some(new)), &p.admin);
    assert_eq!(p.at("refs/heads/docs"), new);
    good(p.push("refs/tags/v1", None, Some(new)), &p.guest);
    assert_eq!(p.at("refs/tags/v1"), new);
    good(p.push("bot/fix", Some(new), None), &p.admin);
    assert_eq!(p.at("refs/heads/bot/fix"), "");
    // It was done, and the answer was lost.
    let lost = || Bad { lost: true, ..Bad::default() };
    assert!(p.gate(p.push("bot/lost", None, Some(new)), lost()).0);
    assert_eq!(p.at("refs/heads/bot/lost"), new);
    assert!(p.gate(p.push("bot/lost", Some(new), None), lost()).0);
    assert_eq!(p.at("refs/heads/bot/lost"), "");
    assert_eq!(p.at("refs/heads/main"), main);
}

#[test]
#[ignore = "needs git and jq: ./dev.sh --systemd"]
fn it_refuses_everything_else_and_says_why() {
    let p = Place::new("bad");
    let (main, new) = (p.main.as_str(), p.new.as_str());
    let before = line(&p.dir, "git -C server.git for-each-ref");
    let ok = p.push("bot/fix", None, Some(new));
    let refused = |name: &str, request: Vec<u8>, bad: Bad, why: &str| {
        let (done, said) = p.gate(request, bad);
        assert!(!done && said.contains(why), "{name}: {said}");
        assert_eq!(line(&p.dir, "git -C server.git for-each-ref"), before, "{name}");
    };
    let forge = |forge: Forge| Bad { forge, ..Bad::default() };
    let edit = |f: &'static dyn Fn(Vec<u8>) -> Vec<u8>| Bad { request: Some(f), ..Bad::default() };

    // Signed by the right person, and still not possible.
    refused("main", p.push("main", Some(main), Some(new)), Bad::default(), "only changes through a pull request");
    refused("main, deleted", p.push("main", Some(main), None), Bad::default(), "only changes through a pull request");
    refused("a branch of nobody", p.push("other", None, Some(new)), Bad::default(), "not one of the allowed");
    refused("a longer name", p.push("docs2", None, Some(new)), Bad::default(), "not one of the allowed");
    refused("a tag as a branch", p.push("v1", None, Some(new)), Bad::default(), "not one of the allowed");
    refused("a branch as a tag", p.push("refs/tags/bot/fix", None, Some(new)), Bad::default(), "not one of the allowed");
    refused("main by its long name", change(&ok, "branch", json!("refs/heads/main")), Bad::default(), "not a branch");
    refused("main with a line more", change(&ok, "branch", json!("main\n")), Bad::default(), "only changes through");
    refused("a strange name", change(&ok, "branch", json!("bot/a b")), Bad::default(), "not the name of a branch");
    refused("an option", change(&ok, "branch", json!("bot/x:refs/heads/main")), Bad::default(), "not the name of a branch");
    refused(
        "a moved tag",
        change(&p.push("refs/tags/v1", None, Some(new)), "old", json!(main)),
        Bad::default(),
        "a tag is not moved",
    );
    refused("nothing", change(&change(&ok, "new", Value::Null), "old", Value::Null), Bad::default(), "not a commit");
    refused("not a commit", change(&ok, "new", json!("HEAD")), Bad::default(), "not a commit");
    refused("another repository", change(&ok, "repo", json!("github:example/other")), Bad::default(), "another repository");
    refused("another version", change(&ok, "v", json!(2)), Bad::default(), "another version");
    refused("a branch that is not there", p.push("bot/fix", Some(main), Some(new)), Bad::default(), "GitHub refused it");

    // The time.
    refused("old", change(&ok, "expires_at", json!(now() - 301)), Bad::default(), "too old");
    refused("for a day", change(&ok, "expires_at", json!(now() + 86_400)), Bad::default(), "lasts too long");
    refused("no end", change(&ok, "expires_at", json!("never")), Bad::default(), "has no end");

    // The signature.
    refused("a stranger", ok.clone(), Bad { signer: Some(&SoftKey::new()), ..Bad::default() }, "not signed by an approver");
    refused("the approver of others", ok.clone(), Bad { signer: Some(&p.guest), ..Bad::default() }, "not signed by an approver");
    refused("a locked passkey", ok.clone(), forge(Forge { flags: Some(1), ..Forge::default() }), "nobody unlocked");
    refused(
        "another page",
        ok.clone(),
        forge(Forge { origin: Some("https://evil.example"), ..Forge::default() }),
        "on another page",
    );
    refused("another site", ok.clone(), forge(Forge { rp_id: Some("evil.example"), ..Forge::default() }), "another site");
    refused("inside of a page", ok.clone(), forge(Forge { cross_origin: true, ..Forge::default() }), "did not sign");
    refused("a new passkey", ok.clone(), forge(Forge { kind: Some("webauthn.create"), ..Forge::default() }), "did not sign");
    let command = nedry_core::challenge(nedry_core::APPROVE_CONTEXT, &ok);
    refused(
        "a signature for a command",
        ok.clone(),
        forge(Forge { challenge: Some(command), ..Forge::default() }),
        "did not sign",
    );

    // Changed after it was signed.
    refused("another branch", ok.clone(), edit(&|r| change(&r, "branch", json!("bot/other"))), "did not sign");
    refused("a field twice", ok.clone(), edit(&|r| [&b"{\"branch\":\"bot/a\","[..], &r[1..]].concat()), "not in the form");
    let group = |r: Vec<u8>| [&b"{\"branch\":{\"a\":1},"[..], &r[1..]].concat();
    refused("a field twice, once as a group", ok.clone(), Bad { request: Some(&group), ..Bad::default() }, "not in the form");
    refused("two requests", ok.clone(), edit(&|r| [&r[..], b"\n", &r[..]].concat()), "not in the form");
    refused("not JSON", ok.clone(), edit(&|_| b"no".to_vec()), "not in the form");
    refused("another pack", ok.clone(), Bad { pack: Some(b"PACK".to_vec()), ..Bad::default() }, "not the one that was approved");
    // From a branch, where somebody could have written another gate.
    refused("another workflow", ok, Bad { from: Some("refs/heads/bot/x"), ..Bad::default() }, "only the workflow of the main");
}
