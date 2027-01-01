//! `nedry install`, `verify` and `uninstall` on a system with systemd and a real hub:
//! `./dev.sh --systemd cargo test -p nedry-e2e --test install -- --ignored`.

mod common;

use std::path::Path;
use std::process::Command;
use std::time::Instant;

use common::*;

/// Output of a shell line, with its errors, and if it went well.
fn sh(line: &str) -> (bool, String) {
    let out = Command::new("sh").args(["-c", line]).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr))
}

fn ok(line: &str) -> String {
    let (good, text) = sh(line);
    assert!(good, "{line}\n{text}");
    text
}

/// It must fail, and say why.
fn refused(line: &str, why: &str) {
    let (good, text) = sh(line);
    assert!(!good && text.contains(why), "{line}\n{text}");
}

fn main_pid() -> String {
    ok("systemctl show -p MainPID --value nedryd")
}

const NOTHING: &str = "test ! -e /etc/nedry && test ! -e /usr/local/bin/nedry && test ! -e /etc/systemd/system/nedryd.service && test ! -e /usr/local/sbin/nedry-update && test ! -e /var/lib/nedry-update && ! id nedry-notify && ! id nedry-updates && test ! -e /etc/nedry-updates.conf && test ! -e /usr/local/bin/nedry-updates && test ! -e /var/lib/nedry-updates";

#[test]
#[ignore = "needs systemd"]
fn a_host_from_nothing_to_nothing() {
    let w = World::with(Setup { list: true, ..Setup::default() });
    w.on_443();
    let dir = w.dir.display().to_string();
    let (bin, hub) = (format!("{dir}/pkg/nedry"), NAME);
    ok(&format!(
        "echo 127.0.0.1 {NAME} >> /etc/hosts; mkdir -p /etc/ssl/certs; cat {dir}/cert.pem >> /etc/ssl/certs/ca-certificates.crt"
    ));
    ok("id bot || useradd --uid 1002 bot; id reviewer || useradd --uid 1003 reviewer");
    ok(&format!(
        "mkdir -p {dir}/pkg {dir}/mine; cp {} {} {dir}/pkg/",
        binary("nedry").display(),
        binary("nedry-notify").display()
    ));
    let policy = |text: &str| std::fs::write(w.dir.join("mine/policy.yaml"), text).unwrap();
    let requesters = |text: &str| std::fs::write(w.dir.join("mine/requesters.yaml"), text).unwrap();
    let install = format!("{bin} install --name host-c --hub {hub} --config {dir}/mine");

    // What is wrong is said before anything changes.
    policy(POLICY);
    requesters("bot:\n  user: nobody-here\n");
    refused(&install, "requesters.yaml: bot: user not found");
    requesters("bot:\n  user: bot\nreviewer:\n  user: reviewer\n");
    policy(&POLICY.replacen("approval: required", "approval: never", 1));
    refused(&install, "policy.yaml");
    policy(POLICY);
    // The requesters in the policy and in their own file: one or the other.
    policy(&POLICY.replacen("rules:\n", "requesters:\n  bot:\n    user: bot\nrules:\n", 1));
    refused(&install, "leave only one");
    policy(POLICY);
    refused(&format!("{bin} install --config {dir}/mine"), "--name and --hub");
    refused(&format!("{bin} install --name 'x;y' --hub {hub}"), "lowercase");
    refused(&format!("{bin} install --name host-c --hub 'a.b/$(id)'"), "not the name of a hub");
    refused(&format!("setpriv --reuid 1002 --regid 1002 --clear-groups {} install", binary("nedry").display()), "only root");
    assert!(ok(&format!("{install} --dry-run")).contains("new:     /etc/nedry/policy.yaml"));
    // The files that people copy.
    let example = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/host");
    // The example is one file: the requesters are in its policy.
    let shown = ok(&format!("{bin} install --name host-c --hub {hub} --config {example} --dry-run"));
    assert!(shown.contains("policy.yaml") && !shown.contains("requesters.yaml"), "{shown}");
    ok(NOTHING);

    let text = ok(&install);
    let code = ok("nedry host").trim().to_owned();
    assert!(
        text.contains(&format!("nedry-hub host accept host-c {code}")) && text.contains("sudo nedry approver add admin"),
        "{text}"
    );
    ok(&format!("cmp {dir}/mine/policy.yaml /etc/nedry/policy.yaml; systemctl is-active nedryd && systemctl is-enabled nedryd"));
    // Notifications are installed but off.
    assert_ne!(ok("systemctl is-active nedry-notify || true").trim(), "active");

    let (good, text) = sh("nedry verify");
    assert!(
        !good && text.contains("has not accepted this host") && text.contains("no passkey yet: sudo nedry approver add admin"),
        "{text}"
    );
    assert_eq!(text.matches("FAIL").count(), 2, "{text}");
    let hub = format!("NEDRY_HUB_CONFIG={dir}/hub.yaml {}", binary("nedry-hub").display());
    // The phone adds it: one yes, and both sides know each other.
    assert_eq!(w.register(&w.key), 200);
    let terminal = Terminal::start(Path::new("/usr/local/bin/nedry"), Path::new("/etc/nedry"), &[]);
    assert_eq!(w.pair(&terminal.secret, &w.key), 200);
    let (good, said) = terminal.end();
    assert!(good, "{said}");
    assert!(ok(&format!("{hub} host list")).contains("accepted  host-c"));
    let text = ok("nedry verify");
    assert!(text.contains("bot can ask") && text.contains("bot cannot ask as reviewer"), "{text}");

    // It works, from the request to root.
    let ask = |args: &[&str]| {
        let start = Instant::now();
        while !ok("journalctl -u nedryd --no-pager").contains("ready") {
            assert!(start.elapsed() < PATIENCE);
        }
        let mut c = w.nedry("host-a", "bot", BOT, args);
        Asked::wait(c.env("NEDRY_SOCKET", "/run/nedry/r/bot.sock").spawn().unwrap())
    };
    let approve = |asked: &Asked| {
        w.approve(&asked.id);
    };
    w.has_stream("host-c");
    let asked = ask(&["--", "id", "-u"]);
    approve(&asked);
    assert_eq!(asked.end().stdout, "0\n");

    // Again: nothing changes and it does not restart. A policy is used without a restart.
    let (pid, token) = (main_pid(), ok("sha256sum /etc/nedry/hub-token /etc/nedry/approvers.yaml"));
    // An old host with its two files: an update without --config does not touch them.
    let both = ok("sha256sum /etc/nedry/policy.yaml /etc/nedry/requesters.yaml");
    let text = ok(&format!("{bin} install"));
    assert!(!text.contains("changed:") && !text.contains("new:") && main_pid() == pid, "{text}");
    assert_eq!(ok("sha256sum /etc/nedry/policy.yaml /etc/nedry/requesters.yaml"), both);
    policy(&POLICY.replacen("[root, www-data]", "[www-data]", 1));
    let text = ok(&install);
    assert!(text.contains("changed: /etc/nedry/policy.yaml") && text.contains("-    run_as: [root, www-data]"), "{text}");
    assert_eq!(main_pid(), pid);
    let end = w.nedry("host-a", "bot", BOT, &["--", "id"]).env("NEDRY_SOCKET", "/run/nedry/r/bot.sock").output().unwrap();
    assert_eq!(end.status.code(), Some(nedry_core::EXIT_REFUSED));
    refused(&format!("{bin} install --name other"), "already host-c");
    refused(&format!("{bin} install --hub hub.example.net"), "already host-c");

    // The requesters move into the policy: requesters.yaml goes, and the daemon does not restart.
    let one = POLICY.replacen("[root, www-data]", "[www-data]", 1).replacen(
        "rules:\n",
        "requesters:\n  bot:\n    user: bot\n  reviewer:\n    user: reviewer\nrules:\n",
        1,
    );
    policy(&one);
    requesters("");
    refused(&install, "requesters.yaml: it is empty");
    std::fs::remove_file(w.dir.join("mine/requesters.yaml")).unwrap();
    let shown = ok(&format!("{install} --dry-run"));
    assert!(shown.contains("removed:  /etc/nedry/requesters.yaml"), "{shown}");
    ok("test -f /etc/nedry/requesters.yaml");
    let text = ok(&install);
    assert!(text.contains("removed:  /etc/nedry/requesters.yaml") && text.contains("changed: /etc/nedry/policy.yaml"), "{text}");
    assert_eq!(main_pid(), pid);
    ok("test ! -e /etc/nedry/requesters.yaml");
    ok("nedry verify");
    // The policy now allows www-data only.
    let asked = ask(&["--as", "www-data", "--", "true"]);
    approve(&asked);
    assert_eq!(asked.end().code, 0);

    // A new version does not cut a command that is running, and neither does removing it.
    ok("systemd-run --quiet --unit nedry-probe-1 sleep 300");
    ok(&format!("printf x >> {bin}"));
    refused(&format!("{bin} install"), "nedry-probe-1.service");
    refused("nedry uninstall --yes", "nedry-probe-1.service");
    assert_eq!(main_pid(), pid);
    ok("systemctl stop nedry-probe-1");
    assert!(ok(&format!("{bin} install")).contains("changed: /usr/local/bin/nedry"));
    assert_ne!(main_pid(), pid);
    assert_eq!(ok("sha256sum /etc/nedry/hub-token /etc/nedry/approvers.yaml"), token);
    ok("cmp /usr/local/bin/nedry /proc/$(systemctl show -p MainPID --value nedryd)/exe");

    // What `verify` has to see, and what installing again repairs.
    for (harm, seen, repair) in [
        ("chmod 755 /etc/nedry", "bot cannot see /etc/nedry", ""),
        ("chmod 644 /etc/nedry/policy.yaml", "only root can read policy.yaml", ""),
        ("chmod 757 /usr/local/bin/nedry", "bot cannot change the program", ""),
        ("chmod 777 /usr/local/bin", "bot cannot change the program", "chmod 755 /usr/local/bin"),
        ("groupadd -f docker; usermod -aG docker bot", "bot is in docker", "gpasswd -d bot docker"),
        ("chmod 666 /run/nedry/r/bot.sock", "reviewer cannot ask as bot", "systemctl restart nedryd; sleep 1"),
        (
            "echo 'github: {}' >> /etc/nedry/nedryd.yaml",
            "GitHub: the hub does not have the GitHub module on",
            "sed -i '/^github:/d' /etc/nedry/nedryd.yaml",
        ),
        (
            "mkdir -p /etc/nedry/keys/bot/github/example && touch /etc/nedry/keys/bot/github/example/web.read",
            "the module of GitHub is off and its keys are still in",
            "rm /etc/nedry/keys/bot/github/example/web.read", // the folders do not matter
        ),
        (
            "cp -p /etc/nedry/policy.yaml /root/p && printf '  - {id: r, who: bot, can: git-read, repos: [\"github:example/web\"], approval: never}\\n' >> /etc/nedry/policy.yaml",
            "the policy has rules for GitHub and its module is off",
            "cp -p /root/p /etc/nedry/policy.yaml",
        ),
    ] {
        ok("nedry verify");
        ok(harm);
        let (good, text) = sh("nedry verify");
        assert!(!good && text.lines().any(|l| l.starts_with("FAIL") && l.contains(seen)), "{harm}\n{text}");
        ok(&format!("{bin} install; {repair}"));
    }
    ok("nedry verify");

    // The service, with everything that systemd forbids it, can forget a passkey that was removed on the phone.
    assert!(ok("nedry approver list").contains("my-phone"));
    let pid = main_pid();
    assert_eq!(w.forget(&w.key.id, &w.key), 409, "it is the only one");
    let second = nedry_testkey::SoftKey::new();
    assert_eq!(w.register(&second), 200);
    assert!(w.endorse(&second, &w.key).1.contains(&"host-c".to_owned()));
    assert_eq!(w.forget(&w.key.id, &w.key), 200);
    assert_eq!(ok("nedry approver list").lines().count(), 1);
    assert!(ok("nedry approver list").contains("my-phone-2"));
    assert_eq!((main_pid(), ok("stat -c '%a %u' /etc/nedry/approvers.yaml").trim()), (pid, "600 0"));

    // Looking for new versions is optional: a file turns it on, with its own user, which has to be in the policy by name.
    ok("test ! -e /etc/systemd/system/nedryd-updates.timer && ! id nedry-updates");
    let rule = "  - {id: updates, who: nedry-updates, can: updates, wait_hours: 24, run_as: [root], approval: required, approvers: [admin]}\n";
    let users =
        "requesters:\n  bot:\n    user: bot\n  reviewer:\n    user: reviewer\n  nedry-updates:\n    user: nedry-updates\n";
    policy(&(POLICY.replacen("rules:\n", &format!("{users}rules:\n"), 1) + rule));
    refused(&install, "nedry-updates: user not found");
    std::fs::write(w.dir.join("mine/updates.conf"), "LOOK_AGAIN=3600\n").unwrap();
    assert!(ok(&format!("{install} --dry-run")).contains("new:     /etc/nedry-updates.conf"));
    ok("! id nedry-updates");
    ok(&install);
    soon("its socket is not there", || Path::new("/run/nedry/r/nedry-updates.sock").exists());
    ok("systemctl is-enabled nedryd-updates.timer && systemctl is-active nedryd-updates.timer && nedry verify");
    // Under its real unit it reaches GitHub (a pretend one), its own socket and its folder, and there is nothing to do.
    let newest = "#!/bin/sh\necho https://github.com/andreub/nedry/releases/tag/v";
    std::fs::write("/usr/local/sbin/curl", format!("{newest}{}\n", env!("CARGO_PKG_VERSION"))).unwrap();
    ok("chmod 755 /usr/local/sbin/curl");
    ok("systemctl start nedryd-updates");
    soon("it did not end", || !sh("systemctl -q is-active nedryd-updates").0);
    let log = ok("journalctl -u nedryd-updates --no-pager");
    assert!(log.contains(&format!("everything has {}", env!("CARGO_PKG_VERSION"))), "{log}");
    ok("systemctl show -p Result --value nedryd-updates | grep -qx success");
    // A newer one: the request waits a day, and stopping the service cancels it.
    let newer = r#"#!/bin/sh
for url; do :; done
case $url in
  *token*) echo '{"token":"a"}' ;;
  *manifests*) echo "docker-content-digest: sha256:$(printf %064d 7)" ;;
  *) echo https://github.com/andreub/nedry/releases/tag/v99.0.0 ;;
esac
"#;
    std::fs::write("/usr/local/sbin/curl", newer).unwrap();
    ok("systemctl start nedryd-updates");
    soon("it does not ask", || ok("nedry status").contains("nedry-updates, 23 h 59 min left"));
    // The policies of the other two do not allow it, so they are left out.
    let log = ok("journalctl -u nedryd-updates --no-pager");
    assert!(log.contains("the policy of host-a does not") && log.contains("the policy of host-b does not"), "{log}");
    ok("systemctl stop nedryd-updates && rm /usr/local/sbin/curl");
    soon("it still waits", || ok("nedry status").contains("waiting: 0"));
    // An update keeps it without the folder.
    ok(&format!("{bin} install"));
    ok("systemctl is-enabled nedryd-updates.timer");

    refused("echo no | nedry uninstall", "Nothing was removed");
    ok("systemctl is-active nedryd");
    assert!(ok("nedry uninstall --yes").contains("nedry-hub host remove host-c"));
    ok(NOTHING);
    ok("test ! -e /run/nedry && test ! -e /etc/systemd/system/nedry-notify.service && id bot");
    assert_eq!(ok("systemctl list-unit-files 'nedry*' --no-legend || true"), "");

    // Without a policy it refuses everything.
    ok(&format!("{bin} install --name host-d --hub {NAME}:{}", w.hub_port));
    assert!(
        ok("cat /etc/nedry/policy.yaml").contains("requesters: {}") && ok("cat /etc/nedry/policy.yaml").contains("rules: []")
    );
    assert!(!Path::new("/etc/nedry/requesters.yaml").exists() && Path::new("/etc/nedry/approvers.yaml").exists());
    ok("nedry uninstall --yes");
}
