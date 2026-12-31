//! `nedry-updates`: it asks for each new version, in order, and for nothing else. GitHub, the versions and the updates
//! themselves are pretend; the hosts, the hub, the policy and the answers are real.

mod common;

use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use common::*;

const UPDATES: u32 = 1010;
const HUB_PROGRAM: &str = "/usr/local/sbin/nedry-hub-update";
const HOST_PROGRAM: &str = "/usr/local/sbin/nedry-update";

fn program(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, PermissionsExt::from_mode(0o755)).unwrap();
}

fn digest() -> String {
    format!("sha256:{}", "5a".repeat(32))
}

struct Checker {
    w: World,
    last: String,
}

impl Checker {
    fn new() -> Checker {
        let w = World::new();
        let dir = w.dir.display();
        for folder in ["bin", "v", "state"] {
            std::fs::create_dir(w.dir.join(folder)).unwrap();
        }
        chown(w.dir.join("state"), Some(UPDATES), Some(UPDATES)).unwrap();
        // Only what this script asks for, and as GitHub answers it.
        program(
            &w.dir.join("bin/curl"),
            &format!(
                r#"#!/bin/sh
for url; do :; done
case $url in
  https://github.com/andreub/nedry/releases/latest) cat {dir}/v/redirect ;;
  "https://ghcr.io/token?scope=repository:andreub/nedry-"*":pull") echo '{{"token":"abc.D-e_f=="}}' ;;
  https://ghcr.io/v2/andreub/nedry-*/manifests/*)
    case "$*" in *"Authorization: Bearer abc.D-e_f=="*) ;; *) exit 22 ;; esac
    [ ! -e {dir}/v/no-image ] || exit 22
    printf 'HTTP/2 200\r\nDocker-Content-Digest: {digest}\r\n\r\n' ;;
  *) echo "unexpected: $url" >&2; exit 6 ;;
esac
"#,
                digest = digest()
            ),
        );
        // The real one, with pretend versions.
        program(
            &w.dir.join("bin/nedry"),
            &format!(
                r#"#!/bin/sh
[ "$1 ${{2:-}}" = "status --hosts" ] || exec {real} "$@"
said=$({real} status --hosts) || exit
echo "$said" | while read -r what name _ link; do
  if [ "$what" = hub ] && [ -e {dir}/state/once ]; then echo "hub $(cat {dir}/state/once)"; rm {dir}/state/once
  elif [ "$what" = hub ]; then echo "hub $(cat {dir}/v/hub)"; else echo "$what $name $(cat "{dir}/v/$name") $link"; fi
done
"#,
                real = binary("nedry").display()
            ),
        );
        let ends = "#!/bin/sh\nexit \"$(cat /tmp/nedry-update-ends)\"\n";
        program(Path::new(HUB_PROGRAM), ends);
        program(Path::new(HOST_PROGRAM), ends);
        let script = include_str!("../../../systemd/nedry-updates");
        let ours = script.replacen("export PATH=", &format!("export PATH={dir}/bin:"), 1).replacen(
            "CONF=/etc/nedry-updates.conf",
            &format!("CONF={dir}/updates.conf"),
            1,
        );
        assert_eq!(ours.matches(&dir.to_string()).count(), 2);
        program(&w.dir.join("bin/nedry-updates"), &ours);
        let conf = "HUB_HOST=host-b\nLOOK_AGAIN=2 SECONDS_TO_WORK=12 STAYS=6 ASK_AGAIN=1\n";
        std::fs::write(w.dir.join("updates.conf"), conf).unwrap();

        let rule = |from: &str| {
            format!(
                "  - {{id: updates, who: nedry-updates, {from}can: updates, wait_hours: 24, run_as: [root], approval: required, approvers: [admin]}}\n"
            )
        };
        std::fs::write(w.dir.join("host-a/policy.yaml"), format!("{POLICY}{}", rule(""))).unwrap();
        std::fs::write(w.dir.join("host-b/policy.yaml"), format!("{POLICY}{}", rule("from: host-a, "))).unwrap();
        let requesters = w.dir.join("host-a/requesters.yaml");
        let text = std::fs::read_to_string(&requesters).unwrap() + "nedry-updates:\n  user: \"1010\"\n";
        std::fs::write(&requesters, text).unwrap();
        let c = Checker { w, last: String::new() };
        soon("no socket for nedry-updates", || c.w.socket("host-a", "nedry-updates").exists());
        for name in ["hub", "host-a", "host-b"] {
            c.has(name, "9.0.0");
        }
        c.ends(0);
        c
    }

    fn has(&self, name: &str, version: &str) {
        std::fs::write(self.w.dir.join("v").join(name), version).unwrap();
    }
    fn newest(&self, version: &str) {
        let text = format!("https://github.com/andreub/nedry/releases/tag/v{version}\n");
        std::fs::write(self.w.dir.join("v/redirect"), text).unwrap();
    }
    fn ends(&self, code: i32) {
        std::fs::write("/tmp/nedry-update-ends", code.to_string()).unwrap();
    }

    fn as_updates(&self, program: &Path, args: &[&str]) -> Command {
        let mut c = Command::new(program);
        c.args(args)
            .env("NEDRY_SOCKET", self.w.socket("host-a", "nedry-updates"))
            .env("STATE_DIRECTORY", self.w.dir.join("state"));
        c.current_dir("/").uid(UPDATES).gid(UPDATES).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        c
    }
    fn start(&self) -> Child {
        self.as_updates(&self.w.dir.join("bin/nedry-updates"), &[]).spawn().unwrap()
    }
    fn end(&self, mut child: Child) -> (i32, String) {
        // It says a few lines, so they fit in the pipe.
        soon("the checker does not end", || child.try_wait().unwrap().is_some());
        let out = child.wait_with_output().unwrap();
        let text = [out.stdout, out.stderr].concat();
        (out.status.code().unwrap_or(-1), String::from_utf8(text).unwrap())
    }

    /// Waits for the next request, and checks the host, the command and how long it waits. Its id.
    fn asks(&mut self, host: &str, program: &str, version: &str) -> String {
        let mut id = String::new();
        soon(&format!("no request for {program} on {host}"), || {
            let said = std::fs::read_to_string(self.w.dir.join("state/said")).unwrap_or_default();
            id = said.lines().find_map(|l| l.rsplit_once("/r/")).map_or(String::new(), |(_, id)| id.to_owned());
            !id.is_empty() && id != self.last
        });
        self.last.clone_from(&id);
        let r: serde_json::Value = serde_json::from_slice(&self.w.look(&id).1).unwrap();
        assert_eq!(r["host"], host);
        assert_eq!(r["steps"][0]["argv"], serde_json::json!([program, format!("{version}@{}", digest())]));
        assert_eq!(r["expires_at"].as_u64().unwrap() - r["created_at"].as_u64().unwrap(), 86_400);
        assert!(r["reason"].as_str().unwrap().contains(&format!("Nedry {version} is out")), "{r}");
        id
    }
}

#[test]
fn a_new_version_is_asked_for_in_order_and_only_once() {
    let mut c = Checker::new();
    let nedry = binary("nedry");
    let run = |c: &Checker, args: &[&str]| c.end(c.as_updates(&nedry, args).spawn().unwrap());

    // That user may ask for updates and for nothing else, here and there.
    let exact = format!("9.1.0@{}", digest());
    for args in [
        &["run", "--", "id"][..],
        &["run", "--", HOST_PROGRAM, "9.1.0"],
        &["run", "--env", "DEBIAN_FRONTEND=C", "--", HOST_PROGRAM, &exact],
        &["run", "--on", "host-b", "--", "id"],
        &["run", "--on", "host-b", "--step", &format!("{HOST_PROGRAM} {exact}"), "--step", "id"],
    ] {
        let (code, text) = run(&c, args);
        assert!(code == 122 && text.contains("the policy does not allow it as root"), "{args:?}: {code} {text}");
    }
    let (_, text) = run(&c, &["whoami"]);
    assert!(text.contains("updates of Nedry as root, if admin approves it, and it waits up to 24 h"), "{text}");
    // The versions are for that user and for root.
    let (code, text) = run(&c, &["status", "--hosts"]);
    let version = env!("CARGO_PKG_VERSION");
    let lines =
        [format!("hub {version}"), format!("this host-a {version} connected"), format!("host host-b {version} connected")];
    assert!(code == 0 && lines.iter().all(|l| text.lines().any(|t| t == l)), "{text}");
    let bot = Command::new(&nedry).args(["status", "--hosts"]).env("NEDRY_SOCKET", c.w.socket("host-a", "bot")).uid(BOT).output();
    let bot = bot.unwrap();
    assert!(bot.status.code() == Some(123) && bot.stdout.is_empty(), "{bot:?}");

    // The hub first. A newer version takes the place of the one that waits, and starts again with the hub.
    c.newest("9.1.0");
    let child = c.start();
    let id = c.asks("host-b", HUB_PROGRAM, "9.1.0");
    c.has("hub", "9.1.0");
    c.w.approve(&id);
    let old = c.asks("host-b", HOST_PROGRAM, "9.1.0");
    let signed = c.w.sign(&old);
    c.newest("9.2.0");
    let id = c.asks("host-b", HUB_PROGRAM, "9.2.0");
    c.w.reaches(&old, "cancelled");
    assert_ne!(c.w.answer(&old, &signed), 200, "an old approval was accepted");
    for (id, name, next) in
        [(id, "hub", Some("host-b")), (String::new(), "host-b", Some("host-a")), (String::new(), "host-a", None)]
    {
        let id = if id.is_empty() { c.last.clone() } else { id };
        c.w.approve(&id);
        c.w.reaches(&id, "succeeded");
        // Nothing else is asked for until this one works.
        std::thread::sleep(std::time::Duration::from_millis(500));
        c.has(name, "9.2.0");
        if let Some(next) = next {
            c.asks(next, HOST_PROGRAM, "9.2.0");
        }
    }
    let (code, text) = c.end(child);
    assert!(code == 0 && text.contains("everything has 9.2.0"), "{text}");

    // One that was denied is not asked for again; the next one is.
    c.newest("9.3.0");
    let child = c.start();
    let id = c.asks("host-b", HUB_PROGRAM, "9.3.0");
    c.w.deny(&id);
    let (code, text) = c.end(child);
    assert!(code == 0 && text.contains("it was denied"), "{text}");
    let (code, text) = c.end(c.start());
    assert!(code == 0 && text.contains("9.3.0 was denied, or did not work") && !text.contains("asking"), "{text}");

    // It stops at one that fails, and at one that says that it went well and does not work.
    c.newest("9.4.0");
    c.ends(1);
    let child = c.start();
    let id = c.asks("host-b", HUB_PROGRAM, "9.4.0");
    c.w.approve(&id);
    let (code, text) = c.end(child);
    assert!(code == 1 && text.contains("the update of hub host-b failed"), "{text}");
    // Another update that still runs is no fault of this version: it is asked for again.
    c.newest("9.5.0");
    c.ends(75);
    let child = c.start();
    let id = c.asks("host-b", HUB_PROGRAM, "9.5.0");
    c.w.approve(&id);
    let id = c.asks("host-b", HUB_PROGRAM, "9.5.0");
    c.ends(0);
    c.w.approve(&id);
    let (code, text) = c.end(child);
    assert!(code == 1 && text.contains("does not have 9.5.0 after"), "{text}");
    assert!(c.end(c.start()).1.contains("9.5.0 was denied, or did not work"));
    // Nor at one that starts and goes back by itself.
    c.newest("9.5.1");
    let child = c.start();
    let id = c.asks("host-b", HUB_PROGRAM, "9.5.1");
    c.w.approve(&id);
    c.w.reaches(&id, "succeeded");
    // Only the next look sees it.
    std::fs::write(c.w.dir.join("state/once"), "9.5.1").unwrap();
    let (code, text) = c.end(child);
    assert!(code == 1 && text.contains("does not have 9.5.1 after") && text.matches("asking").count() == 1, "{text}");
    assert!(!c.w.dir.join("state/once").exists(), "nobody looked");

    // A host that starts again loses what waited: it is asked for once more. Whoever stops the script cancels it.
    c.newest("9.6.0");
    let mut child = c.start();
    c.asks("host-b", HUB_PROGRAM, "9.6.0");
    c.w.stop_host("host-a");
    c.w.start_host("host-a");
    let id = c.asks("host-b", HUB_PROGRAM, "9.6.0");
    assert!(Command::new("sh").args(["-c", &format!("kill {}", child.id())]).status().unwrap().success());
    c.w.reaches(&id, "cancelled");
    child.wait().unwrap();

    // One host is away: the others go on. Older, strange or missing versions ask for nothing.
    c.has("hub", "9.6.0");
    for (version, why) in [
        ("9.6.0;id", "GitHub does not say"),
        ("9.6", "GitHub does not say"),
        ("8.0.0", "everything has 8.0.0"),
        ("9.0.0", "everything has 9.0.0"),
    ] {
        c.newest(version);
        let (_, text) = c.end(c.start());
        assert!(text.contains(why) && !text.contains("asking"), "{version}: {text}");
    }
    c.newest("9.7.0");
    std::fs::write(c.w.dir.join("v/no-image"), "").unwrap();
    let (code, text) = c.end(c.start());
    assert!(code == 1 && text.contains("the image of 9.7.0 is not there"), "{text}");
}
