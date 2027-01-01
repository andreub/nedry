//! `nedry install`, `verify` and `uninstall`: the same on every host. What is different in each one is a folder with its policy.

use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use nedry_core::valid_name;

use crate::runner::EXTERNAL_USER;
use crate::{approver, config};

pub const USAGE: &str = "\
On a host, as root:

  nedry install --name HOST --hub NAME[:PORT] [--config DIR] [--dry-run]
  nedry verify
  nedry uninstall [--yes]

install copies this program, starts it as a service and creates /etc/nedry. Run it again to update: it keeps the passkeys
and the key of the host, and --name and --hub are not needed.
DIR has the policy of each host: policy.yaml, and requesters.yaml unless the policy has a requesters section. Without them it
refuses everything. With updates.conf too, this host looks for new versions of Nedry and asks for them.";

const DIR: &str = "/etc/nedry";
const NOTIFY_DIR: &str = "/etc/nedry-notify";
const PROGRAM: &str = "/usr/local/bin/nedry";
const NOTIFY_PROGRAM: &str = "/usr/local/bin/nedry-notify";
const UNIT: &str = "/etc/systemd/system/nedryd.service";
const NOTIFY_UNIT: &str = "/etc/systemd/system/nedry-notify.service";
/// To update this host with an approved request.
const UPDATE: &str = "/usr/local/sbin/nedry-update";
const UPDATE_TEXT: &str = include_str!("../../../systemd/nedry-update");
const UPDATE_DIR: &str = "/var/lib/nedry-update";
/// Optional: looks for new versions and asks for them, as its own user.
const UPDATES: &str = "/usr/local/bin/nedry-updates";
const UPDATES_CONF: &str = "/etc/nedry-updates.conf";
const UPDATES_UNIT: &str = "/etc/systemd/system/nedryd-updates.service";
const UPDATES_TIMER: &str = "/etc/systemd/system/nedryd-updates.timer";
const UPDATES_USER: &str = "nedry-updates";
const UPDATES_DIR: &str = "/var/lib/nedry-updates";
const NOTIFY_USER: &str = "nedry-notify";
const UNIT_TEXT: &str = include_str!("../../../systemd/nedryd.service");
const UPDATES_TEXT: &str = include_str!("../../../systemd/nedry-updates");
const UPDATES_UNIT_TEXT: &str = include_str!("../../../systemd/nedryd-updates.service");
const UPDATES_TIMER_TEXT: &str = include_str!("../../../systemd/nedryd-updates.timer");
const NOTIFY_UNIT_TEXT: &str = include_str!("../../../systemd/nedry-notify.service");
const AUTHORITIES: [&str; 2] = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"];
/// Whoever is in one of these is root already, without asking anybody.
const ROOT_GROUPS: [&str; 10] = ["root", "sudo", "wheel", "admin", "docker", "lxd", "incus-admin", "libvirt", "disk", "shadow"];

type Done = Result<(), String>;

pub fn main(order: &str, args: &[String]) -> i32 {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = if !rustix::process::geteuid().is_root() {
        Err("only root can do this (sudo)".to_owned())
    } else {
        match (order, words.as_slice()) {
            ("install", words) => options(words).and_then(|o| install(&o)),
            ("verify", []) => verify(),
            ("uninstall", []) => uninstall(false),
            ("uninstall", ["--yes"]) => uninstall(true),
            _ => Err(USAGE.to_owned()),
        }
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

#[derive(Default)]
struct Options {
    name: Option<String>,
    hub: Option<String>,
    files: Option<PathBuf>,
    dry_run: bool,
}

fn options(words: &[&str]) -> Result<Options, String> {
    let mut found = Options::default();
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let mut value = || words.next().map(|v| (*v).to_owned()).ok_or_else(|| format!("{word} needs a value\n\n{USAGE}"));
        match *word {
            "--name" => found.name = Some(value()?),
            "--hub" => found.hub = Some(value()?),
            "--config" => found.files = Some(value()?.into()),
            "--dry-run" => found.dry_run = true,
            _ => return Err(USAGE.to_owned()),
        }
    }
    Ok(found)
}

/// Name and port of the hub, as it is in its certificate.
fn hub_address(hub: &str) -> Result<(String, u16), String> {
    let (name, port) = hub.split_once(':').unwrap_or((hub, "443"));
    let name_ok = name.contains('.') && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-".contains(c));
    match port.parse() {
        Ok(port) if name_ok && port != 0 => Ok((name.to_owned(), port)),
        _ => Err(format!("not the name of a hub: {hub:?} (for example nedry.example.com)")),
    }
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program).args(args).current_dir("/").stdin(Stdio::null()).output();
    let out = out.map_err(|e| format!("{program}: {e}"))?;
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_owned();
    if out.status.success() { Ok(text(&out.stdout)) } else { Err(format!("{program} {}: {}", args.join(" "), text(&out.stderr))) }
}

fn works(program: &str, args: &[&str]) -> bool {
    run(program, args).is_ok()
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Empty when the file does not exist, so an empty file is an error.
fn optional(path: &Path) -> Result<String, String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        _ => match read(path)? {
            text if text.trim().is_empty() => Err(format!("{}: it is empty: delete it, or fill it in", path.display())),
            text => Ok(text),
        },
    }
}

fn add_user(name: &str) -> Done {
    let words = ["--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", name];
    run("useradd", &words).map(|_| ())
}

/// A restart, or removing the daemon, loses the output of the commands that are running.
fn nothing_is_running() -> Done {
    let units =
        run("systemctl", &["list-units", "--plain", "--no-legend", "--state=active,activating,deactivating", "nedry-*.service"])?;
    let busy: Vec<_> =
        units.lines().filter_map(|l| l.split_whitespace().next()).filter(|u| *u != "nedry-notify.service").collect();
    if busy.is_empty() {
        return Ok(());
    }
    Err(format!("an approved command is running ({}). Nothing was changed: try again when it ends", busy.join(", ")))
}

struct File {
    path: PathBuf,
    content: Vec<u8>,
    mode: u32,
    /// The daemon only reads it when it starts.
    restart: bool,
}

impl File {
    fn new(path: impl Into<PathBuf>, content: impl Into<Vec<u8>>, mode: u32, restart: bool) -> Self {
        File { path: path.into(), content: content.into(), mode, restart }
    }

    fn is_the_same(&self) -> bool {
        let right = std::fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.gid() == 0 && m.mode() & 0o7777 == self.mode);
        right && std::fs::read(&self.path).is_ok_and(|now| now == self.content)
    }

    fn show(&self) {
        let new = std::fs::symlink_metadata(&self.path).is_err();
        println!("{} {}", if new { "new:    " } else { "changed:" }, self.path.display());
        if new || self.mode == 0o755 {
            return;
        }
        let mut diff = Command::new("diff");
        diff.args(["-u", "--label", "now", "--label", "new"]).arg(&self.path).arg("-").stdin(Stdio::piped());
        // Only to show it, so the change goes on without `diff`.
        let Ok(mut child) = diff.spawn() else { return };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(&self.content);
        }
        let _ = child.wait();
    }

    /// In one step, so nobody runs or reads half of it.
    fn write(&self) -> Done {
        let fail = |e: std::io::Error| format!("{}: {e}", self.path.display());
        let mut new = self.path.clone().into_os_string();
        new.push(".new");
        let _ = std::fs::remove_file(&new);
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new).map_err(fail)?;
        file.write_all(&self.content).map_err(fail)?;
        std::os::unix::fs::fchown(&file, Some(0), Some(0)).map_err(fail)?;
        file.set_permissions(PermissionsExt::from_mode(self.mode)).map_err(fail)?;
        file.sync_all().map_err(fail)?;
        std::fs::rename(&new, &self.path).map_err(fail)
    }
}

fn main_config(options: &Options) -> Result<String, String> {
    let (Some(name), Some(hub)) = (&options.name, &options.hub) else {
        return Err(format!("the first time it needs --name and --hub\n\n{USAGE}"));
    };
    if !valid_name(name) {
        return Err("the name of the host uses lowercase letters, digits and hyphens".into());
    }
    let (hub, port) = hub_address(hub)?;
    let ca = AUTHORITIES.iter().find(|p| Path::new(p).exists()).ok_or("install the package ca-certificates first")?;
    let origin = if port == 443 { format!("https://{hub}") } else { format!("https://{hub}:{port}") };
    Ok(format!("host: {name}\nrun_dir: /run/nedry\nhub_name: {hub}\nhub_address: {hub}:{port}\norigin: {origin}\nhub_ca: {ca}\n"))
}

fn install(options: &Options) -> Done {
    if !Path::new("/run/systemd/system").exists() {
        return Err("this host does not use systemd".into());
    }
    let dir = Path::new(DIR);
    let first = !dir.join("nedryd.yaml").exists();
    let mut files = Vec::new();

    // Everything is checked before anything changes.
    let program = std::env::current_exe().map_err(|e| e.to_string())?;
    let copy = |path: &Path| std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
    files.push(File::new(PROGRAM, copy(&program)?, 0o755, true));
    files.push(File::new(UNIT, UNIT_TEXT, 0o644, true));
    files.push(File::new(UPDATE, UPDATE_TEXT, 0o755, false));
    // Notifications are another program. It is optional, and goes next to this one.
    let notify = program.with_file_name("nedry-notify");
    let with_notify = notify.exists();
    if with_notify {
        files.push(File::new(NOTIFY_PROGRAM, copy(&notify)?, 0o755, false));
        files.push(File::new(NOTIFY_UNIT, NOTIFY_UNIT_TEXT, 0o644, false));
    }
    if first {
        files.push(File::new(dir.join("nedryd.yaml"), main_config(options)?, 0o600, true));
    } else {
        let now = config::load(dir)?;
        let same_hub = |hub: &String| hub_address(hub).is_ok_and(|(name, port)| now.hub_address == format!("{name}:{port}"));
        if options.name.as_ref().is_some_and(|n| *n != now.host) || options.hub.as_ref().is_some_and(|h| !same_hub(h)) {
            return Err(format!("this host is already {} with the hub {}: uninstall it first", now.host, now.hub_address));
        }
    }
    let policy_text = match &options.files {
        Some(from) => read(&from.join("policy.yaml"))?,
        None if dir.join("policy.yaml").exists() => read(&dir.join("policy.yaml"))?,
        None => "version: 1\nrequesters: {}\nrules: []\n".to_owned(),
    };
    let requesters_text = optional(&options.files.as_deref().unwrap_or(dir).join("requesters.yaml"))?;
    let updates_text = optional(&options.files.as_ref().map_or_else(|| UPDATES_CONF.into(), |d| d.join("updates.conf")))?;
    let updates = !updates_text.is_empty();
    if updates {
        // A script that is no root program reads it.
        files.push(File::new(UPDATES_CONF, updates_text, 0o644, false));
        files.push(File::new(UPDATES, UPDATES_TEXT, 0o755, false));
        files.push(File::new(UPDATES_UNIT, UPDATES_UNIT_TEXT, 0o644, false));
        files.push(File::new(UPDATES_TIMER, UPDATES_TIMER_TEXT, 0o644, false));
    }
    // Everything is validated together, before anything is written.
    let mut passwd = read(Path::new("/etc/passwd"))?;
    let new_user = updates && !works("id", &[UPDATES_USER]);
    if new_user {
        // It does not exist yet, and the policy names it. Only its name is checked with this number.
        passwd += &format!("{UPDATES_USER}:x:{}:{}::/nonexistent:/usr/sbin/nologin\n", u32::MAX - 2, u32::MAX - 2);
    }
    nedry_policy::requesters_of(&policy_text, &requesters_text, &passwd)?;
    // The policy is read again for each request. The sockets of the requesters are made at the start.
    files.push(File::new(dir.join("policy.yaml"), policy_text, 0o600, false));
    // Without the file, the policy has the section: a file that is left would refuse everything.
    let mut removed = Vec::new();
    let requesters_path = dir.join("requesters.yaml");
    if requesters_text.is_empty() {
        if std::fs::symlink_metadata(&requesters_path).is_ok() {
            removed.push(requesters_path);
        }
    } else {
        files.push(File::new(requesters_path, requesters_text, 0o600, true));
    }
    if !dir.join("approvers.yaml").exists() {
        files.push(File::new(dir.join("approvers.yaml"), "{}\n", 0o600, false));
    }

    files.retain(|f| !f.is_the_same());
    let active = works("systemctl", &["-q", "is-active", "nedryd"]);
    let restart = !active || files.iter().any(|f| f.restart);
    // Only looking is always possible: `nedry-update` does it from an approved command.
    if active && restart && !options.dry_run {
        nothing_is_running()?;
    }
    for file in &files {
        file.show();
    }
    for path in &removed {
        println!("removed:  {}", path.display());
    }
    if options.dry_run {
        println!("Nothing was changed.");
        return Ok(());
    }

    for (user, needed) in [(NOTIFY_USER, with_notify), (EXTERNAL_USER, true)] {
        if needed && !works("id", &[user]) {
            add_user(user)?;
        }
    }
    if new_user {
        add_user(UPDATES_USER)?;
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("{DIR}: {e}"))?;
    std::os::unix::fs::chown(dir, Some(0), Some(0)).map_err(|e| format!("{DIR}: {e}"))?;
    std::fs::set_permissions(dir, PermissionsExt::from_mode(0o700)).map_err(|e| format!("{DIR}: {e}"))?;
    for file in &files {
        file.write()?;
    }
    for path in &removed {
        std::fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    // Before the daemon starts, so that only one of them creates the key of the host.
    let settings = config::load(dir)?;
    let code = config::host_code(&settings, dir)?;
    run("systemctl", &["daemon-reload"])?;
    run("systemctl", &["enable", "nedryd"])?;
    if restart {
        run("systemctl", &["restart", "nedryd"])?;
        // It exits at once if something is wrong in its files.
        std::thread::sleep(Duration::from_secs(1));
        if !works("systemctl", &["-q", "is-active", "nedryd"]) {
            return Err("nedryd does not start: journalctl -u nedryd".into());
        }
    }
    if with_notify && Path::new(NOTIFY_DIR).join("channels.yaml").exists() {
        run("systemctl", &["enable", "nedry-notify"])?;
        run("systemctl", &["restart", "nedry-notify"])?;
    }
    if updates {
        run("systemctl", &["enable", "--now", "nedryd-updates.timer"])?;
    }
    let version = env!("CARGO_PKG_VERSION");
    if !first {
        println!("nedry {version} is up to date on {}. To check it: nedry verify", settings.host);
        return Ok(());
    }
    let policy = config::policy(dir)?;
    let approvers: Vec<_> = policy.approvers().into_iter().collect();
    let name = approvers.first().unwrap_or(&"NAME");
    println!("nedry {version} is installed on {}.", settings.host);
    println!("To teach an agent how to ask, as its user:  nedry skill setup");
    // With somebody at the terminal, the phone adds this host now.
    if let ([name], true) = (approvers.as_slice(), std::io::stdin().is_terminal()) {
        match approver::add(dir, name, false) {
            Ok(()) => println!("To check it: sudo nedry verify"),
            // The installation went well: it must not look like a failed one.
            Err(e) => println!("This host is not added yet: {e}.\nTo do it later:  sudo nedry approver add {name}"),
        }
        return Ok(());
    }
    println!("To add it from the phone:  sudo nedry approver add {name}\nAnd then check it:  sudo nedry verify");
    println!("(Without a phone, on the hub:  nedry-hub host accept {} {code})", settings.host);
    Ok(())
}

struct Checks(u32);

impl Checks {
    fn check(&mut self, good: bool, what: &str) {
        println!("{} {what}", if good { "ok  " } else { "FAIL" });
        self.0 = self.0.saturating_add(u32::from(!good));
    }
}

/// Groups of a user, with the main one.
fn groups(user: &str, gid: u32, group_file: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in group_file.lines() {
        let fields: Vec<_> = line.split(':').collect();
        if let [name, _, id, members] = fields.as_slice()
            && (id.parse() == Ok(gid) || members.split(',').any(|m| m == user))
        {
            found.push((*name).to_owned());
        }
    }
    found
}

fn only_root_changes(path: &Path) -> bool {
    path.ancestors().all(|p| std::fs::metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o002 == 0))
}

fn verify() -> Done {
    let dir = Path::new(DIR);
    let mut all = Checks(0);
    all.check(works("systemctl", &["-q", "is-active", "nedryd"]), "nedryd is running");
    all.check(works("systemctl", &["-q", "is-enabled", "nedryd"]), "nedryd starts with the host");
    let private = |path: &Path, mode: u32| {
        std::fs::symlink_metadata(path).is_ok_and(|m| m.uid() == 0 && !m.is_symlink() && m.mode() & 0o7777 == mode)
    };
    all.check(private(dir, 0o700), "only root can open /etc/nedry");
    for name in ["nedryd.yaml", "policy.yaml", "requesters.yaml", "approvers.yaml", "hub-token"] {
        // Only when the policy has no requesters section.
        if name == "requesters.yaml" && std::fs::symlink_metadata(dir.join(name)).is_err() {
            continue;
        }
        all.check(private(&dir.join(name), 0o600), &format!("only root can read {name}"));
    }
    all.check(only_root_changes(Path::new(PROGRAM)), "only root can change the program");
    all.check(only_root_changes(Path::new(UNIT)), "only root can change the service");
    all.check(only_root_changes(Path::new(UPDATE)), "only root can change nedry-update");
    match config::policy(dir) {
        Ok(_) => all.check(true, "the policy is valid"),
        Err(e) => all.check(false, &e),
    }
    match config::not_locked(dir, None) {
        Ok(()) => all.check(true, "the host is not locked"),
        Err(e) => all.check(false, &format!("{e}: sudo nedry unlock")),
    }
    let requesters = config::requesters(dir).unwrap_or_else(|e| {
        all.check(false, &e);
        BTreeMap::new()
    });
    let passwd = read(Path::new("/etc/passwd"))?;
    let group_file = read(Path::new("/etc/group"))?;
    for (name, uid) in &requesters {
        let account = passwd.lines().find_map(|l| {
            let fields: Vec<_> = l.split(':').collect();
            match fields.as_slice() {
                [user, _, id, gid, ..] if id.parse() == Ok(*uid) => Some(((*user).to_owned(), gid.parse::<u32>().ok()?)),
                _ => None,
            }
        });
        let Some((user, gid)) = account else {
            all.check(false, &format!("{name}: its user does not exist"));
            continue;
        };
        // Trying it as that user also sees what modes do not say, such as access lists.
        let can = |args: &[&str]| works("runuser", &[&["-u", user.as_str(), "--"], args].concat());
        all.check(!can(&["ls", DIR]), &format!("{name} cannot see /etc/nedry"));
        all.check(
            !can(&["test", "-w", PROGRAM]) && !can(&["test", "-w", "/usr/local/bin"]),
            &format!("{name} cannot change the program"),
        );
        all.check(!can(&["sudo", "-n", "true"]), &format!("{name} has no sudo without a password"));
        let powerful: Vec<_> =
            groups(&user, gid, &group_file).into_iter().filter(|g| ROOT_GROUPS.contains(&g.as_str())).collect();
        let what = if powerful.is_empty() {
            "is in no group that gives root".into()
        } else {
            format!("is in {}: that is root without asking", powerful.join(", "))
        };
        all.check(powerful.is_empty(), &format!("{name} {what}"));
        for other in requesters.keys() {
            let opens = can(&["test", "-w", &format!("/run/nedry/r/{other}.sock")]);
            let what = if other == name { "can ask" } else { "cannot ask as" };
            all.check(
                opens == (other == name),
                &format!("{name} {what}{}", if other == name { String::new() } else { format!(" {other}") }),
            );
        }
    }
    let hub = config::load(dir).and_then(|c| {
        let client = config::hub_client(&c, dir)?;
        let mut conn = client.connect(Duration::from_secs(5)).map_err(|e| format!("the hub does not answer: {e}"))?;
        let answer =
            client.send(&mut conn, "POST", "/api/v1/ping", b"", 1024).map_err(|e| format!("the hub does not answer: {e}"))?;
        match answer.status {
            200 => Ok(()),
            401 => Err(format!(
                "the hub has not accepted this host: nedry-hub host accept {} {}",
                c.host,
                config::host_code(&c, dir)?
            )),
            status => Err(nedry_core::Speaks::read(answer.head.header(nedry_core::PROTOCOL_HEADER))
                .mismatch("the hub", "this host")
                .unwrap_or_else(|| format!("the hub answered {status}"))),
        }
    });
    match hub {
        Ok(()) => all.check(true, "the hub knows this host, with post-quantum encryption"),
        Err(e) => all.check(false, &e),
    }
    github(dir, &mut all);
    let keys = config::key_file(dir).map_or(0, |k| k.values().map(Vec::len).sum::<usize>());
    let name = config::policy(dir).ok().and_then(|p| p.approvers().first().map(|a| (*a).to_owned())).unwrap_or("NAME".into());
    let missing = format!("no passkey yet: sudo nedry approver add {name}");
    all.check(keys > 0, if keys > 0 { "somebody can approve" } else { &missing });
    match all.0 {
        0 => Ok(()),
        n => Err(format!("{n} checks failed")),
    }
}

/// The module of GitHub: that it works if it is on, and that nothing of it is left if it is off.
fn github(dir: &Path, all: &mut Checks) {
    let Ok(config) = config::load(dir) else { return };
    if config.github.is_some() {
        let ready = config::hub_client(&config, dir).and_then(|client| {
            let mut conn = client.connect(Duration::from_secs(5)).map_err(|e| format!("the hub does not answer: {e}"))?;
            let answer = client
                .send(&mut conn, "GET", "/api/v1/keeper", b"", nedry_core::MAX_MESSAGE_BYTES)
                .map_err(|e| format!("the hub does not answer: {e}"))?;
            crate::hub::keeper_says(answer.status, &answer.body)
        });
        match ready {
            Ok(()) => all.check(true, "GitHub: the keeper takes the orders of this host"),
            Err(e) => all.check(false, &format!("GitHub: {e}")),
        }
        return;
    }
    if config::policy(dir).is_ok_and(|p| p.uses_github()) {
        all.check(
            false,
            "the policy has rules for GitHub and its module is off: add `github: {}` to nedryd.yaml, or take them out",
        );
    }
    if crate::keys::any(&dir.join("keys")) {
        all.check(
            false,
            "the module of GitHub is off and its keys are still in /etc/nedry/keys: delete them, here and at GitHub",
        );
    }
}

fn uninstall(yes: bool) -> Done {
    if works("systemctl", &["-q", "is-active", "nedryd"]) {
        nothing_is_running()?;
    }
    if !yes {
        print!("This removes nedry from this host, with its policy and passkeys. Type yes to go on: ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
        if line.trim() != "yes" {
            return Err("Nothing was removed".into());
        }
    }
    let host = config::load(Path::new(DIR)).map(|c| c.host);
    for unit in ["nedryd-updates.timer", "nedryd-updates", "nedryd", "nedry-notify"] {
        let _ = run("systemctl", &["disable", "--now", unit]);
    }
    let gone = |result: std::io::Result<()>, path: &str| match result {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{path}: {e}")),
        _ => Ok(()),
    };
    let updates = [UPDATES_TIMER, UPDATES_UNIT, UPDATES, UPDATES_CONF];
    for path in [UNIT, NOTIFY_UNIT, PROGRAM, NOTIFY_PROGRAM, UPDATE].into_iter().chain(updates) {
        gone(std::fs::remove_file(path), path)?;
    }
    for path in [DIR, NOTIFY_DIR, UPDATE_DIR, UPDATES_DIR, "/run/nedry"] {
        gone(std::fs::remove_dir_all(path), path)?;
    }
    run("systemctl", &["daemon-reload"])?;
    for user in [NOTIFY_USER, EXTERNAL_USER, UPDATES_USER] {
        if works("id", &[user]) {
            run("userdel", &[user])?;
        }
    }
    println!("Removed. On the hub: nedry-hub host remove {}", host.as_deref().unwrap_or("HOST"));
    Ok(())
}
