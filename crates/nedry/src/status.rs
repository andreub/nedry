//! `nedry status` and `nedry whoami`: the daemon answers, and nothing runs.

use std::io::{BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use nedry_core::{AskReport, CliEvent, EXIT_UNAVAILABLE, MAX_MESSAGE_BYTES, Permission, Report};

use crate::{cli, daemon};

pub const USAGE: &str = "\
  nedry status [--json]    if Nedry works on this host, and what is waiting. With sudo, of every requester
  nedry status --hosts     the version of the hub and of its hosts. For root, and for whoever may ask for updates
  nedry whoami [--json]    who this user is for Nedry, and what the policy lets it do

status ends with 1 if something is wrong. Both end with 123 if Nedry does not answer.";
const ROOT_SOCKET: &str = "/run/nedry/root.sock";

pub fn main(order: &str, args: &[String]) -> i32 {
    let (json, hosts) = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] => (false, false),
        ["--json"] => (true, false),
        ["--hosts"] if order == "status" => (false, true),
        _ => {
            eprintln!("{USAGE}");
            return 2;
        }
    };
    let root = rustix::process::geteuid().is_root();
    if root && order == "whoami" {
        eprintln!("nedry: root is no requester. Run it as the user of the agent");
        return 2;
    }
    let report = match ask(root, hosts) {
        Ok(report) => report,
        Err(e) => {
            eprintln!("nedry: not available: {e}");
            return EXIT_UNAVAILABLE;
        }
    };
    let trouble = troubles(&report);
    let text = match (json, order) {
        (true, "status") => serde_json::to_string_pretty(&report).unwrap_or_default(),
        (true, _) => {
            let Report { host, requester, locked, policy_error, can, .. } = &report;
            let me = serde_json::json!({ "host": host, "requester": requester, "locked": locked, "policy_error": policy_error, "can": can });
            serde_json::to_string_pretty(&me).unwrap_or_default()
        }
        (false, "status") if hosts => match hosts_of(&report) {
            Some(text) => text,
            None => {
                eprintln!("nedry: the hub did not say it. Only root sees it, and whoever has a rule for updates");
                return EXIT_UNAVAILABLE;
            }
        },
        (false, "status") => status(&report, &trouble),
        (false, _) => whoami(&report),
    };
    // Not `println`, which panics if somebody closes the pipe.
    let mut out = std::io::stdout();
    if let Err(e) = writeln!(out, "{text}").and_then(|()| out.flush())
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        eprintln!("nedry: the answer could not be written: {e}");
        return 1;
    }
    i32::from(order == "status" && !trouble.is_empty())
}

/// Whether this host has the module of GitHub. Nothing if Nedry does not answer.
pub fn github() -> Option<bool> {
    ask(rustix::process::geteuid().is_root(), false).ok().map(|r| r.github)
}

fn ask(root: bool, hosts: bool) -> Result<Report, String> {
    let path = if root { std::env::var("NEDRY_SOCKET").unwrap_or_else(|_| ROOT_SOCKET.into()) } else { cli::socket() };
    let mut stream = UnixStream::connect(&path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied if !root => cli::no_service(&e),
        _ => format!("{path}: {e}. To see why: sudo nedry verify"),
    })?;
    let talk = || -> std::io::Result<CliEvent> {
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut line = serde_json::to_vec(&AskReport { report: true, hosts })?;
        line.push(b'\n');
        stream.write_all(&line)?;
        Ok(serde_json::from_str(&nedry_http::read_line(&mut BufReader::new(stream), MAX_MESSAGE_BYTES)?)?)
    };
    match talk().map_err(|e| e.to_string())? {
        CliEvent::Report { report } => Ok(*report),
        CliEvent::Refused { why, .. } => Err(why),
        _ => Err("the service did not understand it".into()),
    }
}

/// One line for each: easy to read, also for a script.
fn hosts_of(r: &Report) -> Option<String> {
    let mut text = format!("hub {}", r.hub.version);
    for one in r.hosts.as_ref()? {
        let here = if one.name == r.host { "this" } else { "host" };
        let link = if one.connected { "connected" } else { "away" };
        text += &format!("\n{here} {} {} {link}", one.name, one.version.as_deref().unwrap_or("unknown").replace(' ', "-"));
    }
    Some(text)
}

/// What is wrong, and what to do about it.
fn troubles(r: &Report) -> Vec<String> {
    let mut found = Vec::new();
    match &r.hub.mismatch {
        Some(why) => found.push(why.clone()),
        None if !r.hub.connected => found.push("the hub does not answer: nobody can approve anything".into()),
        None => {}
    }
    found.extend(r.locked.clone());
    found.extend(r.policy_error.as_ref().map(|e| format!("everything is refused: {e}")));
    let here = env!("CARGO_PKG_VERSION");
    if r.version != here {
        found.push(format!("the service runs {} and this program is {here}: sudo systemctl restart nedryd", r.version));
    }
    found
}

fn status(r: &Report, troubles: &[String]) -> String {
    let hub = if r.hub.connected { format!("connected, Nedry {}", r.hub.version) } else { "not connected".into() };
    let mut text = format!("nedry {} on {}\nhub: {hub}\nwaiting: {}", r.version, r.host, r.waiting.len());
    for w in &r.waiting {
        let seconds = w.expires_at.saturating_sub(daemon::now());
        let who = w.requester.as_deref().unwrap_or("a new policy");
        let left = match seconds {
            3600.. => format!("{} h {} min", seconds / 3600, seconds % 3600 / 60),
            _ => format!("{}:{:02}", seconds / 60, seconds % 60),
        };
        text += &format!("\n  {}  {who}, {left} left", w.code);
    }
    if r.undelivered > 0 {
        text += &format!("\nrunning or not delivered yet, for other hosts: {}", r.undelivered);
    }
    if let Some(note) = &r.policy_note {
        text += &format!("\nNOTE: {note}");
    }
    if troubles.is_empty() {
        return text + "\nEverything works.";
    }
    troubles.iter().fold(text, |text, one| format!("{text}\nPROBLEM: {one}"))
}

fn whoami(r: &Report) -> String {
    let mut text = r
        .requester
        .as_ref()
        .map_or(String::new(), |me| format!("{} on {} (uid {})", me.name, r.host, me.uid.unwrap_or_default()));
    if let Some(why) = r.locked.as_ref().or(r.policy_error.as_ref()) {
        return format!("{text}\nNothing for now: {why}");
    }
    for one in &r.can {
        text += &format!("\n  {}", line(one));
    }
    if r.can.is_empty() { text + "\n  The policy gives it nothing." } else { text }
}

fn line(p: &Permission) -> String {
    if p.can == "any" || p.can == "updates" {
        let what = if p.can == "updates" { "updates of Nedry" } else { "any command" };
        let wait = p.wait_hours.map_or(String::new(), |h| format!(", and it waits up to {h} h for that"));
        return format!("{what} as {}, if {} approves it{wait}", p.run_as.join(" or "), p.approvers.join(" or "));
    }
    let repos: Vec<_> = p.repos.iter().map(ToString::to_string).collect();
    match p.can.as_str() {
        "git-read" => format!("read without asking: {}", repos.join(", ")),
        "git-push" => {
            let tags = p.tags.iter().map(|t| format!("new tags {t}"));
            let where_to: Vec<_> = p.branches.iter().cloned().chain(tags).collect();
            format!("push to {} of {}, if {} approves it", where_to.join(" or "), repos.join(" or "), p.approvers.join(" or "))
        }
        // Of a newer nedryd: never as something that is allowed without asking.
        other => format!("{other}, which this version of the program does not know"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_permission_in_words() {
        let p = |can: &str| Permission {
            rule: "r".into(),
            can: can.into(),
            run_as: vec!["root".into()],
            repos: vec!["github:a/b".parse().unwrap()],
            branches: vec!["bot/*".into()],
            tags: vec!["v*".into()],
            approvers: vec!["admin".into()],
            wait_hours: None,
        };
        assert_eq!(line(&p("any")), "any command as root, if admin approves it");
        assert_eq!(line(&p("updates")), "updates of Nedry as root, if admin approves it");
        assert_eq!(line(&p("git-read")), "read without asking: github:a/b");
        assert_eq!(line(&p("git-push")), "push to bot/* or new tags v* of github:a/b, if admin approves it");
        assert!(line(&p("new")).contains("does not know"));
    }
}
