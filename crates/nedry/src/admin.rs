//! `nedry policy`, `lock` and `unlock`: what root does by hand on the host, without the hub and without the phone.

use std::io::{BufRead, Write};
use std::path::Path;

use nedry_core::{MAX_POLICY_BYTES, PolicyChange};
use nedry_policy::{Change, What};

use crate::{config, signed};

pub const USAGE: &str = "\
On a host, as root:

  nedry policy show          the policy and the requesters that are active
  nedry policy check DIR     what the files in DIR would change, without changing it
  nedry policy set DIR       the same, and then change it (--yes: without asking)
  nedry lock [REQUESTER]     refuse everything from now on, or everything of one requester
  nedry unlock [REQUESTER]

DIR has policy.yaml, and requesters.yaml too unless the policy has a requesters section. A file that is missing stays as it
is; a policy with the section has no requesters.yaml.
A lock stays after a restart. A command that is already running goes on.
Options: --config DIR (default /etc/nedry)";

pub fn main(args: &[String]) -> i32 {
    let (mut dir, mut words, mut yes) = ("/etc/nedry".to_owned(), Vec::new(), false);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => dir = args.next().cloned().unwrap_or_default(),
            "--yes" => yes = true,
            word => words.push(word),
        }
    }
    let dir = Path::new(&dir);
    let result = if !rustix::process::geteuid().is_root() {
        Err("only root can do this (sudo)".to_owned())
    } else {
        match (words.as_slice(), yes) {
            (["policy", "show"], false) => show(dir),
            (["policy", "check", from], false) => change(dir, Path::new(from), Mode::Check),
            (["policy", "set", from], _) => change(dir, Path::new(from), if yes { Mode::Set } else { Mode::Ask }),
            (["lock"], false) => {
                config::lock(dir, None).map(|()| println!("Locked: this host refuses everything until sudo nedry unlock"))
            }
            (["lock", who], false) => {
                config::lock(dir, Some(who)).map(|()| println!("Locked: {who} is refused until sudo nedry unlock {who}"))
            }
            (["unlock"], false) => config::unlock(dir, None).map(|()| println!("Unlocked.")),
            (["unlock", who], false) => config::unlock(dir, Some(who)).map(|()| println!("Unlocked: {who}.")),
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

fn show(dir: &Path) -> Result<(), String> {
    let (policy, requesters) = {
        let _lock = config::lock_shared(dir)?;
        config::policy_texts(dir)?
    };
    println!("# policy.yaml\n{}", policy.trim_end());
    if !requesters.is_empty() {
        println!("\n# requesters.yaml\n{}", requesters.trim_end());
    }
    if let Err(why) = config::not_locked(dir, None) {
        println!("\n# {why}");
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
enum Mode {
    Check,
    Ask,
    Set,
}

fn change(dir: &Path, from: &Path, mode: Mode) -> Result<(), String> {
    let old = {
        let _lock = config::lock_shared(dir)?;
        config::policy_texts(dir)?
    };
    let file = |name: &str, now: &str| match std::fs::read_to_string(from.join(name)) {
        Ok(text) if text.len() > MAX_POLICY_BYTES => Err(format!("{name} is too long")),
        // An empty text is how the rest knows that there is no file.
        Ok(text) if text.trim().is_empty() => Err(format!("{name} is empty: delete it, or fill it in")),
        Ok(text) => Ok((text, true)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((now.to_owned(), false)),
        Err(e) => Err(format!("{}: {e}", from.join(name).display())),
    };
    let (policy, one) = file("policy.yaml", &old.0)?;
    let (requesters, two) = match file("requesters.yaml", &old.1)? {
        (text, true) => (text, true),
        // A policy with the section has no requesters.yaml: the one of the host goes too.
        (_, false) if nedry_policy::has_section(&policy)? => (String::new(), false),
        kept => kept,
    };
    if !one && !two {
        return Err(format!("{} has no policy.yaml and no requesters.yaml", from.display()));
    }
    // It fails if a file is not valid as a whole, before anything changes.
    let found = signed::compare((&old.0, &old.1), (&policy, &requesters))?;
    if old == (policy.clone(), requesters.clone()) {
        println!("It is the policy that this host has now.");
        return Ok(());
    }
    if found.is_empty() {
        println!("The text changes, but nobody gains or loses anything.");
    }
    for one in &found {
        println!("{}", line(one));
    }
    match mode {
        Mode::Check => {
            println!("Nothing was changed.");
            return Ok(());
        }
        Mode::Ask => {
            print!("Type yes to change it: ");
            let _ = std::io::stdout().flush();
            let mut answer = String::new();
            std::io::stdin().lock().read_line(&mut answer).map_err(|e| e.to_string())?;
            if answer.trim() != "yes" {
                return Err("Nothing was changed".into());
            }
        }
        Mode::Set => {}
    }
    let _lock = config::lock_keys(dir)?;
    // Somebody may have signed another one on the phone while this one waited for the answer.
    let now = config::policy_texts(dir)?;
    if PolicyChange::hash(&now.0, &now.1) != PolicyChange::hash(&old.0, &old.1) {
        return Err("the policy changed in the meantime. Nothing was changed: run it again".into());
    }
    config::write_policy(dir, &policy, &requesters)?;
    println!("Changed. The rules are active now, and new requesters can ask in a few seconds.");
    Ok(())
}

fn line(change: &Change) -> String {
    let what = match &change.what {
        What::Requester { name } => format!("{name} has rules"),
        What::RunAs { requester, user } => format!("{requester} may ask to run as {user}"),
        What::Updates { requester } => format!("{requester} may ask to update Nedry, and nothing else"),
        What::Waits { requester, user, hours } => {
            format!("what {requester} asks as {user} waits {hours} h for an answer, instead of the usual minutes")
        }
        What::Account { requester, account } => format!("{requester} is the account {account}"),
        What::Read { requester, repo } => format!("{requester} may read {repo} without asking"),
        What::Push { requester, repo, branches, approver } => {
            format!("{requester} may ask to push to {branches} of {repo}, and {approver} may approve it")
        }
        What::Pulls { requester, repo, approver } => {
            format!("{approver} may approve what {requester} writes on the pull requests of {repo}")
        }
        What::Output { requester, user } => format!("{requester} gets the output of what it runs as {user}, through the hub"),
        What::Approver { requester, user, approver } => format!("{approver} may approve {requester} as {user}"),
    };
    format!("{}  {what}", if change.gain { "+ gains" } else { "- loses" })
}
