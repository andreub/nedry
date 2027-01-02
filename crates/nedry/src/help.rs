//! `nedry help`, and the help of each command.

use crate::{access, admin, approver, cli, git, git_push, host_key, install, keys, notifier, pulls, skill, status};

/// Title of each group, and its commands with what they do.
const GROUPS: [(&str, &[(&str, &str)]); 4] = [
    (
        "Ask",
        &[
            ("run", "Run a command as root, or as another user, once it is approved"),
            ("push", "Push a branch to GitHub, once it is approved"),
            ("pr", "Read pull requests, and write on them once it is approved"),
            ("access", "Get a GitHub repository, once it is approved"),
            ("whoami", "Show what this user may do here"),
            ("status", "Show if Nedry works here, and what is waiting"),
        ],
    ),
    (
        "Agents, as their user",
        &[("skill", "Teach an agent how to ask"), ("git", "Use private GitHub repositories through Nedry")],
    ),
    (
        "This host, as root",
        &[
            ("install", "Install Nedry, or update it"),
            ("verify", "Check that this host is well protected"),
            ("uninstall", "Remove Nedry"),
            ("approver", "Choose who may approve"),
            ("policy", "Show or change what each requester may do"),
            ("key", "Manage the keys of repositories"),
            ("keeper", "Say to the keeper who this host is"),
            ("lock", "Refuse everything at once, or one requester"),
            ("unlock", "Undo it"),
            ("host", "Print the code of this host, to accept it on the hub"),
            ("notify", "Send a test notification"),
        ],
    ),
    ("Other", &[("help", "Show this help, or the one of a command"), ("version", "Show the version")]),
];
const HOST: &str = "nedry host [DIR]    print the code that identifies this host (DIR: by default /etc/nedry)";
const VERSION: &str = "nedry version    print the version, and which protocols it speaks with the hub";

pub fn all() -> String {
    let mut text = "Privileged commands that a person approves on their phone.\n\nUsage:\n  nedry COMMAND [OPTIONS]\n".to_owned();
    for (title, commands) in GROUPS {
        text += &format!("\n{title}:\n");
        for (name, what) in commands {
            text += &format!("  {name:<10} {what}\n");
        }
    }
    text + "\nFor one command: nedry COMMAND --help"
}

fn of(command: &str) -> Option<&'static str> {
    Some(match command {
        "run" => cli::USAGE,
        "status" | "whoami" => status::USAGE,
        "skill" => skill::USAGE,
        "git" => git::USAGE,
        "push" => git_push::USAGE,
        "pr" => pulls::USAGE,
        "access" => access::USAGE,
        "install" | "verify" | "uninstall" => install::USAGE,
        "approver" => approver::USAGE,
        "policy" | "lock" | "unlock" => admin::USAGE,
        "key" => keys::USAGE,
        "keeper" => host_key::USAGE,
        "host" => HOST,
        "notify" => notifier::USAGE,
        "version" => VERSION,
        _ => return None,
    })
}

pub fn main(command: Option<&str>) -> i32 {
    match command {
        None | Some("help" | "--help" | "-h") => println!("{}", all()),
        Some(command) => match of(command) {
            Some(text) => println!("{text}"),
            None => return unknown(command),
        },
    }
    0
}

pub fn unknown(command: &str) -> i32 {
    eprintln!("nedry: there is no command {command:?}\nFor the list: nedry --help");
    2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_command_of_the_list_has_help() {
        for (_, commands) in GROUPS {
            for (name, _) in commands {
                assert!(*name == "help" || of(name).is_some_and(|text| text.contains(&format!("nedry {name}"))), "{name}");
            }
        }
        assert!(all().lines().all(|l| l.chars().count() <= 80));
    }
}
