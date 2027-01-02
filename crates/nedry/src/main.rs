//! `nedry`: the command line of the requester, and with `nedry daemon` the root broker of a host.

mod access;
mod admin;
mod approver;
mod cli;
mod config;
mod daemon;
mod far;
mod git;
mod git_push;
mod help;
mod host_key;
mod hub;
mod install;
mod keys;
mod limiter;
mod look;
mod notifier;
mod pull_write;
mod pulls;
mod pushes;
mod runner;
mod signed;
mod skill;
mod status;
mod view;

use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("help" | "--help" | "-h") => help::main(args.get(1).map(String::as_str)),
        Some(command) if matches!(args.get(1).map(String::as_str), Some("--help" | "-h")) => help::main(Some(command)),
        Some("daemon") => daemon::main(args.get(1).map_or("/etc/nedry", String::as_str)),
        Some("policy" | "lock" | "unlock") => admin::main(&args),
        Some("approver") => approver::main(args.get(1..).unwrap_or_default()),
        Some("notify") => notifier::main(args.get(1..).unwrap_or_default()),
        Some("host") => {
            match (|dir| config::host_code(&config::load(dir)?, dir))(Path::new(args.get(1).map_or("/etc/nedry", String::as_str)))
            {
                Ok(code) => {
                    println!("{code}");
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        Some(order @ ("install" | "verify" | "uninstall")) => install::main(order, args.get(1..).unwrap_or_default()),
        Some("skill") => skill::main(args.get(1..).unwrap_or_default()),
        Some("access") => access::main(args.get(1..).unwrap_or_default()),
        Some("keeper") => host_key::main(args.get(1..).unwrap_or_default()),
        Some("key") => keys::main(args.get(1..).unwrap_or_default()),
        Some("git") => git::main(args.get(1..).unwrap_or_default()),
        Some("git-look") => look::main(args.get(1..).unwrap_or_default()),
        Some("push") => git_push::main(args.get(1..).unwrap_or_default()),
        Some("pr") => pulls::main(args.get(1..).unwrap_or_default()),
        Some("git-ssh") => git::ssh(args.get(1..).unwrap_or_default()),
        Some("version" | "--version" | "-V") => {
            println!("{}", nedry_core::about("nedry"));
            0
        }
        Some(order @ ("status" | "whoami")) => status::main(order, args.get(1..).unwrap_or_default()),
        Some("run") => cli::run(args.get(1..).unwrap_or_default()),
        Some(other) => help::unknown(other),
        None => {
            eprintln!("{}", help::all());
            2
        }
    };
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
