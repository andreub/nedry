//! `nedry`: the command line of the requester, and with `nedry daemon` the root broker of a host.

mod approver;
mod cli;
mod config;
mod daemon;
mod hub;
mod install;
mod limiter;
mod notifier;
mod runner;
mod skill;

use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("daemon") => daemon::main(args.get(1).map_or("/etc/nedry", String::as_str)),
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
        Some("version" | "--version" | "-V") => {
            println!("nedry {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Some("run") => cli::run(args.get(1..).unwrap_or_default()),
        _ => {
            eprintln!("{}", cli::USAGE);
            2
        }
    };
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
