//! Every program says which version it is, without a configuration and without privileges.

mod common;

use std::os::unix::process::CommandExt;
use std::process::Command;

use common::*;

#[test]
fn every_program_says_its_version() {
    for name in ["nedry", "nedry-hub", "nedry-notify"] {
        for word in ["version", "--version", "-V"] {
            let out = Command::new(binary(name)).arg(word).env_clear().uid(BOT).gid(BOT).output().unwrap();
            assert!(out.status.success(), "{name} {word}: {}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(String::from_utf8_lossy(&out.stdout), format!("{name} {}\n", env!("CARGO_PKG_VERSION")));
        }
    }
}
