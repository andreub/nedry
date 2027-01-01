//! The pretend GitHub of the demo.
//!   pretend-github FOLDER REPOSITORIES NAME PORT   runs it. It makes the key of an app in that folder
//!   pretend-github app SOCKET                      gives its app to a keeper, like the page of the hub does

use std::io::{Read, Write};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [order, socket] if order == "app" => app(socket),
        [at, git, name, port] => {
            let port = port.parse().expect("a port");
            let _api = nedry_testkey::github::Api::start(at.as_ref(), git.as_ref(), name, port);
            println!("ready");
            loop {
                std::thread::park();
            }
        }
        _ => panic!("pretend-github FOLDER REPOSITORIES NAME PORT, or pretend-github app SOCKET"),
    }
}

fn app(socket: &str) {
    let mut link = std::os::unix::net::UnixStream::connect(socket).expect("the keeper");
    let ask = br#"{"ask":"app","code":"the-code"}"#;
    link.write_all(&u32::try_from(ask.len()).expect("short").to_be_bytes()).expect("write");
    link.write_all(ask).expect("write");
    let mut said = Vec::new();
    link.read_to_end(&mut said).expect("read");
    let said = String::from_utf8_lossy(said.get(4..).unwrap_or_default()).into_owned();
    assert!(said.contains("done"), "{said}");
}
