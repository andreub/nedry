//! The pretend GitHub of the demo: `pretend-github FOLDER REPOSITORIES NAME PORT`. It makes the key of an app in that folder.

use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [at, git, name, port] = args.as_slice() else { panic!("pretend-github FOLDER REPOSITORIES NAME PORT") };
    let nedry = Path::new("/usr/local/bin/nedry");
    let port = port.parse().expect("a port");
    let _api = nedry_testkey::github::Api::start(at.as_ref(), git.as_ref(), Path::new("/etc/nedry"), nedry, name, port);
    println!("ready");
    loop {
        std::thread::park();
    }
}
