//! The keeper in a container of its own: level 2. In level 1 the hub has it inside, and this program does not run.

use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| matches!(a.as_str(), "version" | "--version" | "-V")) {
        println!("{}", nedry_core::about("nedry-keeper"));
        return;
    }
    let file = std::env::var("NEDRY_KEEPER_CONFIG").unwrap_or_else(|_| "/etc/nedry-keeper/keeper.yaml".into());
    if let Err(e) = run(Path::new(&file), &args) {
        eprintln!("nedry-keeper: {e}");
        std::process::exit(1);
    }
}

fn run(file: &Path, args: &[String]) -> Result<(), String> {
    use nedry_keeper::serve::{Service, Settings};
    // It works without the file: everything has a usual value.
    let settings: Settings = match std::fs::read_to_string(file) {
        Ok(text) => serde_saphyr::from_str(&text).map_err(|e| format!("{}: {e}", file.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Settings::default(),
        Err(e) => return Err(format!("{}: {e}", file.display())),
    };
    if args.is_empty() {
        println!("{} starts", nedry_core::about("nedry-keeper"));
        return Service::load(&settings)?.serve(&settings.socket);
    }
    nedry_keeper::command(&settings.data, args)
}
