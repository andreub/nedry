//! The second view: host-a writes a page for each pending request, and removes it once the request is answered.

mod common;

use common::*;
use nedry_core::code;

#[test]
fn the_page_exists_while_the_request_waits() {
    let mut w = World::new();
    let view = w.dir.join("view");
    // The setting is read when the daemon starts, so host-a is started again with it.
    w.stop_host("host-a");
    let config = w.dir.join("host-a/nedryd.yaml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, format!("{text}view_dir: \"{}\"\n", view.display())).unwrap();
    w.start_host("host-a");

    // Approved: the page is there while it waits, and gone after the answer.
    let asked = w.ask("host-a", &["--", "echo", "view-check"]);
    let page = view.join(format!("{}.html", asked.id));
    let html = std::fs::read_to_string(&page).expect("the page exists while the request waits");
    let (_, bytes) = w.look(&asked.id);
    assert!(html.contains(&code(&bytes)), "the page has the code of the request");
    assert!(html.contains("view-check") && html.contains("bot (uid"), "{html}");
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0);
    assert!(!page.exists(), "the page is gone after approval");

    // Denied: the same, and the command does not run.
    let asked = w.ask("host-a", &["--", "echo", "view-denied"]);
    let page = view.join(format!("{}.html", asked.id));
    assert!(page.exists());
    w.deny(&asked.id);
    assert_eq!(asked.end().code, 120);
    assert!(!page.exists(), "the page is gone after denial");
}
