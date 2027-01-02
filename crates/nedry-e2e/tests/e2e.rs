//! One hub, two hosts and a software passkey. Most tests are attacks: nothing may run without a valid approval.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::{Duration, Instant};

use common::*;
use nedry_testkey::Forge;

fn text(w: &World, name: &str) -> String {
    w.dir.join(name).to_str().unwrap().to_owned()
}

fn write_private(w: &World, path: &str, content: &str) {
    let path = w.dir.join(path);
    std::fs::write(&path, content).unwrap();
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).unwrap();
}

/// Time for something that must not happen.
fn settle() {
    std::thread::sleep(Duration::from_millis(300));
}

#[test]
fn an_approved_command_runs_as_root_with_a_clean_environment() {
    let w = World::new();
    let asked = w.ask("host-a", &["--reason", "check", "--", "sh", "-c", "id -u; env | sort; echo oops >&2; exit 7"]);
    let shown: serde_json::Value = serde_json::from_slice(&w.look(&asked.id).1).unwrap();
    assert_eq!(shown["host"], "host-a");
    assert_eq!(shown["requester"], serde_json::json!({ "name": "bot", "uid": 1002 }));
    assert_eq!(shown["reason"], "check");
    assert_eq!(shown["flags"], serde_json::json!(["inline-shell", "mutable-folder"]));
    w.approve(&asked.id);
    let id = asked.id.clone();
    let end = asked.end();
    assert_eq!((end.code, end.stderr.as_str()), (7, "oops\n"));
    let lines: Vec<&str> =
        end.stdout.lines().filter(|l| !l.starts_with("PWD=") && !l.starts_with("SHLVL=") && !l.starts_with("_=")).collect();
    let path = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    assert_eq!(lines, ["0", "HOME=/root", "LANG=C.UTF-8", path]);
    settle();
    assert_eq!(w.look(&id).0, "failed");
}

#[test]
fn a_command_can_run_as_another_user() {
    let w = World::new();
    let script = w.home(BOT).join("who.sh");
    // The approved copy can be read by that user, but not changed.
    std::fs::write(&script, "id -un; echo $HOME; echo evil >> $0; echo x > $(dirname $0)/new; cat $0 | wc -l\n").unwrap();
    let asked = w.ask("host-a", &["--as", "www-data", "--", "sh", "who.sh"]);
    let shown: serde_json::Value = serde_json::from_slice(&w.look(&asked.id).1).unwrap();
    assert_eq!(shown["run_as"], "www-data");
    w.approve(&asked.id);
    let end = asked.end();
    assert_eq!((end.code, end.stdout.as_str()), (0, "www-data\n/var/www\n1\n"), "{}", end.stderr);
    assert_eq!(end.stderr.matches("ermission denied").count(), 2, "{}", end.stderr);
    w.logged("host-a", "\"as\":\"www-data\"");

    // What the policy does not name never reaches the phone.
    for (who, uid, user) in [("bot", BOT, "daemon"), ("reviewer", REVIEWER, "www-data"), ("bot", BOT, "33"), ("bot", BOT, "")] {
        let end = w.nedry("host-a", who, uid, &["--as", user, "--", "true"]).output().unwrap();
        assert_eq!(end.status.code(), Some(122), "{who} as {user:?}");
        assert!(!String::from_utf8_lossy(&end.stderr).contains("/r/"));
    }
}

/// Homes are usually private: the current folder of the requester is no use for another user.
#[test]
fn a_folder_that_the_user_cannot_enter_is_said_before_asking() {
    let w = World::new();
    std::fs::set_permissions(w.home(BOT), PermissionsExt::from_mode(0o700)).unwrap();
    let end = w.nedry("host-a", "bot", BOT, &["--as", "www-data", "--", "pwd"]).output().unwrap();
    let text = String::from_utf8_lossy(&end.stderr);
    assert!(end.status.code() == Some(122) && text.contains("--dir") && !text.contains("/r/"), "{text}");
    for args in [["--as", "www-data", "--dir", "/var", "--", "pwd"], ["--dir", "/var", "--as", "www-data", "--", "pwd"]] {
        let asked = w.ask("host-a", &args);
        w.approve(&asked.id);
        assert_eq!(asked.end().stdout, "/var\n");
    }
    let asked = w.ask("host-a", &["--", "pwd"]);
    w.approve(&asked.id);
    assert_eq!(asked.end().stdout.trim(), w.home(BOT).to_str().unwrap(), "root can");
}

#[test]
fn a_user_that_the_policy_names_must_exist() {
    let w = World::new();
    write_private(&w, "host-a/policy.yaml", &POLICY.replace("www-data", "nobody-here"));
    let end = w.nedry("host-a", "bot", BOT, &["--as", "nobody-here", "--", "true"]).output().unwrap();
    assert_eq!(end.status.code(), Some(122));
    assert!(String::from_utf8_lossy(&end.stderr).contains("no user called nobody-here"));
}

#[test]
fn steps_stop_at_the_first_failure() {
    let w = World::new();
    let asked = w.ask("host-a", &["--step", "echo one", "--step", "false", "--step", "echo two"]);
    w.approve(&asked.id);
    let end = asked.end();
    assert_eq!((end.code, end.stdout.as_str()), (1, "one\n"));
}

#[test]
fn a_denied_command_does_not_run() {
    let w = World::new();
    let mark = text(&w, "mark");
    let asked = w.ask("host-a", &["--", "touch", &mark]);
    w.deny(&asked.id);
    assert_eq!(asked.end().code, 120);
    assert!(!w.dir.join("mark").exists());
}

/// The hub (or whoever controls it) can send any answer to the host.
#[test]
fn a_lying_hub_cannot_approve() {
    let w = World::new();
    let mark = text(&w, "mark");
    let f = Forge::default;
    let old = {
        let asked = w.ask("host-a", &["--", "true"]);
        let answer = w.sign(&asked.id);
        assert_eq!(w.answer(&asked.id, &answer), 200);
        assert_eq!(asked.end().code, 0);
        answer
    };
    let forged = |bytes: &[u8], forge: Forge| w.key.sign(bytes, ORIGIN, NAME, &forge);
    type Attack<'a> = (&'a str, Box<dyn Fn(&[u8]) -> nedry_core::Assertion + 'a>);
    let attacks: Vec<Attack> = vec![
        ("replays an old approval", Box::new(|_| old.clone())),
        ("no ML-DSA signature", Box::new(|b| nedry_core::Assertion { mldsa65: String::new(), ..forged(b, f()) })),
        ("no passkey signature", Box::new(|b| nedry_core::Assertion { es256: String::new(), ..forged(b, f()) })),
        ("another passkey", Box::new(|b| nedry_testkey::SoftKey::new().sign(b, ORIGIN, NAME, &f()))),
        (
            "another passkey with the pinned id",
            Box::new(|b| nedry_core::Assertion {
                credential_id: w.key.id.clone(),
                ..nedry_testkey::SoftKey::new().sign(b, ORIGIN, NAME, &f())
            }),
        ),
        ("no user verification", Box::new(|b| forged(b, Forge { flags: Some(1), ..f() }))),
        ("another site", Box::new(|b| forged(b, Forge { origin: Some("https://evil.example"), ..f() }))),
        ("changed request", Box::new(|b| forged(&[b, b" "].concat(), f()))),
    ];
    for (name, attack) in attacks {
        let asked = w.ask("host-a", &["--", "touch", &mark]);
        let bytes = w.look(&asked.id).1;
        assert_eq!(w.answer(&asked.id, &attack(&bytes)), 200, "{name}");
        assert_eq!(asked.end().code, 123, "{name}");
        assert!(!w.dir.join("mark").exists(), "{name}");
    }
}

#[test]
fn approvals_do_not_move_between_hosts() {
    let w = World::new();
    let (mark_a, mark_b) = (text(&w, "a"), text(&w, "b"));
    let a = w.ask("host-a", &["--", "touch", &mark_a]);
    let b = w.ask("host-b", &["--", "touch", &mark_b]);
    // The hub swaps the answers of two real approvals.
    let (for_a, for_b) = (w.sign(&a.id), w.sign(&b.id));
    w.answer(&a.id, &for_b);
    w.answer(&b.id, &for_a);
    assert_eq!((a.end().code, b.end().code), (123, 123));
    assert!(!w.dir.join("a").exists() && !w.dir.join("b").exists());
}

#[test]
fn a_host_only_accepts_the_approvers_pinned_on_it() {
    let w = World::with(Setup { other_key_on_b: true, ..Setup::default() });
    for (host, code) in [("host-a", 0), ("host-b", 123)] {
        let asked = w.ask(host, &["--", "true"]);
        w.approve(&asked.id);
        assert_eq!(asked.end().code, code, "{host}");
    }
}

#[test]
fn a_host_cannot_speak_for_another() {
    let w = World::new();
    let asked = w.ask("host-b", &["--", "true"]);
    let bytes = w.look(&asked.id).1;
    let path = "/api/v1/requests";
    assert_eq!(w.call(Some(w.token("host-a")), "POST", path, &bytes).0, 403);
    assert_eq!(w.call(Some("wrong".into()), "POST", path, &bytes).0, 401);
    assert_eq!(w.call(None, "POST", path, &bytes).0, 401);
    let end = br#"{"state":"denied","exit":null}"#;
    assert_eq!(w.call(Some(w.token("host-a")), "POST", &format!("{path}/{}/result", asked.id), end).0, 404);
    assert_eq!(w.look(&asked.id).0, "pending");
}

#[test]
fn the_approved_copy_of_a_script_is_what_runs() {
    let w = World::new();
    let script = w.home(BOT).join("deploy.sh");
    std::fs::write(&script, "echo approved $1\n").unwrap();
    let asked = w.ask("host-a", &["--", "bash", "deploy.sh", "x"]);
    let shown: serde_json::Value = serde_json::from_slice(&w.look(&asked.id).1).unwrap();
    assert_eq!(shown["steps"][0]["argv"], serde_json::json!(["/usr/bin/bash", "{deploy.sh}", "x"]));
    std::fs::write(&script, "echo changed\n").unwrap();
    w.approve(&asked.id);
    assert_eq!(asked.end().stdout, "approved x\n");
    assert_eq!(std::fs::read_dir(w.dir.join("run-host-a/jobs")).unwrap().count(), 0, "the copy is removed");
}

#[test]
fn a_requester_cannot_attach_a_file_it_cannot_read() {
    let w = World::new();
    write_private(&w, "secret", "top secret");
    let end = w.nedry("host-a", "bot", BOT, &["--file", &text(&w, "secret"), "--", "true"]).output().unwrap();
    assert_eq!(end.status.code(), Some(122));
    assert!(String::from_utf8_lossy(&end.stderr).contains("Permission denied"));
}

#[test]
fn requesters_are_separate() {
    let w = World::new();
    // Another user's socket cannot be opened.
    let end = w.nedry("host-a", "bot", REVIEWER, &["--", "true"]).output().unwrap();
    assert_eq!(end.status.code(), Some(123));
    // Not in the policy: refused at once, and there is no link because it never reached the hub.
    let end = w.nedry("host-a", "stranger", STRANGER, &["--", "true"]).output().unwrap();
    assert_eq!(end.status.code(), Some(122));
    assert!(!String::from_utf8_lossy(&end.stderr).contains("/r/"));
    // Two requesters wait at the same time; the same one cannot.
    let first = w.ask("host-a", &["--", "true"]);
    let other = Asked::wait(w.nedry("host-a", "reviewer", REVIEWER, &["--", "true"]).spawn().unwrap());
    w.approve(&first.id);
    w.approve(&other.id);
    assert_eq!((first.end().code, other.end().code), (0, 0));
}

#[test]
fn several_wait_at_once_and_each_answer_is_for_its_own() {
    let w = World::with(Setup { limits: Some("{waiting: 3}"), ..Setup::default() });
    let [first, second, third] = ["one", "two", "three"].map(|t| w.ask("host-a", &["--", "echo", t]));
    let end = w.nedry("host-a", "bot", BOT, &["--", "true"]).output().unwrap();
    assert!(end.status.code() == Some(122) && String::from_utf8_lossy(&end.stderr).contains("already has 3 requests waiting"));
    // In any order, and a denial is only for one.
    w.approve(&third.id);
    assert_eq!(third.end().stdout, "three\n");
    w.deny(&first.id);
    assert_eq!(first.end().code, 120);
    let fourth = w.ask("host-a", &["--", "echo", "four"]);
    // The signature of one is no good for another.
    assert_eq!(w.answer(&second.id, &w.sign(&fourth.id)), 200);
    assert_eq!(second.end().code, 123);
    w.approve(&fourth.id);
    assert_eq!(fourth.end().stdout, "four\n");
}

#[test]
fn root_even_with_the_socket_is_not_the_requester() {
    let w = World::new();
    assert_eq!(w.nedry("host-a", "bot", 0, &["--", "true"]).output().unwrap().status.code(), Some(123));
}

#[test]
fn if_the_requester_leaves_a_late_approval_does_nothing() {
    let w = World::new();
    let mut asked = w.ask("host-a", &["--", "touch", &text(&w, "mark")]);
    let answer = w.sign(&asked.id);
    asked.child.kill().unwrap();
    asked.child.wait().unwrap();
    settle();
    assert_eq!(w.look(&asked.id).0, "cancelled");
    assert_eq!(w.answer(&asked.id, &answer), 409);
    settle();
    assert!(!w.dir.join("mark").exists());
}

/// A cut `ssh` or `docker exec` without a terminal: the program gets no signal, only its output closes.
#[test]
fn it_is_cancelled_too_if_only_the_output_closes() {
    let w = World::new();
    let mut asked = w.ask("host-a", &["--", "touch", &text(&w, "mark")]);
    let answer = w.sign(&asked.id);
    settle();
    assert_eq!(w.look(&asked.id).0, "pending");
    drop(asked.child.stdout.take().unwrap());
    settle();
    assert_eq!(w.look(&asked.id).0, "cancelled");
    assert_eq!(w.answer(&asked.id, &answer), 409);
    assert_eq!(asked.child.wait().unwrap().code(), Some(120));
    assert!(!w.dir.join("mark").exists());
}

/// Once it runs, a closed output does not hide how it ended, also if it has not written anything.
#[test]
fn a_silent_command_keeps_its_exit_code_if_the_output_closes() {
    let w = World::new();
    let mut asked = w.ask("host-a", &["--", "sh", "-c", "sleep 2; exit 7"]);
    w.approve(&asked.id);
    becomes(&w, &asked.id, "running");
    settle();
    drop(asked.child.stdout.take().unwrap());
    assert_eq!(asked.child.wait().unwrap().code(), Some(7));
}

#[test]
fn the_policy_in_force_when_approving_is_what_counts() {
    let w = World::new();
    let asked = w.ask("host-a", &["--", "touch", &text(&w, "mark")]);
    write_private(&w, "host-a/policy.yaml", "version: 1\nrules: []\n");
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 122);
    // A file with something unknown stops everything.
    write_private(&w, "host-a/policy.yaml", &POLICY.replace("approval: required", "approval: auto"));
    assert_eq!(w.nedry("host-a", "bot", BOT, &["--", "true"]).output().unwrap().status.code(), Some(122));
    // The same if others can read or change it.
    write_private(&w, "host-a/policy.yaml", POLICY);
    std::fs::set_permissions(w.dir.join("host-a/policy.yaml"), PermissionsExt::from_mode(0o666)).unwrap();
    assert_eq!(w.nedry("host-a", "bot", BOT, &["--", "true"]).output().unwrap().status.code(), Some(122));
    assert!(!w.dir.join("mark").exists());
}

#[test]
fn a_removed_approver_stops_at_once() {
    let w = World::new();
    let asked = w.ask("host-a", &["--", "true"]);
    write_private(&w, "host-a/approvers.yaml", "admin: []\n");
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 123);
}

#[test]
fn the_hub_can_restart_while_a_request_waits() {
    let mut w = World::new();
    let asked = w.ask("host-a", &["--", "echo", "still here"]);
    w.stop_hub();
    w.start_hub();
    let path = format!("/api/v1/requests/{}", asked.id);
    let deadline = Instant::now() + PATIENCE;
    while w.call(None, "GET", &path, b"").0 != 200 {
        assert!(Instant::now() < deadline, "the host did not publish it again");
        std::thread::sleep(Duration::from_millis(50));
    }
    w.approve(&asked.id);
    assert_eq!(asked.end().stdout, "still here\n");
}

#[test]
fn without_a_hub_nothing_runs() {
    let mut w = World::new();
    w.stop_hub();
    let end = w.nedry("host-a", "bot", BOT, &["--", "touch", &text(&w, "mark")]).output().unwrap();
    assert_eq!(end.status.code(), Some(123));
    assert!(!w.dir.join("mark").exists());
}

#[test]
fn denials_in_a_row_pause_the_requester() {
    let w = World::with(Setup { limits: Some("{denials: 2, pause_seconds: 60}"), ..Setup::default() });
    for _ in 0..2 {
        let asked = w.ask("host-a", &["--", "true"]);
        w.deny(&asked.id);
        assert_eq!(asked.end().code, 120);
    }
    let end = w.nedry("host-a", "bot", BOT, &["--", "true"]).output().unwrap();
    assert_eq!(end.status.code(), Some(122));
    assert!(String::from_utf8_lossy(&end.stderr).contains("denied several times in a row, so it has to wait 1 min"));
}

#[test]
fn a_command_over_its_time_ends_with_its_children() {
    let w = World::with(Setup { limits: Some("{command_seconds: 1}"), ..Setup::default() });
    let start = Instant::now();
    let asked = w.ask("host-a", &["--", "sh", "-c", "sleep 4321 & sleep 4321"]);
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 137);
    assert!(start.elapsed() < PATIENCE);
    let left = std::fs::read_dir("/proc").unwrap().flatten().any(|p| {
        std::fs::read(p.path().join("cmdline")).is_ok_and(|c| c == b"sleep\x004321\x00")
            && std::fs::read_to_string(p.path().join("stat")).is_ok_and(|s| !s.contains(") Z "))
    });
    assert!(!left);
}

/// A peer that only offers classical key exchange cannot connect, in either direction.
#[test]
fn classical_tls_is_refused() {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let w = World::new();
    let classical = || {
        let mut p = default_provider();
        p.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1];
        std::sync::Arc::new(p)
    };
    let pem = std::fs::read(w.dir.join("cert.pem")).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&pem).unwrap()).unwrap();
    let mut client = w.client(None);
    let config = rustls::ClientConfig::builder_with_provider(classical()).with_safe_default_protocol_versions().unwrap();
    client.tls = std::sync::Arc::new(config.with_root_certificates(roots).with_no_client_auth());
    let mut conn = client.connect(Duration::from_secs(5)).unwrap();
    let error = client.send(&mut conn, "GET", "/api/v1/requests/x", b"", 1000).err().expect("hub must refuse");
    assert!(error.to_string().contains("HandshakeFailure"), "{error}");

    let key = PrivateKeyDer::from_pem_slice(&std::fs::read(w.dir.join("key.pem")).unwrap()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(classical()).with_safe_default_protocol_versions().unwrap();
    let config = config.with_no_client_auth().with_single_cert(vec![CertificateDer::from_pem_slice(&pem).unwrap()], key).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = w.client(None);
    client.address = listener.local_addr().unwrap().to_string();
    let server = std::thread::spawn(move || {
        let mut tls = rustls::ServerConnection::new(std::sync::Arc::new(config)).unwrap();
        let (mut tcp, _) = listener.accept().unwrap();
        tls.complete_io(&mut tcp).err().map(|e| e.to_string())
    });
    let mut conn = client.connect(Duration::from_secs(5)).unwrap();
    assert!(client.send(&mut conn, "GET", "/", b"", 1000).is_err());
    assert!(server.join().unwrap().expect("no common group").contains("NoKxGroupsInCommon"));
}

/// Sent by the right user, but not by our CLI.
#[test]
fn broken_and_oversized_messages_are_refused_and_memory_stays_low() {
    let w = World::new();
    let sender = r#"
        use Socket;
        my @bad = ("\n", "{}\n", "[" x 200000 . "\n", "x" x 3000000 . "\n", '{"steps":[],"uid":0}' . "\n", "\xff\n",
                   '{"steps":[{"argv":["/bin/ls","' . "x" x 40000 . '"],"cwd":"/"}]}' . "\n",
                   '{"steps":[{"argv":["/bin/ls"],"cwd":"/"}],"env":{"LD_PRELOAD":"x"}}' . "\n",
                   '{"steps":[{"argv":["/bin/ls"],"cwd":"/"}],"files":[{"name":"../x","content":""}]}' . "\n");
        $SIG{PIPE} = "IGNORE";
        for my $round (1..40) { for my $bad (@bad) {
            socket(my $s, PF_UNIX, SOCK_STREAM, 0) or die; connect($s, sockaddr_un($ARGV[0])) or die "connect: $!";
            syswrite($s, $bad); my $answer = ""; while (sysread($s, my $part, 4096)) { $answer .= $part }
            die "accepted: $answer" if $answer =~ /pending|done/; $refused++ if $answer =~ /refused/;
        } }
        print $refused;
    "#;
    let before = w.memory("host-a");
    let mut command = Command::new("perl");
    let end = command.args(["-e", sender]).arg(w.socket("host-a", "bot")).uid(BOT).gid(BOT).current_dir("/").output().unwrap();
    assert!(end.status.success(), "{}", String::from_utf8_lossy(&end.stderr));
    let refused: u32 = String::from_utf8_lossy(&end.stdout).parse().unwrap();
    assert!(refused >= 280, "answered with a reason: {refused}");
    let after = w.memory("host-a");
    println!("memory of nedryd: {before} KiB at start, {after} KiB after 360 broken messages");
    assert!(after < 64 * 1024);
    let asked = w.ask("host-a", &["--", "true"]);
    w.approve(&asked.id);
    assert_eq!(asked.end().code, 0, "it still works");
}

/// Budget of the design, with 21 ms of round trip between hosts and hub. Only strict on an optimized build.
#[test]
fn speed() {
    let w = World::with(Setup { delay: Duration::from_micros(10_500), ..Setup::default() });
    let stamp = |out: &str| out.trim().parse::<f64>().unwrap();
    let (mut asked_ms, mut run_ms) = (Vec::new(), Vec::new());
    for _ in 0..30 {
        let start = Instant::now();
        let asked = w.ask("host-a", &["--", "date", "+%s.%N"]);
        asked_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        let answer = w.sign(&asked.id);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
        assert_eq!(w.answer(&asked.id, &answer), 200);
        run_ms.push((stamp(&asked.end().stdout) - now) * 1000.0);
    }
    let p95 = |v: &mut Vec<f64>| {
        v.sort_by(f64::total_cmp);
        (v[v.len() / 2], v[v.len() * 95 / 100])
    };
    let (asked, run) = (p95(&mut asked_ms), p95(&mut run_ms));
    println!("typed -> link shown:   median {:.1} ms, p95 {:.1} ms (target 33)", asked.0, asked.1);
    println!(
        "approved -> running:   median {:.1} ms, p95 {:.1} ms (target 45; `systemd.rs` measures it with units)",
        run.0, run.1
    );
    if !cfg!(debug_assertions) {
        assert!(asked.1 < 33.0 && run.1 < 45.0);
    }
}

#[test]
fn the_log_says_who_what_and_why() {
    let w = World::new();
    let good = w.ask("host-a", &["--", "echo", "hi"]);
    w.approve(&good.id);
    assert_eq!(good.end().code, 0);
    let bad = w.ask("host-a", &["--", "echo", "hi"]);
    let signed_elsewhere = nedry_testkey::SoftKey::new().sign(&w.look(&bad.id).1, ORIGIN, NAME, &Forge::default());
    w.answer(&bad.id, &signed_elsewhere);
    assert_eq!(bad.end().code, 123);
    // Another thread reads the log, so the last line may arrive after the answer.
    let deadline = Instant::now() + PATIENCE;
    while !w.log("host-a").contains("UnknownCredential") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let log = w.log("host-a");
    let run: serde_json::Value = serde_json::from_str(log.lines().find(|l| l.contains(r#""audit":"run""#)).unwrap()).unwrap();
    assert_eq!((run["requester"].as_str(), run["uid"].as_u64()), (Some("bot"), Some(1002)));
    assert_eq!(run["detail"]["by"], format!("signature:admin:{}", w.key.id));
    assert_eq!(run["detail"]["steps"][0]["argv"], serde_json::json!(["/usr/bin/echo", "hi"]));
    assert!(log.contains("ALERT bad approval") && log.contains("UnknownCredential"));
}

/// A request that did not run is in the log too, with what it was.
#[test]
fn the_log_says_what_was_refused() {
    let w = World::new();
    let refused = |why: &str| {
        w.logged("host-a", why);
        let log = w.log("host-a");
        let line = log.lines().find(|l| l.contains(r#""audit":"refused""#) && l.contains(why)).unwrap();
        serde_json::from_str::<serde_json::Value>(line).unwrap()
    };
    let asked = w.ask("host-a", &["--", "echo", "not this one"]);
    let id = asked.id.clone();
    w.deny(&id);
    assert_eq!(asked.end().code, 120);
    let line = refused(r#""why":"denied""#);
    assert_eq!((line["requester"].as_str(), line["detail"]["id"].as_str()), (Some("bot"), Some(id.as_str())));
    assert_eq!((&line["detail"]["kind"], &line["detail"]["as"]), (&"run".into(), &"root".into()));
    assert_eq!(line["detail"]["steps"][0]["argv"], serde_json::json!(["/usr/bin/echo", "not this one"]));

    // Nobody was asked, so it has no id.
    let end = w.nedry("host-a", "bot", BOT, &["--as", "nobody", "--", "true"]).output().unwrap();
    assert_eq!(end.status.code(), Some(122));
    let detail = refused("the policy does not allow it").get("detail").cloned().unwrap();
    assert_eq!((&detail["as"], &detail["command"]), (&"nobody".into(), &"true".into()), "{detail}");
    assert!(detail["id"].is_null());
}

#[test]
fn without_a_passkey_on_the_host_nobody_is_asked() {
    let w = World::new();
    write_private(&w, "host-a/approvers.yaml", "{}\n");
    let end = w.nedry("host-a", "bot", BOT, &["--", "true"]).output().unwrap();
    assert_eq!(end.status.code(), Some(122));
    assert!(String::from_utf8_lossy(&end.stderr).contains("no approver"));
}

#[test]
fn a_renewed_certificate_is_used_without_a_restart() {
    let w = World::new();
    let (cert, key) = (w.dir.join("cert.pem"), w.dir.join("key.pem"));
    let old = w.client(None);
    let asked = w.ask("host-a", &["--", "echo", "still here"]);
    let connects = |c: &nedry_http::Client| {
        c.connect(Duration::from_secs(3)).and_then(|mut io| c.send(&mut io, "GET", "/manifest.webmanifest", b"", 10_000)).is_ok()
    };
    assert!(connects(&old));

    let new = rcgen::generate_simple_self_signed(vec!["nedry.example.com".into()]).unwrap();
    std::fs::write(&cert, new.cert.pem()).unwrap();
    // Only half of the pair has been replaced: the old one must stay in use.
    std::thread::sleep(Duration::from_millis(1500));
    assert!(connects(&old), "it used a certificate without its key");
    assert!(!connects(&w.client(None)));

    std::fs::write(&key, new.signing_key.serialize_pem()).unwrap();
    let start = Instant::now();
    while !connects(&w.client(None)) {
        assert!(start.elapsed() < PATIENCE, "the new certificate is not in use");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!connects(&old), "a client that only trusts the old certificate still connects");
    // The connection that the host opened before is still good.
    w.approve(&asked.id);
    assert_eq!(asked.end().stdout, "still here\n");
}

fn becomes(w: &World, id: &str, phase: &str) {
    let deadline = Instant::now() + PATIENCE;
    while w.look(id).0 != phase {
        assert!(Instant::now() < deadline, "it is {} and not {phase}", w.look(id).0);
        std::thread::sleep(Duration::from_millis(30));
    }
}

/// Ctrl+C in a real terminal, while it waits.
#[test]
fn ctrl_c_in_a_terminal_cancels_it() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    let w = World::new();
    let line = format!("{} run -- touch {}", binary("nedry").display(), text(&w, "mark"));
    let mut child = Command::new("script")
        .args(["-qec", &line, "/dev/null"])
        .env("NEDRY_SOCKET", w.socket("host-a", "bot"))
        .current_dir(w.home(BOT))
        .uid(BOT)
        .gid(BOT)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let id = loop {
        let mut seen = String::new();
        assert!(output.read_line(&mut seen).unwrap() > 0, "no link");
        if let Some((_, id)) = seen.trim().rsplit_once("/r/") {
            break id.to_owned();
        }
    };
    let answer = w.sign(&id);
    child.stdin.as_mut().unwrap().write_all(b"\x03").unwrap();
    becomes(&w, &id, "cancelled");
    assert_eq!(w.answer(&id, &answer), 409);
    child.wait().unwrap();
    assert!(!w.dir.join("mark").exists());
}

#[test]
fn a_restarted_host_leaves_nothing_waiting_on_the_phone() {
    let mut w = World::new();
    let waiting = w.ask("host-a", &["--", "touch", &text(&w, "mark")]);
    let running = w.ask("host-a", &["--", "sleep", "30"]);
    let other = w.ask("host-b", &["--", "true"]);
    let late = w.sign(&waiting.id);
    let (first, second) = (waiting.id.clone(), running.id.clone());
    w.approve(&running.id);
    becomes(&w, &running.id, "running");
    w.stop_host("host-a");
    assert_eq!(waiting.end().code, 123, "the terminal does not wait for ever");
    running.end();
    w.start_host("host-a");
    becomes(&w, &first, "cancelled");
    becomes(&w, &second, "lost");
    assert_eq!(w.look(&other.id).0, "pending", "the other host has nothing to do with it");
    assert_eq!(w.answer(&first, &late), 409);
    w.approve(&other.id);
    assert_eq!(other.end().code, 0);
    let again = w.ask("host-a", &["--", "echo", "back"]);
    w.approve(&again.id);
    assert_eq!(again.end().stdout, "back\n");
    assert!(!w.dir.join("mark").exists());
}

/// The host went away and never came back: the hub closes the request on its own.
#[test]
fn a_request_without_a_host_expires_on_the_phone() {
    let mut w = World::new();
    let asked = w.ask("host-a", &["--", "true"]);
    let mut request: serde_json::Value = serde_json::from_slice(&w.look(&asked.id).1).unwrap();
    let id = nedry_core::random_id().unwrap();
    request["id"] = id.clone().into();
    request["expires_at"] = (request["created_at"].as_u64().unwrap()).into();
    w.stop_host("host-a");
    let body = serde_json::to_vec(&request).unwrap();
    assert_eq!(w.call(Some(w.token("host-a")), "POST", "/api/v1/requests", &body).0, 200);
    assert_eq!(w.look(&id).0, "pending");
    // With the id of a good one it is refused, and its short time does not count for the good one.
    let good = w.ask("host-b", &["--", "true"]);
    let mut fake: serde_json::Value = serde_json::from_slice(&w.look(&good.id).1).unwrap();
    fake["expires_at"] = fake["created_at"].clone();
    let body = serde_json::to_vec(&fake).unwrap();
    assert_eq!(w.call(Some(w.token("host-b")), "POST", "/api/v1/requests", &body).0, 409);
    becomes(&w, &id, "expired");
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(w.look(&good.id).0, "pending");
}

/// Two devices, or two taps: only the first answer counts.
#[test]
fn only_the_first_answer_counts() {
    let w = World::new();
    let asked = w.ask("host-a", &["--", "touch", &text(&w, "mark")]);
    let answer = w.sign(&asked.id);
    w.deny(&asked.id);
    assert_eq!(w.answer(&asked.id, &answer), 409);
    asked.end();
    assert!(!w.dir.join("mark").exists());
    let asked = w.ask("host-a", &["--", "sh", "-c", &format!("echo x >> {}", text(&w, "count"))]);
    let answer = w.sign(&asked.id);
    let codes: Vec<u16> = std::thread::scope(|s| {
        let all: Vec<_> = (0..6).map(|_| s.spawn(|| w.answer(&asked.id, &answer))).collect();
        all.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert_eq!(codes.iter().filter(|c| **c == 200).count(), 1, "{codes:?}");
    assert_eq!(asked.end().code, 0);
    assert_eq!(std::fs::read_to_string(w.dir.join("count")).unwrap(), "x\n");
}

/// Its socket does not exist, and "No such file or directory" would explain nothing.
#[test]
fn a_user_who_may_not_ask_is_told_so() {
    let w = World::new();
    let end = w.nedry("host-a", "somebody", BOT, &["--", "id"]).output().unwrap();
    let said = String::from_utf8_lossy(&end.stderr);
    assert_eq!(end.status.code(), Some(nedry_core::EXIT_UNAVAILABLE));
    assert!(said.contains("not a requester in the policy of this host") && !said.contains("os error"), "{said}");
}

/// Without `nedry-notify` the log says it once, not for every request.
#[test]
fn a_missing_notifier_is_said_once() {
    let w = World::new();
    for _ in 0..3 {
        let asked = w.ask("host-a", &["--", "true"]);
        w.approve(&asked.id);
        assert_eq!(asked.end().code, 0);
    }
    assert_eq!(w.log("host-a").matches("nedry-notify is not available").count(), 1);
}
