//! Starts a real hub, two real hosts and slow links, and plays the requester and the phone.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nedry_core::{Assertion, hex, random_id, sha256, unb64};
use nedry_http::Client;
use nedry_testkey::{Forge, SoftKey};

pub const NAME: &str = "nedry.example.com";
pub const ORIGIN: &str = "https://nedry.example.com";
pub const BOT: u32 = 1002;
pub const REVIEWER: u32 = 1003;
/// Has a socket but no rule.
pub const STRANGER: u32 = 1004;

pub const POLICY: &str = "\
version: 1
rules:
  - id: bot-any
    who: bot
    can: any
    run_as: [root]
    approval: required
    approvers: [admin]
  - id: reviewer-any
    who: reviewer
    can: any
    run_as: [root]
    approval: required
    approvers: [admin]
";

type Log = Arc<Mutex<String>>;

struct Process(Child, Log);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub struct World {
    pub dir: PathBuf,
    pub key: SoftKey,
    pub hub_port: u16,
    hub: Option<Process>,
    hosts: BTreeMap<&'static str, Process>,
}

/// What to change from the usual setup.
#[derive(Default)]
pub struct Setup {
    pub limits: Option<&'static str>,
    /// Added in each direction between hosts and hub.
    pub delay: Duration,
    /// Host B accepts another passkey instead of the usual one.
    pub other_key_on_b: bool,
}

pub fn binary(name: &str) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    exe.ancestors().skip(1).map(|d| d.join(name)).find(|p| p.is_file()).expect("run `cargo build` first, with the same profile")
}

fn private(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, PermissionsExt::from_mode(0o600)).unwrap();
}

/// Starts a program and waits until it says that it is ready.
fn start(program: &str, args: &[&str]) -> Process {
    let mut child = Command::new(binary(program)).args(args).stderr(Stdio::piped()).spawn().unwrap();
    let mut log = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    while !line.contains("ready") {
        line.clear();
        assert!(log.read_line(&mut line).unwrap() > 0, "{program} did not start");
    }
    // Keep reading, or the program would block when the pipe is full.
    let kept = Log::default();
    let copy = kept.clone();
    std::thread::spawn(move || {
        for line in log.lines().map_while(Result::ok) {
            copy.lock().unwrap().push_str(&format!("{line}\n"));
        }
    });
    Process(child, kept)
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Forwards connections and delivers each piece `delay` later, without limiting how much is in flight.
fn slow_link(to: u16, delay: Duration) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let pipe = move |mut from: TcpStream, mut into: TcpStream| {
        let (tx, rx) = std::sync::mpsc::channel::<(Instant, Vec<u8>)>();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 16384];
            while let Ok(n @ 1..) = from.read(&mut buffer) {
                let _ = tx.send((Instant::now() + delay, buffer[..n].to_vec()));
            }
        });
        std::thread::spawn(move || {
            for (at, bytes) in rx {
                std::thread::sleep(at.saturating_duration_since(Instant::now()));
                if into.write_all(&bytes).is_err() {
                    break;
                }
            }
            let _ = into.shutdown(std::net::Shutdown::Both);
        });
    };
    std::thread::spawn(move || {
        for a in listener.incoming().flatten() {
            let Ok(b) = TcpStream::connect(("127.0.0.1", to)) else { continue };
            a.set_nodelay(true).unwrap();
            b.set_nodelay(true).unwrap();
            pipe(a.try_clone().unwrap(), b.try_clone().unwrap());
            pipe(b, a);
        }
    });
    port
}

impl World {
    pub fn new() -> World {
        World::with(Setup::default())
    }

    pub fn with(setup: Setup) -> World {
        assert_eq!(
            std::fs::metadata("/proc/self").map(|m| std::os::unix::fs::MetadataExt::uid(&m)).unwrap(),
            0,
            "run it with ./dev.sh"
        );
        let dir = PathBuf::from(format!("/tmp/nedry-{}", &random_id().unwrap()[..12].replace(['-', '_'], "x")));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o755)).unwrap();

        let ca = rcgen::generate_simple_self_signed(vec![NAME.into()]).unwrap();
        private(&dir.join("cert.pem"), &ca.cert.pem());
        private(&dir.join("key.pem"), &ca.signing_key.serialize_pem());

        let (key, other, hub_port) = (SoftKey::new(), SoftKey::new(), free_port());
        let address = if setup.delay.is_zero() { hub_port } else { slow_link(hub_port, setup.delay) };
        let mut hub_hosts = String::new();
        for host in ["host-a", "host-b"] {
            let etc = dir.join(host);
            std::fs::create_dir(&etc).unwrap();
            let token = random_id().unwrap();
            hub_hosts += &format!("  {host}: {}\n", hex(&sha256(&[token.as_bytes()])));
            let limits = setup.limits.unwrap_or("{per_hour: 100000, denials: 100000}");
            private(
                &etc.join("nedryd.yaml"),
                &format!(
                    "host: {host}\nrun_dir: {}\nhub_name: {NAME}\nhub_address: 127.0.0.1:{address}\norigin: {ORIGIN}\nhub_ca: {}\nlimits: {limits}\n",
                    dir.join(format!("run-{host}")).display(),
                    dir.join("cert.pem").display()
                ),
            );
            private(&etc.join("hub-token"), &token);
            private(&etc.join("policy.yaml"), POLICY);
            private(
                &etc.join("requesters.yaml"),
                "bot:\n  user: \"1002\"\nreviewer:\n  user: \"1003\"\nstranger:\n  user: \"1004\"\n",
            );
            let pinned = if host == "host-b" && setup.other_key_on_b { &other } else { &key };
            private(
                &etc.join("approvers.yaml"),
                &format!(
                    "admin:\n  - name: phone\n    credential_id: \"{}\"\n    es256_public_key: \"{}\"\n    mldsa65_public_key: \"{}\"\n",
                    pinned.id,
                    nedry_core::b64(&pinned.es256_public()),
                    nedry_core::b64(&pinned.mldsa65_public())
                ),
            );
        }
        private(
            &dir.join("hub.yaml"),
            &format!(
                "listen: 127.0.0.1:{hub_port}\ncertificate: {0}/cert.pem\nprivate_key: {0}/key.pem\nhosts:\n{hub_hosts}",
                dir.display()
            ),
        );
        let mut world = World { dir, key, hub_port, hub: None, hosts: BTreeMap::new() };
        world.start_hub();
        for host in ["host-a", "host-b"] {
            let etc = world.dir.join(host);
            world.hosts.insert(host, start("nedry", &["daemon", etc.to_str().unwrap()]));
        }
        // The stream of each host connects in the background.
        std::thread::sleep(Duration::from_millis(150) + setup.delay * 8);
        world
    }

    pub fn start_hub(&mut self) {
        self.hub = Some(start("nedry-hub", &[self.dir.join("hub.yaml").to_str().unwrap()]));
    }
    pub fn stop_hub(&mut self) {
        self.hub = None;
    }

    /// Memory in use by a host's daemon, in KiB.
    pub fn memory(&self, host: &str) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.hosts[host].0.id())).unwrap();
        status.lines().find_map(|l| l.strip_prefix("VmRSS:")).unwrap().trim().trim_end_matches(" kB").parse().unwrap()
    }

    /// What a host's daemon has logged since it started.
    pub fn log(&self, host: &str) -> String {
        self.hosts[host].1.lock().unwrap().clone()
    }

    pub fn socket(&self, host: &str, who: &str) -> PathBuf {
        self.dir.join(format!("run-{host}/r/{who}.sock"))
    }

    /// A folder that belongs to the requester.
    pub fn home(&self, uid: u32) -> PathBuf {
        let home = self.dir.join(format!("home-{uid}"));
        if !home.exists() {
            std::fs::create_dir(&home).unwrap();
            chown(&home, Some(uid), Some(uid)).unwrap();
        }
        home
    }

    /// The command as that user would type it. It does not start it.
    pub fn nedry(&self, host: &str, who: &str, uid: u32, args: &[&str]) -> Command {
        let mut command = Command::new(binary("nedry"));
        command.arg("run").args(args).env("NEDRY_SOCKET", self.socket(host, who)).current_dir(self.home(uid)).uid(uid).gid(uid);
        command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        command
    }

    /// `bot` asks and the request reaches the phone.
    pub fn ask(&self, host: &str, args: &[&str]) -> Asked {
        let child = self.nedry(host, "bot", BOT, args).spawn().unwrap();
        Asked::wait(child)
    }

    pub fn client(&self, token: Option<String>) -> Client {
        let tls = nedry_http::client_config(&std::fs::read(self.dir.join("cert.pem")).unwrap()).unwrap();
        Client { tls, name: NAME.into(), address: format!("127.0.0.1:{}", self.hub_port), token }
    }

    pub fn call(&self, token: Option<String>, method: &str, path: &str, body: &[u8]) -> (u16, Vec<u8>) {
        let client = self.client(token);
        let mut conn = client.connect(Duration::from_secs(5)).unwrap();
        let answer = client.send(&mut conn, method, path, body, 4 << 20).unwrap();
        (answer.status, answer.body)
    }

    pub fn token(&self, host: &str) -> String {
        std::fs::read_to_string(self.dir.join(host).join("hub-token")).unwrap()
    }

    /// What the phone sees: the state and the exact bytes.
    pub fn look(&self, id: &str) -> (String, Vec<u8>) {
        let (status, body) = self.call(None, "GET", &format!("/api/v1/requests/{id}"), b"");
        assert_eq!(status, 200);
        let view: serde_json::Value = serde_json::from_slice(&body).unwrap();
        (view["phase"].as_str().unwrap().into(), unb64(view["request"].as_str().unwrap()).unwrap())
    }

    pub fn answer(&self, id: &str, assertion: &Assertion) -> u16 {
        self.call(None, "POST", &format!("/api/v1/requests/{id}/assertion"), &serde_json::to_vec(assertion).unwrap()).0
    }
    pub fn sign(&self, id: &str) -> Assertion {
        self.key.sign(&self.look(id).1, ORIGIN, NAME, &Forge::default())
    }
    pub fn approve(&self, id: &str) {
        assert_eq!(self.answer(id, &self.sign(id)), 200);
    }
    pub fn deny(&self, id: &str) {
        assert_eq!(self.call(None, "POST", &format!("/api/v1/requests/{id}/deny"), b"").0, 200);
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.hosts.clear();
        self.hub = None;
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub struct Asked {
    pub id: String,
    pub child: Child,
    stderr: BufReader<std::process::ChildStderr>,
}

pub struct Ended {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Asked {
    /// Reads until the link that the approver would open.
    pub fn wait(mut child: Child) -> Asked {
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        let mut seen = String::new();
        loop {
            let from = seen.len();
            if stderr.read_line(&mut seen).unwrap() == 0 {
                panic!("the request did not reach the phone: {seen}");
            }
            if let Some((_, id)) = seen[from..].trim().rsplit_once("/r/") {
                return Asked { id: id.into(), child, stderr };
            }
        }
    }

    pub fn end(mut self) -> Ended {
        let (mut stdout, mut stderr) = (String::new(), String::new());
        self.child.stdout.take().unwrap().read_to_string(&mut stdout).unwrap();
        self.stderr.read_to_string(&mut stderr).unwrap();
        Ended { code: self.child.wait().unwrap().code().unwrap(), stdout, stderr }
    }
}
