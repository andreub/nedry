//! Starts a real hub, two real hosts and slow links, and plays the requester and the phone.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nedry_core::{Assertion, ENROLL_CONTEXT, NewPasskey, PAIR_CONTEXT, Paired, Pairing, hex, random_id, sha256, unb64};
use nedry_http::Client;
use nedry_testkey::{Forge, SoftKey};

pub const NAME: &str = "nedry.example.com";
pub const ORIGIN: &str = "https://nedry.example.com";
pub const BOT: u32 = 1002;
pub const REVIEWER: u32 = 1003;
/// Runs `nedry-notify`.
pub const NOTIFY: u32 = 1005;
pub const BOT_TOKEN: &str = "12345:abc_DEF-secret";
/// Has a socket but no rule.
pub const STRANGER: u32 = 1004;

pub const POLICY: &str = "\
version: 1
rules:
  - id: bot-any
    who: bot
    can: any
    run_as: [root, www-data]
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
    notify: Option<Process>,
    keeper: Option<Process>,
    /// Stable id of the device that the pretend Tailscale daemon answers with.
    pub device: Arc<Mutex<Option<&'static str>>>,
    pub push: Option<Platform>,
}

/// Answers like the local Tailscale daemon. Its node has joined once `tailscale.pem` exists next to the socket.
fn pretend_tailscale(socket: &Path, device: Arc<Mutex<Option<&'static str>>>) {
    let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
    let pair = socket.with_file_name("tailscale.pem");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut io = BufReader::new(stream);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") && io.read_line(&mut head).is_ok_and(|n| n > 0) {}
            if !head.ends_with("\r\n\r\n") {
                continue; // The hub was stopped in the middle of the question.
            }
            let path = head.strip_prefix("GET /localapi/v0/").and_then(|h| h.split(' ').next()).unwrap_or_default();
            let answer = match *device.lock().unwrap() {
                _ if path == "status?peers=false" => {
                    let names = if pair.exists() { format!("[\"{NAME}\"]") } else { "null".into() };
                    format!("HTTP/1.0 200 OK\r\n\r\n{{\"CertDomains\":{names}}}")
                }
                _ if path == format!("cert/{NAME}?type=pair") => {
                    format!("HTTP/1.0 200 OK\r\n\r\n{}", std::fs::read_to_string(&pair).unwrap())
                }
                _ if !path.starts_with("whois?addr=127.0.0.1%3A") => panic!("unexpected question: {head}"),
                Some(id) => format!(
                    "HTTP/1.0 200 OK\r\n\r\n{{\"Node\":{{\"ID\":1,\"StableID\":\"{id}\",\"ComputedName\":\"my-phone\"}}}}"
                ),
                None => "HTTP/1.0 404 Not Found\r\n\r\nno match".into(),
            };
            let _ = io.get_mut().write_all(answer.as_bytes());
        }
    });
}

/// What to change from the usual setup.
#[derive(Default)]
pub struct Setup {
    pub limits: Option<&'static str>,
    /// Added in each direction between hosts and hub.
    pub delay: Duration,
    /// Host B accepts another passkey instead of the usual one.
    pub other_key_on_b: bool,
    /// The hub knows devices, `phone-id` may see the list, and there is push.
    pub list: bool,
    /// Commands run in real systemd units. Only with `./dev.sh --systemd`.
    pub systemd: bool,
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
fn start(program: &str, args: &[&str], uid: u32) -> Process {
    let mut child = Command::new(binary(program)).args(args).uid(uid).gid(uid).stderr(Stdio::piped()).spawn().unwrap();
    let mut log = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    // The whole word: a program that fails may say "Address already in use".
    while !line.trim_end().ends_with(" ready") {
        let before = std::mem::take(&mut line);
        assert!(log.read_line(&mut line).unwrap() > 0, "{program} did not start: {before}");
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

/// Below the ports that the system gives to connections, or one of another test could take it before the hub opens it, or
/// while the hub is stopped.
pub fn free_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
    let first = (std::process::id() % 10_000) as u16;
    loop {
        let port = 10_000 + (first + NEXT.fetch_add(1, Ordering::SeqCst)) % 20_000;
        // Without opening it: a program that another test starts at that moment would keep it open for a while.
        if TcpStream::connect(("127.0.0.1", port)).is_err() {
            return port;
        }
    }
}

/// Forwards connections and delivers each piece `delay` later, without limiting how much is in flight.
fn slow_link(to: u16, delay: Duration) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    forward(listener, to, delay);
    port
}

fn forward(listener: TcpListener, to: u16, delay: Duration) {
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
}

/// The keys of the phone, signed for that host and tied to the secret of its link.
pub fn answer_pairing(key: &SoftKey, secret: &[u8], pairing: &Pairing, hub: &str, origin: &str, token: &str) -> Paired {
    let passkey: NewPasskey = key.prove(PAIR_CONTEXT, pairing.text(hub, token).as_bytes(), origin, hub);
    Paired { device: String::new(), mac: Paired::mac_of(secret, &passkey), passkey }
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
        let dir = PathBuf::from(format!("/tmp/nedry-{}", random_id().unwrap()[..12].replace(['-', '_'], "x")));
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
                    "host: {host}\nrun_dir: {}\nhub_name: {NAME}\nhub_address: 127.0.0.1:{address}\norigin: {ORIGIN}\nhub_ca: {}\nnotify_socket: {}\nlimits: {limits}\nrunner: {}\n",
                    dir.join(format!("run-{host}")).display(),
                    dir.join("cert.pem").display(),
                    dir.join(format!("notify-{host}/notify.sock")).display(),
                    if setup.systemd { "systemd" } else { "direct" }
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
        let device = Arc::new(Mutex::new(Some("phone-id")));
        let push = setup.list.then(Platform::new);
        let mut extra = String::new();
        let mut certificate = format!("{{provider: files, certificate: {0}/cert.pem, private_key: {0}/key.pem}}", dir.display());
        if let Some(push) = &push {
            std::fs::create_dir(dir.join("data")).unwrap();
            std::fs::write(dir.join("push.pem"), &push.ca).unwrap();
            let pem = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
            std::fs::write(dir.join("tailscale.pem"), pem("key.pem") + &pem("cert.pem")).unwrap();
            certificate = format!("{{provider: tailscale, socket: {}/tailscaled.sock}}", dir.display());
            pretend_tailscale(&dir.join("tailscaled.sock"), device.clone());
            extra = format!(
                "identity: {{provider: tailscale, socket: {0}/tailscaled.sock}}\nviewers: [phone-id]\ndata: {0}/data\npush: {{ca: {0}/push.pem, services: [localhost]}}\n",
                dir.display()
            );
        }
        private(
            &dir.join("hub.yaml"),
            &format!(
                "listen: 127.0.0.1:{hub_port}\ncertificate: {certificate}\ncertificate_check_seconds: 1\nhosts:\n{hub_hosts}{extra}"
            ),
        );
        let mut world = World { dir, key, hub_port, hub: None, hosts: BTreeMap::new(), notify: None, keeper: None, device, push };
        world.start_hub();
        for host in ["host-a", "host-b"] {
            let etc = world.dir.join(host);
            world.hosts.insert(host, start("nedry", &["daemon", etc.to_str().unwrap()], 0));
        }
        // The stream of each host connects in the background.
        std::thread::sleep(Duration::from_millis(150) + setup.delay * 8);
        world
    }

    pub fn start_hub(&mut self) {
        self.hub = Some(start("nedry-hub", &[self.dir.join("hub.yaml").to_str().unwrap()], 0));
    }
    pub fn stop_hub(&mut self) {
        self.hub = None;
    }

    /// Starts `nedry-notify` on host A as its own user. `{api}` in the channels is the address of the platform.
    pub fn start_notify(&mut self, platform: &Platform, channels: &str) {
        self.start_notify_with(platform, channels, &[]);
    }
    pub fn start_notify_with(&mut self, platform: &Platform, channels: &str, others: &[&Platform]) {
        let (etc, run) = (self.dir.join("notify-etc"), self.dir.join("notify-host-a"));
        std::fs::create_dir_all(&etc).unwrap();
        if !run.exists() {
            std::fs::create_dir(&run).unwrap();
            chown(&run, Some(NOTIFY), Some(NOTIFY)).unwrap();
        }
        let ca = self.dir.join("platform.pem");
        std::fs::write(&ca, others.iter().fold(platform.ca.clone(), |all, p| all + &p.ca)).unwrap();
        let channels = channels.replace("{api}", &format!("https://localhost:{}", platform.port));
        for (name, text) in [
            ("channels.yaml", format!("version: 1\nca: {}\nchannels:\n{channels}", ca.display())),
            ("telegram-token", format!("{BOT_TOKEN}\n")),
        ] {
            std::fs::write(etc.join(name), text).unwrap();
            std::fs::set_permissions(etc.join(name), PermissionsExt::from_mode(0o640)).unwrap();
            chown(etc.join(name), Some(0), Some(NOTIFY)).unwrap();
        }
        let socket = run.join("notify.sock");
        self.notify = Some(start("nedry-notify", &[etc.to_str().unwrap(), socket.to_str().unwrap()], NOTIFY));
    }
    pub fn notify_log(&self) -> String {
        self.notify.as_ref().unwrap().1.lock().unwrap().clone()
    }

    /// Memory in use by a host's daemon, in KiB.
    pub fn memory(&self, host: &str) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.hosts[host].0.id())).unwrap();
        status.lines().find_map(|l| l.strip_prefix("VmRSS:")).unwrap().trim().trim_end_matches(" kB").parse().unwrap()
    }

    pub fn start_host(&mut self, host: &'static str) {
        let etc = self.dir.join(host);
        self.hosts.insert(host, start("nedry", &["daemon", etc.to_str().unwrap()], 0));
    }
    pub fn stop_host(&mut self, host: &str) {
        self.hosts.remove(host);
    }

    /// What a host's daemon has logged since it started.
    pub fn log(&self, host: &str) -> String {
        self.hosts[host].1.lock().unwrap().clone()
    }

    /// Waits until that is in its log, which comes through a pipe and may be later than the answer to the requester.
    pub fn logged(&self, host: &str, text: &str) {
        let start = Instant::now();
        while !self.log(host).contains(text) {
            assert!(start.elapsed() < PATIENCE, "{text:?} is not in the log of {host}: {}", self.log(host));
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Turns on the module of GitHub: on the hub with that keeper, and on host A, which the keeper believes after this. `ssh`
    /// is where the pushes go, as the YAML of both.
    pub fn module(&mut self, api: &nedry_testkey::github::Api, ssh: &str, apart: bool) {
        let dir = self.dir.display().to_string();
        let common = format!("api: \"https://localhost:{}\", ca: {}, ssh: {{{ssh}}}", api.port, api.ca);
        let keeper = if apart {
            std::fs::create_dir(self.dir.join("keeper")).unwrap();
            private(&self.dir.join("keeper.yaml"), &format!("{{data: {dir}/keeper, socket: {dir}/keeper.sock, {common}}}\n"));
            self.start_keeper();
            format!("keeper: {{level: apart, socket: {dir}/keeper.sock}}\n")
        } else {
            format!("keeper: {{level: inside, accept_risk: true, {common}}}\n")
        };
        self.stop_hub();
        let file = self.dir.join("hub.yaml");
        std::fs::write(&file, std::fs::read_to_string(&file).unwrap() + &keeper).unwrap();
        self.start_hub();
        self.restart_with("host-a", "nedryd.yaml", |t| format!("{t}github: {{{ssh}}}\n"));
        self.connected();
    }
    /// What the owner does in two terminals. What the keeper says.
    pub fn trust(&self, host: &str) -> String {
        let says = Command::new(binary("nedry")).args(["keeper", "trust", "--config"]).arg(self.dir.join(host)).output().unwrap();
        assert!(says.status.success(), "{}", String::from_utf8_lossy(&says.stderr));
        let mut command = if self.keeper.is_some() {
            Command::new(binary("nedry-keeper"))
        } else {
            let mut command = Command::new(binary("nedry-hub"));
            command.arg("keeper");
            command
        };
        command.arg("trust").env("NEDRY_HUB_CONFIG", self.dir.join("hub.yaml"));
        command.env("NEDRY_KEEPER_CONFIG", self.dir.join("keeper.yaml"));
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(&says.stdout).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    }
    pub fn start_keeper(&mut self) {
        let config = self.dir.join("keeper.yaml");
        let child = Command::new(binary("nedry-keeper")).env("NEDRY_KEEPER_CONFIG", config).spawn().unwrap();
        self.keeper = Some(Process(child, Log::default()));
        let socket = self.dir.join("keeper.sock");
        soon("the keeper did not start", || std::os::unix::net::UnixStream::connect(&socket).is_ok());
    }
    pub fn stop_keeper(&mut self) {
        self.keeper = None;
    }

    pub fn hub_log(&self) -> String {
        self.hub.as_ref().map_or_else(String::new, |hub| hub.1.lock().unwrap().clone())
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

    /// The hub has just started, so the host may need some tries.
    pub fn ask_when_ready(&self, host: &str, args: &[&str]) -> Asked {
        self.connected();
        self.ask(host, args)
    }
    /// Waits until the hub has that request, after a restart.
    pub fn published(&self, id: &str) {
        let start = Instant::now();
        while self.call(None, "GET", &format!("/api/v1/requests/{id}"), b"").0 != 200 {
            assert!(start.elapsed() < PATIENCE, "the host did not publish it again");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn client(&self, token: Option<String>) -> Client {
        let tls = nedry_http::client_config(&std::fs::read(self.dir.join("cert.pem")).unwrap()).unwrap();
        Client { tls, name: NAME.into(), address: format!("127.0.0.1:{}", self.hub_port), token, says: None }
    }

    pub fn call(&self, token: Option<String>, method: &str, path: &str, body: &[u8]) -> (u16, Vec<u8>) {
        let client = self.client(token);
        let mut conn = client.connect(Duration::from_secs(5)).unwrap();
        let answer = client.send(&mut conn, method, path, body, 4 << 20).unwrap();
        (answer.status, answer.body)
    }

    /// Like the page of the hub in the browser.
    pub fn post(&self, origin: &str, path: &str, body: &impl serde::Serialize) -> u16 {
        let client = self.client(None);
        let mut conn = client.connect(Duration::from_secs(10)).unwrap();
        let body = serde_json::to_vec(body).unwrap();
        client.send_with(&mut conn, "POST", path, &[("Origin", origin)], &body, 1 << 20).unwrap().status
    }

    /// Changes a file of a host, which starts again.
    pub fn restart_with(&mut self, host: &'static str, file: &str, change: impl FnOnce(String) -> String) {
        self.stop_host(host);
        let path = self.dir.join(host).join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, change(text)).unwrap();
        self.start_host(host);
    }

    /// That host takes new policies from the phone, and `w.key` may sign them.
    pub fn sign_policies(&mut self, host: &'static str) {
        let view = self.dir.join(format!("view-{host}"));
        self.restart_with(host, "nedryd.yaml", |t| {
            format!("{t}policy: signed\nview_dir: {}\nview_url: https://view.example.com\n", view.display())
        });
        let etc = self.dir.join(host);
        let out =
            Command::new(binary("nedry")).args(["approver", "policy", "admin", "phone", "on", "--config"]).arg(etc).output();
        assert!(out.unwrap().status.success());
        self.connected();
    }

    /// Waits until the hub can send requests to that host. Only for a hub with the list.
    pub fn has_stream(&self, host: &str) {
        let wanted = format!(r#"{{"name":"{host}","connected":true"#);
        soon(&format!("{host} is not connected"), || {
            String::from_utf8_lossy(&self.call(None, "GET", "/settings", b"").1).contains(&wanted)
        });
    }

    /// Waits until the hub has both hosts.
    pub fn connected(&self) {
        let start = Instant::now();
        while self.call(None, "GET", "/settings", b"").1.windows(16).filter(|t| t == b"\"connected\":true").count() < 2 {
            assert!(start.elapsed() < PATIENCE, "the hosts did not come back");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Proposes a policy on the phone: the id of the request of the host, or why there is none.
    pub fn propose(&self, host: &str, policy: &str, requesters: &str) -> Result<String, String> {
        let client = self.client(None);
        let mut conn = client.connect(Duration::from_secs(15)).unwrap();
        let body = serde_json::json!({ "host": host, "policy": policy, "requesters": requesters }).to_string();
        let path = "/api/v1/policies/propose";
        let answer = client.send_with(&mut conn, "POST", path, &[("Origin", ORIGIN)], body.as_bytes(), 1 << 20).unwrap();
        let text = serde_json::from_slice(&answer.body).unwrap_or_default();
        if answer.status == 200 { Ok(text) } else { Err(format!("{} {text}", answer.status)) }
    }
    pub fn sign_policy(&self, id: &str, key: &SoftKey) -> Assertion {
        key.prove(nedry_core::POLICY_CONTEXT, &self.look(id).1, ORIGIN, NAME).assertion
    }
    /// Waits until a request is in that state.
    pub fn reaches(&self, id: &str, phase: &str) {
        let start = Instant::now();
        while self.look(id).0 != phase {
            assert!(start.elapsed() < PATIENCE, "it is {} and not {phase}", self.look(id).0);
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The hosts that took `new`, accepted by `by`.
    pub fn endorse(&self, new: &SoftKey, by: &SoftKey) -> (u16, Vec<String>) {
        let client = self.client(None);
        let mut conn = client.connect(Duration::from_secs(10)).unwrap();
        let body = serde_json::to_vec(&endorsement(new, by, now())).unwrap();
        let path = "/api/v1/passkeys/trust";
        let answer = client.send_with(&mut conn, "POST", path, &[("Origin", ORIGIN)], &body, 1 << 20).unwrap();
        (answer.status, serde_json::from_slice(&answer.body).unwrap_or_default())
    }
    pub fn remove_host(&self, host: &str, key: &SoftKey) -> u16 {
        self.post(ORIGIN, "/api/v1/hosts/remove", &host_removal(host, key, now()))
    }

    /// Creates that passkey on the hub.
    pub fn register(&self, key: &SoftKey) -> u16 {
        self.post(ORIGIN, "/api/v1/passkeys", &key.prove(ENROLL_CONTEXT, NAME.as_bytes(), ORIGIN, NAME))
    }

    /// `nedry approver list` on that host.
    pub fn passkeys_on(&self, host: &str) -> String {
        let etc = self.dir.join(host);
        let out = Command::new(binary("nedry")).args(["approver", "list", "--config", etc.to_str().unwrap()]).output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    }

    /// Removes `id` from the hub, signed by `key`.
    pub fn forget(&self, id: &str, key: &SoftKey) -> u16 {
        self.forget_as(id, key, 0, ORIGIN)
    }
    /// The same, with another time of creation in what is signed (`later` seconds more) or from another page.
    pub fn forget_as(&self, id: &str, key: &SoftKey, later: u64, origin: &str) -> u16 {
        let file = std::fs::read(self.dir.join("data/passkeys.json")).unwrap_or_default();
        let all: serde_json::Value = serde_json::from_slice(&file).unwrap_or_default();
        let found = all.as_array().and_then(|l| l.iter().find(|p| p["passkey"]["assertion"]["credential_id"] == id));
        let created = found.map_or(0, |p| p["created_at"].as_u64().unwrap()) + later;
        self.post(origin, "/api/v1/passkeys/remove", &removal(id, created, key, ORIGIN, NAME))
    }

    /// What the phone does with the link of a host.
    pub fn pair(&self, secret: &str, key: &SoftKey) -> u16 {
        self.pair_with(secret, key, |_| (), |_| ())
    }
    /// The same, changing what is signed or what is sent.
    pub fn pair_with(
        &self,
        secret: &str,
        key: &SoftKey,
        signed: impl FnOnce(&mut Pairing),
        sent: impl FnOnce(&mut Paired),
    ) -> u16 {
        let secret = unb64(secret).unwrap();
        let path = format!("/api/v1/pairings/{}", Pairing::id_of(&secret));
        let (status, body) = self.call(None, "GET", &path, b"");
        if status != 200 {
            return status;
        }
        let asked: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let field = |name: &str| asked[name].as_str().unwrap().to_owned();
        let mut pairing = Pairing { id: field("id"), host: field("host"), approver: field("approver") };
        signed(&mut pairing);
        let mut paired = answer_pairing(key, &secret, &pairing, NAME, ORIGIN, &field("token"));
        sent(&mut paired);
        self.post(ORIGIN, &path, &paired)
    }

    /// The hub also answers on the usual port. Only one test at a time can do this.
    pub fn on_443(&self) {
        let listener = TcpListener::bind("127.0.0.1:443").unwrap();
        forward(listener, self.hub_port, Duration::ZERO);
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
        // What the programs said, so that a failure that cannot be repeated can still be explained.
        if std::thread::panicking() {
            let hub = self.hub.iter().map(|p| ("hub", p));
            let hosts = self.hosts.iter().map(|(name, p)| (*name, p));
            for (name, process) in hub.chain(hosts).chain(self.notify.iter().map(|p| ("notify", p))) {
                let log = process.1.lock().map_or_else(|e| e.into_inner().clone(), |l| l.clone());
                let from = log.lines().count().saturating_sub(40);
                eprintln!("--- {name}, last lines ---\n{}", log.lines().skip(from).collect::<Vec<_>>().join("\n"));
            }
        }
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

/// In place of a hub that was stopped: it gives the same answer to everything, until dropped.
pub struct PretendHub(Arc<AtomicBool>, u16);
impl Drop for PretendHub {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
        // Wakes it up, and the port is free when it answers.
        while TcpStream::connect(("127.0.0.1", self.1)).is_ok() {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

pub fn pretend_hub(w: &World, status: &'static str, says: &'static str) -> PretendHub {
    let pem = |name: &str| std::fs::read(w.dir.join(name)).unwrap();
    let tls = nedry_http::server_config(&pem("cert.pem"), &pem("key.pem")).unwrap();
    let listener = TcpListener::bind(("127.0.0.1", w.hub_port)).unwrap();
    let over = Arc::new(AtomicBool::default());
    let ended = over.clone();
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            if ended.load(Ordering::SeqCst) {
                return;
            }
            let stream = rustls::StreamOwned::new(rustls::ServerConnection::new(tls.clone()).unwrap(), tcp);
            let mut io = BufReader::new(stream);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") && io.read_line(&mut head).is_ok_and(|n| n > 0) {}
            let answer = format!("HTTP/1.1 {status}\r\nX-Nedry-Protocol: {says}\r\nContent-Length: 0\r\n\r\n");
            let _ = io.get_mut().write_all(answer.as_bytes()).and_then(|()| io.get_mut().flush());
        }
    });
    PretendHub(over, w.hub_port)
}

/// The real hub, as if it was an older one: it passes everything on, and only the version that it says is another. Gives its port,
/// and the first line of each request that goes through it.
pub fn older_hub(w: &World, says: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
    let pem = |name: &str| std::fs::read(w.dir.join(name)).unwrap();
    let tls = nedry_http::server_config(&pem("cert.pem"), &pem("key.pem")).unwrap();
    let (inside, to) = (w.client(None).tls, w.hub_port);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (port, seen) = (listener.local_addr().unwrap().port(), Arc::<Mutex<Vec<String>>>::default());
    let asked = seen.clone();
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            let (tls, inside, asked) = (tls.clone(), inside.clone(), asked.clone());
            std::thread::spawn(move || {
                let hub = rustls::ClientConnection::new(inside, NAME.try_into().unwrap()).unwrap();
                let mut hub = BufReader::new(rustls::StreamOwned::new(hub, TcpStream::connect(("127.0.0.1", to)).unwrap()));
                let mut host = BufReader::new(rustls::StreamOwned::new(rustls::ServerConnection::new(tls).unwrap(), tcp));
                // It ends when one of the two sides leaves.
                while let Some((head, size)) = head_of(&mut host) {
                    asked.lock().unwrap().push(head.lines().next().unwrap().to_owned());
                    if pass(&mut host, hub.get_mut(), &head, size.unwrap_or(0)).is_none() {
                        return;
                    }
                    let Some((head, size)) = head_of(&mut hub) else { return };
                    let other = |l: &str| l.to_ascii_lowercase().starts_with(nedry_core::PROTOCOL_HEADER);
                    let head: String = head
                        .split_inclusive("\r\n")
                        .map(|l| if other(l) { format!("{}: {says}\r\n", nedry_core::PROTOCOL_HEADER) } else { l.to_owned() })
                        .collect();
                    // Without a size it is the stream, which goes on until somebody closes it.
                    if pass(&mut hub, host.get_mut(), &head, size.unwrap_or(u64::MAX)).is_none() || size.is_none() {
                        return;
                    }
                }
            });
        }
    });
    (port, seen)
}

/// The start of a message of HTTP, and the size of the rest if it says it.
fn head_of(from: &mut impl BufRead) -> Option<(String, Option<u64>)> {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        from.read_line(&mut head).ok().filter(|n| *n > 0)?;
    }
    let size = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:")?.trim().parse().ok());
    Some((head, size))
}

/// `head`, and then `size` bytes as they come.
fn pass(from: &mut impl BufRead, to: &mut impl Write, head: &str, mut size: u64) -> Option<()> {
    to.write_all(head.as_bytes()).and_then(|()| to.flush()).ok()?;
    while size > 0 {
        let some = from.fill_buf().ok().filter(|b| !b.is_empty())?;
        let n = some.len().min(usize::try_from(size).unwrap_or(usize::MAX));
        to.write_all(&some[..n]).and_then(|()| to.flush()).ok()?;
        from.consume(n);
        size -= n as u64;
    }
    Some(())
}

/// A pretend platform (Telegram, or any webhook) that keeps what it receives.
pub struct Platform {
    pub port: u16,
    pub ca: String,
    pub calls: Arc<Mutex<Vec<(String, serde_json::Value)>>>,
    /// What to answer to the next calls, before going back to a good answer.
    pub answers: Arc<Mutex<std::collections::VecDeque<(u16, String)>>>,
}

impl Platform {
    pub fn new() -> Platform {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let (ca, key) = (cert.cert.pem(), cert.signing_key.serialize_pem());
        let tls = nedry_http::server_config(ca.as_bytes(), key.as_bytes()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let platform = Platform { port, ca, calls: Arc::default(), answers: Arc::default() };
        let (calls, answers) = (platform.calls.clone(), platform.answers.clone());
        std::thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let (tls, calls, answers) = (tls.clone(), calls.clone(), answers.clone());
                std::thread::spawn(move || {
                    let stream = rustls::StreamOwned::new(rustls::ServerConnection::new(tls).unwrap(), tcp);
                    let mut io = BufReader::new(stream);
                    loop {
                        let mut head = String::new();
                        while !head.ends_with("\r\n\r\n") {
                            if !matches!(io.read_line(&mut head), Ok(1..)) {
                                return;
                            }
                        }
                        let length = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).unwrap().parse().unwrap();
                        let mut body = vec![0; length];
                        io.read_exact(&mut body).unwrap();
                        let number = {
                            let mut calls = calls.lock().unwrap();
                            calls.push((head, serde_json::from_slice(&body).unwrap_or_default()));
                            calls.len()
                        };
                        let good = (200, format!(r#"{{"ok":true,"result":{{"message_id":{number}}}}}"#));
                        let (status, text) = answers.lock().unwrap().pop_front().unwrap_or(good);
                        let answer = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{text}", text.len());
                        io.get_mut().write_all(answer.as_bytes()).unwrap();
                        io.get_mut().flush().unwrap();
                    }
                });
            }
        });
        platform
    }

    /// Waits until there are `count` calls and returns them.
    pub fn wait(&self, count: usize) -> Vec<(String, serde_json::Value)> {
        let start = Instant::now();
        loop {
            let calls = self.calls.lock().unwrap().clone();
            if calls.len() >= count {
                return calls;
            }
            assert!(start.elapsed() < PATIENCE, "only {} calls: {calls:?}", calls.len());
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

/// `by` accepts `new` on its hosts.
pub fn endorsement(new: &SoftKey, by: &SoftKey, at: u64) -> nedry_core::Endorsement {
    let passkey = new.prove(ENROLL_CONTEXT, NAME.as_bytes(), ORIGIN, NAME);
    let mut order = nedry_core::Endorsement { by: passkey.clone(), passkey, device: "tablet".into(), at };
    order.by = by.prove(nedry_core::TRUST_CONTEXT, order.text(NAME).as_bytes(), ORIGIN, NAME);
    order
}

pub fn host_removal(host: &str, key: &SoftKey, at: u64) -> nedry_core::HostRemoval {
    let text = format!("{NAME}\n{host}\n{at}");
    let by = key.prove(nedry_core::REMOVE_HOST_CONTEXT, text.as_bytes(), ORIGIN, NAME);
    nedry_core::HostRemoval { host: host.into(), at, by }
}

/// A signed order to remove `id`.
pub fn removal(id: &str, created_at: u64, key: &SoftKey, origin: &str, hub: &str) -> nedry_core::Removal {
    let text = format!("{hub}\n{id}\n{created_at}");
    let by = key.prove(nedry_core::FORGET_CONTEXT, text.as_bytes(), origin, hub);
    nedry_core::Removal { id: id.into(), created_at, by }
}

/// `nedry approver add` on the terminal of a host.
pub struct Terminal {
    process: Child,
    output: BufReader<std::process::ChildStdout>,
    pub secret: String,
    /// What it showed until the link.
    pub screen: String,
}

impl Terminal {
    pub fn add(w: &World, host: &str) -> Terminal {
        Terminal::start(&binary("nedry"), &w.dir.join(host), &[])
    }
    /// For a host that trusts somebody already.
    pub fn another(w: &World, host: &str) -> Terminal {
        Terminal::start(&binary("nedry"), &w.dir.join(host), &["--another"])
    }
    #[expect(clippy::zombie_processes, reason = "the test ends right there if there is no link")]
    pub fn start(program: &Path, etc: &Path, options: &[&str]) -> Terminal {
        let mut command = Command::new(program);
        command.args(["approver", "add", "admin", "--config", etc.to_str().unwrap()]).args(options);
        let mut process = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let mut output = BufReader::new(process.stdout.take().unwrap());
        let mut seen = String::new();
        loop {
            let from = seen.len();
            assert!(output.read_line(&mut seen).unwrap() > 0, "no link: {seen}");
            if let Some((_, secret)) = seen[from..].trim().split_once("/pair#") {
                assert!(seen.contains('█'), "no QR code: {seen}");
                return Terminal { process, output, secret: secret.into(), screen: seen.clone() };
            }
        }
    }

    /// If it was added, and everything that it said.
    pub fn end(mut self) -> (bool, String) {
        let mut text = String::new();
        self.output.read_to_string(&mut text).unwrap();
        self.process.stderr.take().unwrap().read_to_string(&mut text).unwrap();
        (self.process.wait().unwrap().success(), text)
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// How long a test waits for something that must happen. Only a test that fails takes this long, so it is generous: a slow
/// machine is not a failure.
pub const PATIENCE: Duration = Duration::from_secs(30);

pub fn soon(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < PATIENCE, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}
