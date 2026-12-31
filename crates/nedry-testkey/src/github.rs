//! A pretend GitHub for the tests and the demo: as much of its API as a push needs. It runs the real workflow of the
//! repository `example/web`, and only that one pushes.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

struct Places {
    at: PathBuf,
    git: PathBuf,
    etc: PathBuf,
    nedry: PathBuf,
}

fn sh(line: &str) {
    let out = Command::new("sh").args(["-c", line]).output().unwrap();
    assert!(out.status.success(), "{line}: {}", String::from_utf8_lossy(&out.stderr));
}

/// The API of GitHub, as much as a push needs. It runs the real workflow of the repository, and only that one pushes.
pub struct Api {
    pub port: u16,
    /// The file with its certificate.
    pub ca: String,
    /// Each call, with its body.
    pub seen: Arc<Mutex<Vec<(String, Value)>>>,
}

/// The two commands of the workflow, as GitHub would run them.
fn run_gate(p: &Places, dispatch: &Value, number: usize) -> bool {
    let gate = Command::new(&p.nedry).args(["key", "gate", "github:example/web", "--config"]).arg(&p.etc).output();
    let gate = String::from_utf8(gate.unwrap().stdout).unwrap();
    let steps: Vec<String> = gate
        .split("run: |\n")
        .skip(1)
        .map(|s| {
            s.lines()
                .take_while(|l| l.is_empty() || l.starts_with("          "))
                .map(|l| l.trim_start_matches("          ").to_owned() + "\n")
                .collect()
        })
        .collect();
    assert_eq!(steps.len(), 2);
    let settings =
        gate.lines().find_map(|l| l.trim().strip_prefix("SETTINGS: '")?.strip_suffix('\'')).unwrap().replace("''", "'");
    let run = p.at.join(format!("run-{number}"));
    std::fs::create_dir_all(&run).unwrap();
    std::fs::write(run.join("event.json"), dispatch.to_string()).unwrap();
    let remote = format!("export REMOTE={}", p.git.join("example/web.git").display());
    let push = steps[1].lines().map(|l| if l.starts_with("export REMOTE=") { &remote } else { l }).collect::<Vec<_>>().join("\n");
    assert!(push.contains(&remote));
    let done = [steps[0].as_str(), &push].iter().all(|step| {
        let out = Command::new("bash")
            .args(["-e", "-c", step])
            .env_clear()
            .env("PATH", format!("{}:{}", p.at.join("bin").display(), std::env::var("PATH").unwrap()))
            .envs([("HOME", p.at.clone()), ("GITHUB_EVENT_PATH", run.join("event.json")), ("PARTS", p.at.join("parts"))])
            .envs([("REPO", "example/web"), ("MAIN", "main"), ("REF", "refs/heads/main"), ("SETTINGS", &settings)])
            .current_dir(&run)
            .output()
            .unwrap();
        std::fs::write(run.join("log"), [out.stdout, out.stderr].concat()).unwrap();
        out.status.success()
    });
    sh(&format!("chown -R git {}", p.git.join("example").display()));
    done
}

impl Api {
    /// `at` is its folder, `git` the one with the repositories, and `etc` the configuration of the host whose policy makes the
    /// gate. Port 0 is any that is free.
    pub fn start(at: &Path, git: &Path, etc: &Path, nedry: &Path, name: &str, port: u16) -> Api {
        let at = at.to_owned();
        let places = Arc::new(Places { at: at.clone(), git: git.into(), etc: etc.into(), nedry: nedry.into() });
        let d = at.display();
        sh(&format!(
            "mkdir -p {d}/bin {d}/parts; openssl genrsa -traditional -out {d}/app.pem 2048 2>/dev/null
         printf '[safe]\\n\\tdirectory = *\\n' > {d}/.gitconfig
         printf '#!/bin/sh\\ncase $2 in */dispatches) exec cat >>\"$HOME/told\" ;; esac\\nexec cat \"$PARTS/${{2##*/}}\"\\n' > {d}/bin/gh; chmod +x {d}/bin/gh"
        ));
        let cert = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
        let (ca, key) = (cert.cert.pem(), cert.signing_key.serialize_pem());
        std::fs::write(at.join("ca.pem"), &ca).unwrap();
        let tls = nedry_http::server_config(ca.as_bytes(), key.as_bytes()).unwrap();
        let listener = std::net::TcpListener::bind((if port == 0 { "127.0.0.1" } else { "0.0.0.0" }, port)).unwrap();
        let api = Api {
            port: listener.local_addr().unwrap().port(),
            ca: at.join("ca.pem").display().to_string(),
            seen: Arc::default(),
        };
        let (seen, runs) = (api.seen.clone(), Arc::new(Mutex::new(Vec::<Value>::new())));
        let pulls = Arc::new(Mutex::new(Vec::<Value>::new()));
        std::thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let (tls, seen, runs, pulls, places) = (tls.clone(), seen.clone(), runs.clone(), pulls.clone(), places.clone());
                std::thread::spawn(move || {
                    let mut io = BufReader::new(rustls::StreamOwned::new(rustls::ServerConnection::new(tls).unwrap(), tcp));
                    loop {
                        let mut head = String::new();
                        while !head.ends_with("\r\n\r\n") {
                            if !matches!(io.read_line(&mut head), Ok(1..)) {
                                return;
                            }
                        }
                        let length =
                            head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).map_or(0, |l| l.parse().unwrap());
                        let mut body = vec![0; length];
                        io.read_exact(&mut body).unwrap();
                        let body: Value = serde_json::from_slice(&body).unwrap_or_default();
                        let what = head.lines().next().unwrap().trim_end_matches(" HTTP/1.1").to_owned();
                        let number = {
                            let mut seen = seen.lock().unwrap();
                            seen.push((what.clone(), body.clone()));
                            seen.len()
                        };
                        // The app proves who it is, and everything else goes with the token that it got.
                        let app = what.starts_with("POST /app/") || what.ends_with("/installation");
                        let making = what.starts_with("POST /app-manifests/");
                        let allowed = if making {
                            !head.contains("Authorization")
                        } else if app {
                            head.contains("Bearer eyJ")
                        } else {
                            head.contains("Bearer ghs_pretend\r\n")
                        };
                        let repo = "/repos/example/web";
                        let parts = places.at.join("parts");
                        let (status, said) = match what.split_once(' ').unwrap() {
                            _ if !allowed || !head.contains("User-Agent: nedry") => {
                                (401, json!({ "message": "Bad credentials" }))
                            }
                            // A code is good for one app, and says nothing about anybody.
                            ("POST", "/app-manifests/the-code/conversions") => (
                                201,
                                json!({ "id": 7, "slug": "nedry-push-x", "pem": std::fs::read_to_string(places.at.join("app.pem")).unwrap(), "client_secret": "no" }),
                            ),
                            ("GET", p) if p == format!("{repo}/installation") => (200, json!({ "id": 5 })),
                            ("POST", "/app/installations/5/access_tokens") => (201, json!({ "token": "ghs_pretend" })),
                            ("GET", p) if p.starts_with(&format!("{repo}/pulls?")) => (200, json!(*pulls.lock().unwrap())),
                            ("POST", p) if p == format!("{repo}/pulls") && places.at.join("nopulls").exists() => {
                                (422, json!({ "message": "Validation Failed" }))
                            }
                            ("POST", p) if p == format!("{repo}/pulls") => {
                                let made = json!({ "html_url": "https://github.example/pull/1" });
                                pulls.lock().unwrap().push(made.clone());
                                (201, made)
                            }
                            ("GET", p) if p == repo => (200, json!({ "default_branch": "main" })),
                            ("POST", p) if p == format!("{repo}/deployments") => {
                                std::fs::write(parts.join(number.to_string()), body["payload"]["data"].as_str().unwrap())
                                    .unwrap();
                                (201, json!({ "id": number }))
                            }
                            ("DELETE", p)
                                if p.starts_with(&format!("{repo}/deployments/")) && places.at.join("keeps").exists() =>
                            {
                                (500, json!({}))
                            }
                            ("DELETE", p) if p.starts_with(&format!("{repo}/deployments/")) => {
                                let gone = std::fs::remove_file(parts.join(p.rsplit('/').next().unwrap())).is_err();
                                if std::fs::remove_file(places.at.join("lost-delete")).is_ok() {
                                    return;
                                }
                                (if gone { 404 } else { 204 }, Value::Null)
                            }
                            ("POST", p) if p == format!("{repo}/actions/workflows/nedry.yml/dispatches") => {
                                // A machine that never comes: the run waits until somebody stops it.
                                if places.at.join("slow").exists() {
                                    runs.lock().unwrap().push(json!({ "id": 41, "display_title": format!("nedry {}", body["inputs"]["id"].as_str().unwrap()),
                                        "status": "queued", "conclusion": null, "html_url": "https://github.example/run" }));
                                }
                                let good = !places.at.join("slow").exists() && run_gate(&places, &body, number);
                                if !places.at.join("slow").exists() {
                                    runs.lock().unwrap().push(json!({ "display_title": format!("nedry {}", body["inputs"]["id"].as_str().unwrap()),
                                "status": "completed", "conclusion": if places.at.join("stopped").exists() { "cancelled" } else if good { "success" } else { "failure" }, "html_url": "https://github.example/run" }));
                                }
                                (204, Value::Null)
                            }
                            ("GET", p) if p.starts_with(&format!("{repo}/actions/workflows/nedry.yml/runs?")) => {
                                (200, json!({ "workflow_runs": *runs.lock().unwrap() }))
                            }
                            ("GET", p)
                                if p.starts_with(&format!("{repo}/actions/runs?event=pull_request&status=action_required&")) =>
                            {
                                // It waits until somebody approves it.
                                let done =
                                    seen.lock().unwrap().iter().any(|(what, _)| what.ends_with("/actions/runs/31/approve"));
                                let done = done && !places.at.join("stuck").exists();
                                (200, json!({ "workflow_runs": if done { json!([]) } else { json!([{ "id": 31 }]) } }))
                            }
                            ("POST", p) if p == format!("{repo}/actions/runs/41/cancel") => {
                                for run in runs.lock().unwrap().iter_mut().filter(|r| r["id"] == 41) {
                                    run["status"] = json!("completed");
                                    run["conclusion"] = json!("cancelled");
                                }
                                (202, json!({}))
                            }
                            ("POST", p) if p == format!("{repo}/actions/runs/31/approve") => {
                                if places.at.join("stuck").exists() {
                                    (403, json!({}))
                                } else {
                                    (201, json!({}))
                                }
                            }
                            _ => (404, json!({ "message": "Not Found" })),
                        };
                        // It did it, and nobody hears about it.
                        let lost = places.at.join(if what.ends_with("/dispatches") { "lost-start" } else { "lost-part" });
                        if status != 200
                            && what.starts_with("POST ")
                            && (what.ends_with("/dispatches") || what.ends_with("/deployments"))
                            && std::fs::remove_file(lost).is_ok()
                        {
                            return;
                        }
                        let text = if said.is_null() { String::new() } else { said.to_string() };
                        // In pieces, as GitHub sends the long ones.
                        let answer = if status == 200 {
                            format!(
                                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{text}\r\n0\r\n\r\n",
                                text.len()
                            )
                        } else {
                            format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{text}", text.len())
                        };
                        if io.get_mut().write_all(answer.as_bytes()).and_then(|()| io.get_mut().flush()).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        api
    }
}
