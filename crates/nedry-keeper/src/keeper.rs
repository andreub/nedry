//! Puts the pieces together: an order comes in, and GitHub changes or nothing happens.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Seek;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nedry_core::{Order, OrderKind, Repo, SealedQuestion, sha256_of};

use crate::github::{self, Calls};
use crate::order::{self, GRACE, GoodAccess, GoodPull, GoodPush};
use crate::see;
use crate::send::Move;
use crate::ssh::{self, Server};
use crate::trust;
use crate::used::Used;
use crate::write;

type Result<T> = std::result::Result<T, String>;

/// How long GitHub has to take a push.
const PUSH: Duration = Duration::from_secs(120);

pub struct Keeper<A> {
    data: PathBuf,
    used: Mutex<Used>,
    /// Which host may push where: `host owner/name`.
    given: Mutex<BTreeSet<String>>,
    /// Held while a repository is set up: one at a time, so that two do not make the key of the same one.
    giving: Mutex<()>,
    /// Held while something is written on a pull request, so that two edits of the same text do not both find it as it was.
    writing: Mutex<()>,
    pub(crate) api: A,
    server: Server,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A panic in another order does not stop this one: both lists are written whole or not at all.
fn lock<T>(what: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

fn place(host: &str, repo: &Repo) -> String {
    format!("{host} {}/{}", repo.owner(), repo.name())
}

impl<A: Calls> Keeper<A> {
    pub fn load(data: PathBuf, api: A, server: Server) -> Result<Keeper<A>> {
        let used = Used::load(data.join("used"))?;
        let given = match std::fs::read_to_string(data.join("given")) {
            Ok(text) => text.lines().map(str::to_owned).collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeSet::new(),
            Err(e) => return Err(format!("{}: {e}", data.join("given").display())),
        };
        ssh::known_hosts(&data, &server)?;
        Ok(Keeper {
            data,
            used: Mutex::new(used),
            given: Mutex::new(given),
            giving: Mutex::new(()),
            writing: Mutex::new(()),
            api,
            server,
        })
    }

    /// Does what the order says. `pack` is what goes with a push. What it returns is for the requester.
    pub fn take(&self, order: &Order, pack: Option<File>) -> Result<String> {
        // Read each time, so what the owner takes away stops at once.
        let hosts = trust::load(&self.data)?;
        match (order.kind, pack) {
            (OrderKind::Push, Some(pack)) => self.push(&order::push(order, &hosts, now())?, pack),
            (OrderKind::Access, None) => self.access(&order::access(order, &hosts, now())?),
            (OrderKind::Pull, None) => self.pull(&order::pull(order, &hosts, now())?),
            _ => Err("the order is not complete".into()),
        }
    }

    /// Answers a question about pull requests, as JSON. It changes nothing, and its token could not.
    pub fn see(&self, sealed: &SealedQuestion) -> Result<String> {
        let good = order::question(sealed, &trust::load(&self.data)?, now())?;
        let asked = good.question();
        if !lock(&self.given).contains(&place(&asked.host, &asked.repo)) {
            return Err(format!("the keeper has no access to {} for that host: ask for it first", asked.repo));
        }
        let found = see::see(&self.api, &asked.repo, &asked.what);
        log(
            "see",
            &asked.requester,
            &format!("{} {}", asked.host, asked.repo),
            &found.as_ref().map(|_| ()).map_err(Clone::clone),
        );
        found
    }

    /// Which host may push where.
    pub fn given(&self) -> Vec<String> {
        lock(&self.given).iter().cloned().collect()
    }

    /// Once, and before anything changes.
    fn use_up(&self, host: &str, id: &str, expires: u64) -> Result<()> {
        lock(&self.used).take(&format!("{host} {id}"), expires.saturating_add(GRACE), now())
    }

    fn push(&self, good: &GoodPush, mut pack: File) -> Result<String> {
        let push = good.push();
        if !lock(&self.given).contains(&place(&push.host, &push.repo)) {
            return Err(format!("the keeper has no access to {} for that host: ask for it first", push.repo));
        }
        let read = pack.rewind().and_then(|()| sha256_of(&mut pack)).and_then(|found| pack.rewind().map(|()| found));
        if read.map_err(|e| e.to_string())?.0 != push.pack_sha256 {
            return Err("those are not the commits that were approved".into());
        }
        // Without an answer nothing is pushed: it could be the main branch.
        let main = github::main_branch(&self.api, &push.repo)?;
        if push.branch.tag().is_none() && push.branch.as_str().eq_ignore_ascii_case(&main) {
            return Err(format!("{} changes only through a pull request", push.branch));
        }
        self.use_up(&push.host, &push.id, push.expires_at)?;
        let change = Move { branch: &push.branch, old: push.old.as_ref(), new: push.new.as_ref() };
        let done = ssh::push(&self.data, &self.server, &push.repo, &change, &mut pack, PUSH);
        log("push", good.by(), &format!("{} {} {}", push.host, push.repo, push.branch), &done);
        done?;
        if !push.pull_request || push.new.is_none() || push.branch.tag().is_some() {
            return Ok(String::new());
        }
        // The push is done, whatever happens now.
        Ok(github::pull_request(&self.api, push, &main)
            .unwrap_or_else(|e| format!("it is pushed, but there is no pull request: {e}")))
    }

    fn pull(&self, good: &GoodPull) -> Result<String> {
        let what = good.write();
        if !lock(&self.given).contains(&place(&what.host, &what.repo)) {
            return Err(format!("the keeper has no access to {} for that host: ask for it first", what.repo));
        }
        let _writing = lock(&self.writing);
        let ready = write::ready(&self.api, what)?;
        self.use_up(&what.host, &what.id, what.expires_at)?;
        let done = write::write(&self.api, &ready, what);
        let end = done.as_ref().map(|_| ()).map_err(Clone::clone);
        log("pull request", good.by(), &format!("{} {} {}", what.host, what.repo, what.number), &end);
        done
    }

    fn access(&self, good: &GoodAccess) -> Result<String> {
        let access = good.access();
        self.use_up(&access.host, &access.id, access.expires_at)?;
        let _giving = lock(&self.giving);
        let key = ssh::write_key(&self.data, &access.repo)?;
        let late = || now() >= access.expires_at;
        let done = github::give(&self.api, access, &key, &late);
        log("access", good.by(), &format!("{} {}", access.host, access.repo), &done);
        done?;
        // Only now: meanwhile, GitHub may take its time, and the pushes of others go on.
        let mut given = lock(&self.given);
        let mut all = given.clone();
        all.insert(place(&access.host, &access.repo));
        let text: String = all.iter().map(|l| format!("{l}\n")).collect();
        crate::write_private(&self.data.join("given"), text.as_bytes())
            .map_err(|e| format!("GitHub is ready, but the keeper could not write it down: ask again ({e})"))?;
        *given = all;
        Ok(String::new())
    }
}

/// One line in the log of the container, without the reason or the names of the commits.
fn log(what: &str, by: &str, where_to: &str, done: &Result<()>) {
    let end = done.as_ref().map_or_else(|e| format!("failed: {e}"), |()| "done".into());
    println!("nedry-keeper: {what} {where_to} {by}: {end}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github::tests::Fake;
    use crate::order::tests::{World, asked, order_for, world};
    use nedry_core::{hex, sha256};
    use std::cell::RefCell;
    use std::path::Path;
    use std::process::{Child, Command};

    fn sh(at: &Path, script: &str) -> String {
        let out = Command::new("sh").args(["-ec", script]).current_dir(at).env("HOME", at).output().unwrap();
        assert!(out.status.success(), "{script}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }
    struct Stop(Child);
    impl Drop for Stop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// The whole way: two signatures, a real SSH server with a real repository, and a pretend API.
    #[test]
    #[ignore = "needs git and sshd: ./dev.sh --systemd"]
    fn an_approved_push_arrives_and_only_once() {
        let at = std::env::temp_dir().join(format!("nedry-keeper-{}", std::process::id()));
        std::fs::create_dir_all(&at).unwrap();
        let d = at.display();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let commits = sh(
            &at,
            &format!(
                "export GIT_AUTHOR_NAME=x GIT_AUTHOR_EMAIL=x@example.com GIT_COMMITTER_NAME=x GIT_COMMITTER_EMAIL=x@example.com
                 mkdir -p /run/sshd example data; chmod 700 . data; ssh-keygen -q -t ed25519 -N '' -f host
                 git init -q -b main work; git init -q -b trunk --bare example/web.git; cd work
                 echo a > a; git add .; git commit -qm one; git push -q ../example/web.git main:trunk; git rev-parse HEAD
                 echo b > a; git commit -qam two; git rev-parse HEAD
                 printf '%s\\n^%s\\n' $(git rev-parse HEAD) $(git rev-parse HEAD~1) | git pack-objects --revs --stdout -q > ../pack; cd ..
                 printf 'Port {port}\\nListenAddress 127.0.0.1\\nHostKey {d}/host\\nPidFile none\\nAuthorizedKeysFile {d}/keys\\nStrictModes no\\nUsePAM no\\nPasswordAuthentication no\\nPermitRootLogin yes\\nAuthorizedKeysCommandUser none\\n' > sshd_config
                 printf '#!/bin/sh\\ncd {d}\\nexec sh -c \"$SSH_ORIGINAL_COMMAND\"\\n' > serve; chmod +x serve"
            ),
        );
        let (one, two) = commits.split_once('\n').unwrap();
        let _server = Stop(Command::new("/usr/sbin/sshd").args(["-D", "-f"]).arg(at.join("sshd_config")).spawn().unwrap());
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            std::thread::sleep(Duration::from_millis(20));
        }

        let api = Fake { repos: RefCell::new(vec![("example/web".into(), true)]), main: Some("trunk"), ..Fake::default() };
        let w: World = world();
        trust::add(&at.join("data"), &serde_json::to_string(&w.says()).unwrap()).unwrap();
        let server = Server { host: "127.0.0.1".into(), port, host_key: sh(&at, "cut -d' ' -f1,2 host.pub") };
        let keeper = Keeper::load(at.join("data"), api, server.clone()).unwrap();

        let pack = std::fs::read(at.join("pack")).unwrap();
        let open = || File::open(at.join("pack")).unwrap();
        let time = now();
        let what = |id: &str, branch: &str| {
            let mut what = asked();
            (what["id"], what["branch"], what["new"]) = (id.into(), branch.into(), two.into());
            (what["created_at"], what["expires_at"], what["pull_request"]) = (time.into(), (time + 300).into(), true.into());
            what["pack_sha256"] = hex(&sha256(&[&pack])).into();
            what
        };
        // Nobody gave access yet.
        assert!(keeper.take(&order_for(&w, &what("a", "bot/x")), Some(open())).unwrap_err().contains("ask for it first"));

        let access = crate::order::tests::access_for(&w, time);
        keeper.take(&access, None).unwrap();
        assert!(keeper.take(&access, None).unwrap_err().contains("used already"));
        // The server takes the key that the keeper registered as the one that writes, and no other.
        let key =
            keeper.api.keys.borrow().iter().find(|(_, k)| k["read_only"] == false).unwrap().1["key"].as_str().unwrap().to_owned();
        sh(
            &at,
            "id git >/dev/null 2>&1 || useradd -r -s /bin/sh -d / git; usermod -p '*' git; chown -R git example; chmod 755 .",
        );
        std::fs::write(at.join("keys"), format!("restrict,command=\"{d}/serve\" {key}\n")).unwrap();

        let branch = |name: &str| {
            sh(&at, &format!("git -c safe.directory='*' -C example/web.git rev-parse -q --verify refs/heads/{name} || true"))
        };
        let push = order_for(&w, &what("b", "bot/x"));
        // Another pack, or the main branch with the name that GitHub gives it, changes nothing and uses nothing up.
        assert!(keeper.take(&push, Some(File::open(at.join("host")).unwrap())).unwrap_err().contains("not the commits"));
        assert!(
            keeper.take(&order_for(&w, &what("c", "trunk")), Some(open())).unwrap_err().contains("only through a pull request")
        );
        assert_eq!((branch("bot/x"), branch("trunk")), (String::new(), one.to_owned()));

        assert_eq!(keeper.take(&push, Some(open())).unwrap(), "https://github.example/pull/1");
        assert_eq!((branch("bot/x"), branch("trunk")), (two.to_owned(), one.to_owned()));
        // The same approval again, also after the branch was deleted and the keeper started again.
        sh(&at, "git -c safe.directory='*' -C example/web.git update-ref -d refs/heads/bot/x");
        let keeper = Keeper::load(at.join("data"), keeper.api, server.clone()).unwrap();
        assert!(keeper.take(&push, Some(open())).unwrap_err().contains("used already"));
        assert_eq!(branch("bot/x"), "");

        // A server with another key is not GitHub.
        let other = Server { host_key: Server::default().host_key, ..server };
        let keeper = Keeper::load(at.join("data"), keeper.api, other).unwrap();
        assert!(keeper.take(&order_for(&w, &what("d", "bot/y")), Some(open())).unwrap_err().contains("did not take it"));
        assert_eq!(branch("bot/y"), "");
        std::fs::remove_dir_all(at).unwrap();
    }
}
