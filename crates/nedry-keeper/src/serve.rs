//! How the hub talks to the keeper: with a call when it is inside, and over a socket when it is apart. The questions are the same.

use std::fs::File;
use std::io::{Read, Seek, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nedry_core::{MAX_MESSAGE_BYTES, MAX_PACK, Order, SealedQuestion};
use serde::{Deserialize, Serialize};

use crate::api::Api;
use crate::keeper::Keeper;
use crate::ssh::Server;
use crate::trust;

type Result<T> = std::result::Result<T, String>;

/// An order has the signed bytes in base64, and two signatures.
const MAX_ASK: usize = MAX_MESSAGE_BYTES * 2;
/// Two orders, two questions, and how it is.
const AT_ONCE: usize = 6;
/// Longer than what the keeper gives to GitHub for everything.
const PATIENCE: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// Its folder: the App, the keys that write, the hosts that it believes and the orders that it took.
    pub data: PathBuf,
    /// Where the hub finds it, when it is apart.
    pub socket: PathBuf,
    pub api: String,
    pub ca: PathBuf,
    pub ssh: Server,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            data: "/data".into(),
            socket: "/run/nedry-keeper/socket".into(),
            api: "https://api.github.com".into(),
            ca: "/etc/ssl/certs/ca-certificates.crt".into(),
            ssh: Server::default(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "ask", rename_all = "snake_case")]
pub enum Ask {
    /// With the size of the pack that comes after it, if it is a push.
    Order {
        order: Order,
        pack: Option<u64>,
    },
    /// A question about pull requests. Its answer is JSON.
    See {
        question: SealedQuestion,
    },
    /// The code that GitHub gives for a new App.
    App {
        code: String,
    },
    /// The name of the App, as GitHub has it now.
    Name,
    State,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    Done(String),
    Failed(String),
    /// `given` is which host may push where: `host owner/name`.
    State {
        version: String,
        app: Option<String>,
        hosts: Vec<String>,
        given: Vec<String>,
    },
}

pub struct Service {
    keeper: Keeper<Api>,
    data: PathBuf,
}

impl Service {
    pub fn load(settings: &Settings) -> Result<Service> {
        let api = Api::load(&settings.data, &settings.api, &settings.ca)?;
        Ok(Service { keeper: Keeper::load(settings.data.clone(), api, settings.ssh.clone())?, data: settings.data.clone() })
    }

    pub fn answer(&self, ask: Ask, pack: Option<File>) -> Answer {
        let done = match ask {
            Ask::Order { order, .. } => self.keeper.take(&order, pack),
            Ask::See { question } => self.keeper.see(&question),
            Ask::App { code } => self.keeper.api.make(&code),
            Ask::Name => self.keeper.api.name(),
            Ask::State => match trust::load(&self.data) {
                Ok(hosts) => {
                    return Answer::State {
                        version: env!("CARGO_PKG_VERSION").into(),
                        app: self.keeper.api.slug(),
                        hosts: hosts.into_iter().map(|h| h.host).collect(),
                        given: self.keeper.given(),
                    };
                }
                Err(e) => Err(e),
            },
        };
        done.map_or_else(Answer::Failed, Answer::Done)
    }

    /// Never ends. One thread for each question, and not many at once.
    pub fn serve(self, socket: &Path) -> Result<()> {
        let fail = |e: std::io::Error| format!("{}: {e}", socket.display());
        // The one of before, if it was stopped without a word.
        if let Err(e) = std::fs::remove_file(socket)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(fail(e));
        }
        let listener = UnixListener::bind(socket).map_err(fail)?;
        // Only the hub sees this folder, with another user. What is believed is in the signatures, not in who connects.
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o666)).map_err(fail)?;
        let (me, busy) = (Arc::new(self), Arc::new(AtomicUsize::new(0)));
        for link in listener.incoming() {
            let Ok(link) = link else { continue };
            if busy.fetch_add(1, Ordering::SeqCst) >= AT_ONCE {
                busy.fetch_sub(1, Ordering::SeqCst);
                let _ = say(&link, &Answer::Failed("the keeper has too much to do: try again in a minute".into()));
                continue;
            }
            let (me, busy) = (me.clone(), busy.clone());
            std::thread::spawn(move || {
                let _free = Free(busy);
                let answer = me.hear(&link).unwrap_or_else(Answer::Failed);
                let _ = say(&link, &answer);
            });
        }
        Ok(())
    }

    fn hear(&self, link: &UnixStream) -> Result<Answer> {
        link.set_read_timeout(Some(Duration::from_secs(30))).map_err(|e| e.to_string())?;
        let ask: Ask = read_message(link, MAX_ASK)?;
        let pack = match &ask {
            Ask::Order { pack: Some(size), .. } => Some(receive(link, *size, &self.data)?),
            _ => None,
        };
        Ok(self.answer(ask, pack))
    }
}

/// Counts down also if the thread panics.
struct Free(Arc<AtomicUsize>);
impl Drop for Free {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Exactly `size` bytes of `from`, in a file without a name.
pub fn receive(from: impl Read, size: u64, folder: &Path) -> Result<File> {
    if size > MAX_PACK {
        return Err(format!("the push is bigger than {} MB", MAX_PACK.div_euclid(1024 * 1024)));
    }
    let name = folder.join(format!("pack-{}", nedry_core::random_id().ok_or("no randomness available")?));
    let make = || {
        let mut file = File::options().read(true).write(true).create_new(true).mode(0o600).open(&name)?;
        std::fs::remove_file(&name)?;
        let got = std::io::copy(&mut from.take(size), &mut file)?;
        file.rewind()?;
        Ok::<_, std::io::Error>((file, got))
    };
    let (file, got) = make().map_err(|e| format!("the commits did not arrive: {e}"))?;
    if got == size { Ok(file) } else { Err("the commits did not arrive whole".into()) }
}

fn say(mut to: &UnixStream, what: &impl Serialize) -> Result<()> {
    let text = serde_json::to_vec(what).map_err(|e| e.to_string())?;
    let size = u32::try_from(text.len()).map_err(|_| "too long")?;
    to.write_all(&size.to_be_bytes()).and_then(|()| to.write_all(&text)).map_err(|e| e.to_string())
}

fn read_message<T: serde::de::DeserializeOwned>(mut from: &UnixStream, max: usize) -> Result<T> {
    let mut size = [0; 4];
    from.read_exact(&mut size).map_err(|e| e.to_string())?;
    let size = usize::try_from(u32::from_be_bytes(size)).ok().filter(|s| *s <= max).ok_or("the message is too long")?;
    let mut text = vec![0; size];
    from.read_exact(&mut text).map_err(|e| e.to_string())?;
    serde_json::from_slice(&text).map_err(|_| "the message is not valid: the hub and the keeper need the same version".into())
}

/// Where the keeper is, for the hub.
pub enum Place {
    Inside(Box<Service>),
    Apart(PathBuf),
}

impl Place {
    /// An error means that it is not known what happened.
    pub fn ask(&self, ask: Ask, pack: Option<File>) -> Result<Answer> {
        let socket = match self {
            Place::Inside(service) => return Ok(service.answer(ask, pack)),
            Place::Apart(socket) => socket,
        };
        let link = UnixStream::connect(socket).map_err(|e| format!("the keeper is not running: {e}"))?;
        link.set_read_timeout(Some(PATIENCE)).map_err(|e| e.to_string())?;
        link.set_write_timeout(Some(Duration::from_secs(30))).map_err(|e| e.to_string())?;
        say(&link, &ask)?;
        if let Some(mut pack) = pack {
            // It may have said no already: its answer says more than this error.
            let _ = std::io::copy(&mut pack, &mut &link);
        }
        read_message(&link, MAX_ASK).map_err(|e| format!("the keeper did not answer, and it is not known what it did: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::order::tests::{access_for, asked, order_for, world};

    fn settings(at: &Path) -> Settings {
        std::fs::write(at.join("ca"), "").unwrap();
        // Nobody listens there.
        Settings {
            data: at.into(),
            socket: at.join("socket"),
            api: "https://127.0.0.1:9".into(),
            ca: at.join("ca"),
            ssh: Server::default(),
        }
    }

    #[test]
    fn inside_and_apart_answer_the_same() {
        let at = std::env::temp_dir().join(format!("nedry-serve-{}", std::process::id()));
        std::fs::create_dir_all(&at).unwrap();
        let (w, how) = (world(), settings(&at));
        trust::add(&at, &serde_json::to_string(&w.says()).unwrap()).unwrap();
        let socket = how.socket.clone();
        let apart = Service::load(&how).unwrap();
        std::thread::spawn(move || apart.serve(&how.socket));
        while UnixStream::connect(&socket).is_err() {
            std::thread::sleep(Duration::from_millis(5));
        }
        let pack = |bytes: &[u8]| {
            let (size, file) = (bytes.len() as u64, receive(bytes, bytes.len() as u64, &at).unwrap());
            (Some(size), Some(file))
        };
        for place in [Place::Inside(Box::new(Service::load(&settings(&at)).unwrap())), Place::Apart(socket.clone())] {
            let Answer::State { app: None, hosts, .. } = place.ask(Ask::State, None).unwrap() else { panic!() };
            assert_eq!(hosts, ["host-a"]);
            let failed = |ask, pack| match place.ask(ask, pack).unwrap() {
                Answer::Failed(why) => why,
                other => panic!("{other:?}"),
            };
            assert!(failed(Ask::App { code: "../x".into() }, None).contains("not a code"));
            // The time of that order passed long ago.
            let (size, file) = pack(b"PACK");
            assert!(failed(Ask::Order { order: order_for(&w, &asked()), pack: size }, file).contains("too late"));
            // A push without its commits, and access with some.
            assert!(failed(Ask::Order { order: order_for(&w, &asked()), pack: None }, None).contains("not complete"));
            let (size, file) = pack(b"PACK");
            assert!(failed(Ask::Order { order: access_for(&w, 1000), pack: size }, file).contains("not complete"));
        }
        // No pack stays on the disk, and none is taken whole if it is too big or is cut.
        assert!(receive(&b""[..], MAX_PACK + 1, &at).is_err() && receive(&b"PA"[..], 4, &at).is_err());
        assert!(!std::fs::read_dir(&at).unwrap().any(|f| f.unwrap().file_name().to_string_lossy().starts_with("pack-")));
        assert!(Place::Apart(at.join("nobody")).ask(Ask::State, None).unwrap_err().contains("not running"));
        std::fs::remove_dir_all(at).unwrap();
    }
}
