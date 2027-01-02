//! The second view: one static HTML page per pending request, written by the host itself. A person compares it with the
//! page of the hub. Nothing here decides anything: the page only shows what the host will run.

use std::collections::BTreeSet;
use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use nedry_core::{
    Access, PendingAccess, PendingPolicy, PendingPull, PendingPush, PendingRequest, PolicyChange, PullAct, PullWrite, Push,
    Request, Requester, unb64,
};
use nedry_policy::{Change, What};

/// Folder of the pages. Without one, nothing is written.
pub struct View {
    dir: Option<PathBuf>,
}

/// The page of one request. It is removed when it is dropped, so it exists exactly while the request waits.
#[must_use]
pub struct Shown(Option<PathBuf>);

impl Shown {
    pub fn is_there(&self) -> bool {
        self.0.is_some()
    }
}

impl Drop for Shown {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl View {
    /// Creates the folder if it is missing, and removes the pages that an earlier run left behind.
    pub fn open(dir: Option<&str>) -> Result<View, String> {
        let Some(dir) = dir else { return Ok(View { dir: None }) };
        let path = PathBuf::from(dir);
        let fail = |e: &dyn std::fmt::Display| format!("view_dir {dir}: {e}");
        if let Err(e) = std::fs::symlink_metadata(&path) {
            if e.kind() != ErrorKind::NotFound {
                return Err(fail(&e));
            }
            DirBuilder::new().recursive(true).mode(0o711).create(&path).map_err(|e| fail(&e))?;
        }
        let meta = std::fs::symlink_metadata(&path).map_err(|e| fail(&e))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(fail(&"it must be a folder, not a link"));
        }
        if meta.uid() != 0 {
            return Err(fail(&"it must belong to root"));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(fail(&"it must not be writable by group or others"));
        }
        for entry in std::fs::read_dir(&path).map_err(|e| fail(&e))? {
            let entry = entry.map_err(|e| fail(&e))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let page = name.ends_with(".html") || name.ends_with(".html.new");
            if page && entry.file_type().map_err(|e| fail(&e))?.is_file() {
                std::fs::remove_file(entry.path()).map_err(|e| fail(&e))?;
            }
        }
        Ok(View { dir: Some(path) })
    }

    /// Writes the page of a pending request. A failure is logged and does not stop the request.
    pub fn show(&self, pending: &PendingRequest, code: &str) -> Shown {
        self.put(&pending.request().id, || page(pending.request(), code))
    }

    /// The same for a new policy.
    pub fn show_policy(&self, pending: &PendingPolicy, code: &str) -> Shown {
        self.put(&pending.change().id, || policy_page(pending.change(), code))
    }

    pub fn show_push(&self, pending: &PendingPush, code: &str) -> Shown {
        self.put(&pending.push().id, || push_page(pending.push(), code))
    }

    pub fn show_access(&self, pending: &PendingAccess, code: &str) -> Shown {
        self.put(&pending.access().id, || access_page(pending.access(), code))
    }

    pub fn show_pull(&self, pending: &PendingPull, code: &str) -> Shown {
        self.put(&pending.write().id, || pull_page(pending.write(), code))
    }

    fn put(&self, id: &str, page: impl FnOnce() -> String) -> Shown {
        let Some(dir) = &self.dir else { return Shown(None) };
        if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            eprintln!("nedryd: view: the request id cannot be a file name");
            return Shown(None);
        }
        let path = dir.join(format!("{id}.html"));
        match write(&path, &page()) {
            Ok(()) => Shown(Some(path)),
            Err(e) => {
                eprintln!("nedryd: view: {}: {e}", path.display());
                Shown(None)
            }
        }
    }
}

/// Written under a second name and renamed, so that nobody reads half of a page.
fn write(path: &Path, text: &str) -> std::io::Result<()> {
    let new = PathBuf::from(format!("{}.new", path.display()));
    let result = write_new(&new, text).and_then(|()| std::fs::rename(&new, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    result
}

fn write_new(path: &Path, text: &str) -> std::io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o644).open(path)?;
    file.set_permissions(Permissions::from_mode(0o644))?;
    file.write_all(text.as_bytes())
}

const CSS: &str = "\
:root { color-scheme: light dark; font-family: system-ui, sans-serif; }
body { max-width: 52rem; margin: 1rem auto; padding: 0 1rem; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: .5rem 1rem; }
dt { font-weight: 600; }
dd { margin: 0; overflow-wrap: anywhere; }
ol { margin: 0; padding-left: 1.5rem; }
code, pre { font-family: ui-monospace, monospace; font-size: .9em; white-space: pre-wrap; overflow-wrap: anywhere; }
pre { margin: .3rem 0 .8rem; padding: .5rem; border: 1px solid; border-radius: 4px; }
.odd { font-family: ui-monospace, monospace; background: #fde68a; color: #111; padding: 0 .2em; border-radius: 3px; }
.small { font-size: .85em; opacity: .75; }
";

/// Everything before the first row.
fn start(host: &str) -> String {
    let title = format!("{}: compare with Nedry / compara con Nedry", text(host, ""));
    let mut html = String::from(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"robots\" content=\"noindex\">\n",
    );
    html.push_str(&format!("<title>{title}</title>\n<style>{CSS}</style>\n</head>\n<body>\n<h1>{title}</h1>\n<dl>\n"));
    html
}

/// The page of a new policy: first what changes, because that is what has to be compared.
fn policy_page(p: &PolicyChange, code: &str) -> String {
    let mut html = start(&p.host);
    row(&mut html, "Host / Host", &text(&p.host, ""));
    row(&mut html, "Code / Código", &text(code, ""));
    row(&mut html, "Asks for / Pide", "a new policy for this host / una política nueva para este servidor");
    let changes: Vec<Change> = serde_json::from_value(p.changes.clone()).unwrap_or_default();
    for (gain, label) in [(true, "It would allow / Permitiría"), (false, "It would take away / Quitaría")] {
        let lines: String = changes.iter().filter(|c| c.gain == gain).map(|c| format!("<li>{}</li>", what(&c.what))).collect();
        row(&mut html, label, &if lines.is_empty() { "nothing / nada".into() } else { format!("<ul>{lines}</ul>") });
    }
    for (name, content) in [("policy.yaml", &p.policy), ("requesters.yaml", &p.requesters)] {
        // Without it, the requesters are in the policy.
        if !content.is_empty() {
            row(&mut html, name, &format!("<pre>{}</pre>", text(content, "\n\t")));
        }
    }
    row(&mut html, "Expires / Caduca", &utc(p.expires_at));
    html.push_str("</dl>\n</body>\n</html>\n");
    html
}

fn access_page(a: &Access, code: &str) -> String {
    let mut html = start(&a.host);
    row(&mut html, "Host / Host", &text(&a.host, ""));
    row(&mut html, "Code / Código", &text(code, ""));
    row(&mut html, "Requester / Solicitante", &who(&a.requester));
    row(&mut html, "Repository / Repositorio", &format!("<b>{}</b>", text(&a.repo.to_string(), "")));
    row(&mut html, "May read it / Puede leerlo", "always / siempre");
    row(
        &mut html,
        "Changes its settings / Cambia sus ajustes",
        "workflows only read by default; if it is public, its main branch only takes pull requests / \
             los workflows solo leen por defecto; si es público, su rama principal solo admite pull requests",
    );
    row(&mut html, "May ask to push to / Puede pedir subir a", &text(&a.branches.join(", "), ""));
    row(
        &mut html,
        "Key that reads / Clave que lee",
        &format!("<code>{}</code> {}", text(&a.read_key, ""), text(&a.key_title, "")),
    );
    row(&mut html, "Reason / Motivo", &text(&a.reason, ""));
    row(&mut html, "Expires / Caduca", &utc(a.expires_at));
    html.push_str("</dl>\n</body>\n</html>\n");
    html
}

/// The page of something written on a pull request. What is there now came through the keeper.
fn pull_page(p: &PullWrite, code: &str) -> String {
    let mut html = start(&p.host);
    row(&mut html, "Host / Host", &text(&p.host, ""));
    row(&mut html, "Code / Código", &text(code, ""));
    row(&mut html, "Requester / Solicitante", &who(&p.requester));
    let what = match &p.act {
        PullAct::Comment { .. } => "a comment / un comentario",
        PullAct::Review { changes: false, .. } => "a review, without approving / una revisión, sin aprobar",
        PullAct::Review { changes: true, .. } => "a review that asks for changes / una revisión que pide cambios",
        PullAct::Edit { .. } => "change its title or text / cambiar su título o texto",
        PullAct::Close => "close it / cerrarlo",
        PullAct::Reopen => "open it again / reabrirlo",
    };
    row(&mut html, "Asks for / Pide", &format!("<b>{what}</b>"));
    row(&mut html, "Pull request / Pull request", &format!("{} <b>#{}</b>", text(&p.repo.to_string(), ""), p.number));
    let state = if p.now.open { "open / abierto" } else { "closed / cerrado" };
    row(
        &mut html,
        "Title, author / Título, autor",
        &format!("{}<br>{} ({state})", text(&p.now.title, ""), text(&p.now.author, "")),
    );
    let pre = |t: &str| format!("<pre>{}</pre>", text(t, "\n\t"));
    match &p.act {
        PullAct::Comment { body } | PullAct::Review { body, .. } => row(&mut html, "Text / Texto", &pre(body)),
        PullAct::Edit { title, body } => {
            if let Some(title) = title {
                row(&mut html, "New title / Título nuevo", &text(title, ""));
            }
            if let Some(body) = body {
                row(&mut html, "New text / Texto nuevo", &pre(body));
                row(&mut html, "Text before / Texto anterior", &pre(p.now.body.as_deref().unwrap_or_default()));
            }
        }
        PullAct::Close | PullAct::Reopen => {}
    }
    row(&mut html, "Last commit / Último commit", &format!("<code>{}</code>", p.now.commit.as_str()));
    row(&mut html, "Reason / Motivo", &text(&p.reason, ""));
    row(&mut html, "Rule / Regla", &text(&p.rule, ""));
    row(&mut html, "Expires / Caduca", &utc(p.expires_at));
    html.push_str("</dl>\n</body>\n</html>\n");
    html
}

/// The page of a push. What it brings is what this host saw in the pack.
fn push_page(p: &Push, code: &str) -> String {
    let (yes, no) = ("<b>yes / sí</b>", "no / no");
    let mut html = start(&p.host);
    row(&mut html, "Host / Host", &text(&p.host, ""));
    row(&mut html, "Code / Código", &text(code, ""));
    row(&mut html, "Requester / Solicitante", &who(&p.requester));
    row(&mut html, "Pushes to / Sube a", &format!("{} <b>{}</b>", text(&p.repo.to_string(), ""), text(p.branch.as_str(), "")));
    let first = if p.branch.tag().is_some() { "new tag / etiqueta nueva" } else { "new branch / rama nueva" };
    let old = p.old.as_ref().map_or(first, |c| c.as_str());
    row(
        &mut html,
        "From, to / De, a",
        &format!("<code>{old}<br>{}</code>", p.new.as_ref().map_or("it is deleted / se borra", |c| c.as_str())),
    );
    if p.branch.tag().is_some() {
        let tip = p.look.tip.as_ref().map_or("no branch / ninguna rama", |b| b.as_str());
        row(&mut html, "Last commit of / Último commit de", &text(tip, ""));
        row(&mut html, "Text of the tag / Texto de la etiqueta", &text(p.look.message.as_deref().unwrap_or_default(), ""));
    }
    row(&mut html, "Only adds commits / Solo añade commits", if p.look.advances { yes } else { no });
    row(&mut html, "Changes workflows / Cambia workflows", if p.look.workflows { yes } else { no });
    if p.pull_request {
        row(&mut html, "Then / Después", "it opens a pull request to the main branch / abre un pull request a la rama principal");
        row(&mut html, "Its title / Su título", &text(p.pull_title(), ""));
    }
    if p.look.older_missing {
        row(&mut html, "Note / Nota", "older commits are not in the list / faltan commits anteriores en la lista");
    }
    let list = |lines: Vec<String>, total: usize| {
        let hidden = total.saturating_sub(lines.len());
        let more = if hidden > 0 { format!("<p><b>+{hidden}</b></p>") } else { String::new() };
        format!("<ol>{}</ol>{more}", lines.concat())
    };
    let commits = p.look.commits.iter().map(|c| {
        let id: String = c.id.as_str().chars().take(12).collect();
        format!("<li>{}<br><span class=\"small\">{id} {}</span></li>", text(&c.subject, ""), text(&c.author, ""))
    });
    row(&mut html, "Commits / Commits", &list(commits.collect(), p.look.commits_total));
    let files = p.look.files.iter().map(|f| format!("<li><code>{} {}</code></li>", f.change, text(&f.path, "")));
    row(&mut html, "Files / Ficheros", &list(files.collect(), p.look.files_total));
    row(
        &mut html,
        "Pack / Pack",
        &format!("{} bytes <span class=\"small\">sha256 {}</span>", p.pack_bytes, text(&p.pack_sha256, "")),
    );
    row(&mut html, "Reason / Motivo", &text(&p.reason, ""));
    row(&mut html, "Rule / Regla", &text(&p.rule, ""));
    row(&mut html, "Expires / Caduca", &utc(p.expires_at));
    html.push_str("</dl>\n</body>\n</html>\n");
    html
}

fn what(what: &What) -> String {
    let b = |value: &str| format!("<b>{}</b>", text(value, ""));
    match what {
        What::Requester { name } => format!("{0}: has rules / tiene reglas", b(name)),
        What::RunAs { requester, user } => {
            format!("{}: ask to run anything as / pedir ejecutar cualquier cosa como {}", b(requester), b(user))
        }
        What::Updates { requester } => {
            format!("{}: ask to update Nedry, and nothing else / pedir actualizar Nedry, y nada más", b(requester))
        }
        What::Waits { requester, user, hours } => {
            let as_user = format!("what it asks as / lo que pide como {}", b(user));
            format!("{}: {as_user} waits / espera {hours} h", b(requester))
        }
        What::Account { requester, account } => {
            format!("{}: used by the account / lo usa la cuenta {}", b(requester), b(account))
        }
        What::Push { requester, repo, branches, approver } => format!(
            "{}: ask to push to / pedir hacer push a {} ({}). {} approves / aprueba",
            b(requester),
            b(branches),
            b(repo),
            b(approver)
        ),
        What::Pulls { requester, repo, approver } => format!(
            "{}: write on the pull requests of / escribir en los pull requests de {}. {} approves / aprueba",
            b(requester),
            b(repo),
            b(approver)
        ),
        What::Read { requester, repo } => {
            format!("{}: read without asking / leer sin preguntar {}", b(requester), b(repo))
        }
        What::Output { requester, user } => {
            let get = "get, through the hub, the output of / recibir, a través del hub, la salida de lo que ejecuta como";
            format!("{}: {get} {}", b(requester), b(user))
        }
        What::Approver { requester, user, approver } => {
            format!("{}: approve what / aprobar lo que {} asks as / pide como {}", b(approver), b(requester), b(user))
        }
    }
}

fn who(who: &Requester) -> String {
    let name = text(&who.name, "");
    match (&who.from, who.uid) {
        (Some(host), _) => {
            format!("{name}, from the host / desde el servidor {} (the hub says so / lo dice el hub)", text(host, ""))
        }
        (None, Some(uid)) => format!("{name} (uid {uid})"),
        (None, None) => name,
    }
}

/// The page of a request, complete: nothing is cut, and nothing links or runs. Everything that the requester sent is
/// untrusted, so each value goes through `text`.
fn page(r: &Request, code: &str) -> String {
    let mut html = start(&r.host);
    row(&mut html, "Host / Host", &text(&r.host, ""));
    row(&mut html, "Code / Código", &text(code, ""));
    row(&mut html, "Requester / Solicitante", &who(&r.requester));
    row(&mut html, "Runs as / Se ejecuta como", &text(&r.run_as, ""));
    let steps: String = r
        .steps
        .iter()
        .map(|s| {
            let argv: Vec<String> = s.argv.iter().map(|a| quoted(a)).collect();
            format!(
                "<li><code>{}</code><br><span class=\"small\">in / en {}</span></li>",
                text(&argv.join(" "), ""),
                text(&s.cwd, "")
            )
        })
        .collect();
    row(&mut html, "Steps / Pasos", &format!("<ol>{steps}</ol>"));
    let files: String = r
        .files
        .iter()
        .map(|f| {
            let bytes = unb64(&f.content).unwrap_or_default();
            let content = String::from_utf8_lossy(&bytes);
            let binary = if std::str::from_utf8(&bytes).is_ok() { "" } else { " <b>not only text / no es solo texto</b>" };
            format!(
                "<p><b>{}</b> <span class=\"small\">sha256 {}</span>{binary}</p>\n<pre>{}</pre>\n",
                text(&f.name, ""),
                text(&f.sha256, ""),
                text(&content, "\n\t")
            )
        })
        .collect();
    row(&mut html, "Files / Ficheros", if files.is_empty() { "none / ninguno" } else { files.as_str() });
    let env: Vec<String> =
        r.env.iter().map(|(k, v)| format!("<code>{}</code>", text(&format!("{k}={}", quoted(v)), ""))).collect();
    row(&mut html, "Environment / Entorno", &if env.is_empty() { "none / ninguno".to_string() } else { env.join("<br>") });
    row(&mut html, "Reason / Motivo", &text(&r.reason, ""));
    row(&mut html, "Flags / Avisos", &flags(&r.flags));
    row(&mut html, "Rule / Regla", &text(&r.rule, ""));
    row(&mut html, "Expires / Caduca", &utc(r.expires_at));
    html.push_str("</dl>\n</body>\n</html>\n");
    html
}

fn row(html: &mut String, label: &str, value: &str) {
    html.push_str(&format!("<dt>{label}</dt>\n<dd>{value}</dd>\n"));
}

fn flags(found: &BTreeSet<String>) -> String {
    if found.is_empty() {
        return "none / ninguno".into();
    }
    found.iter().map(|f| text(f, "")).collect::<Vec<_>>().join(", ")
}

/// An argument as a shell would need it to be typed, so that its limits are clear.
fn quoted(arg: &str) -> String {
    let plain = !arg.is_empty() && arg.chars().all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./{}-".contains(c));
    if plain { arg.to_owned() } else { format!("'{}'", arg.replace('\'', "'\\''")) }
}

/// Markup characters are escaped. Odd characters are shown by their code point, except the `keep` ones.
fn text(value: &str, keep: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if keep.contains(c) => out.push(c),
            c if odd(c) => out.push_str(&format!("<span class=\"odd\">U+{:04X}</span>", u32::from(c))),
            c => out.push(c),
        }
    }
    out
}

/// Control, invisible, bidirectional and blank characters: the set of `ODD` in web/src/ui.js. That file also covers
/// unassigned code points, which need the Unicode tables; they are not covered here.
fn odd(c: char) -> bool {
    c.is_control()
        || matches!(
            u32::from(c),
            0x00A0
                | 0x00AD
                | 0x0600..=0x0605
                | 0x061C
                | 0x06DD
                | 0x070F
                | 0x0890..=0x0891
                | 0x08E2
                | 0x115F..=0x1160
                | 0x1680
                | 0x180E
                | 0x2000..=0x200F
                | 0x2028..=0x202F
                | 0x205F..=0x206F
                | 0x2800
                | 0x3000
                | 0x3164
                | 0xE000..=0xF8FF
                | 0xFE00..=0xFE0F
                | 0xFEFF
                | 0xFFA0
                | 0xFFF9..=0xFFFB
                | 0x110BD
                | 0x110CD
                | 0x13430..=0x1343F
                | 0x1BCA0..=0x1BCA3
                | 0x1D173..=0x1D17A
                | 0xE0000..=0xE007F
                | 0xF0000..=0x10FFFF
        )
}

/// Seconds since 1970 as UTC, with the civil date from the day count (H. Hinnant's algorithm).
/// The arithmetic stays within a few digits for any time that a request can have, and the tests check it.
#[allow(clippy::arithmetic_side_effects)]
fn utc(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX);
    let day_secs = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC", day_secs / 3_600, day_secs % 3_600 / 60, day_secs % 60)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::symlink;

    use nedry_core::{Ask, AskFile, HostFacts, Requester, Step, b64, build};

    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nedry-view-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn pending(ask: Ask) -> PendingRequest {
        let facts = HostFacts {
            host: "host-a".into(),
            requester: Requester::local(1002, "bot".into()),
            run_as: "root".into(),
            rule: "bot-any".into(),
            flags: BTreeSet::new(),
            now: 1_700_000_000,
            seconds: nedry_core::REQUEST_SECONDS,
        };
        build(ask, facts).unwrap()
    }

    fn simple() -> Ask {
        let step = Step { argv: vec!["echo".into(), "hello".into()], cwd: "/".into() };
        Ask { steps: vec![step], ..Ask::default() }
    }

    fn hostile() -> Ask {
        let step = Step {
            argv: vec![
                "/bin/echo".into(),
                "<script>alert(1)</script>".into(),
                "it's \"x\"".into(),
                "a\nb".into(),
                "\u{202e}evil".into(),
                "\u{1b}[2J".into(),
            ],
            cwd: "/tmp/<b>".into(),
        };
        Ask {
            steps: vec![step],
            files: vec![AskFile { name: "f<1>".into(), content: b64("line\n\t\"<x>\"\u{202e}\u{1b}".as_bytes()) }],
            env: BTreeMap::from([("K<".to_string(), "v\"'".to_string())]),
            reason: "<img src=x onerror=alert(1)>\u{200b}".into(),
            run_as: None,
            on: None,
        }
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn hostile_values_never_appear_raw() {
        let p = pending(hostile());
        let html = page(p.request(), "ab<cd>");
        for raw in ["<script", "<img", "/tmp/<b>", "<x>", "<1>", "\"x\"", "it's", "a\nb", "\u{202e}", "\u{1b}", "\u{200b}", "K<"]
        {
            assert!(!html.contains(raw), "{raw:?} is raw in the page");
        }
        for shown in ["&lt;script&gt;", "&quot;x&quot;", "U+202E", "U+001B", "U+000A", "U+200B", "ab&lt;cd&gt;"] {
            assert!(html.contains(shown), "{shown} is missing");
        }
        // The file keeps its line breaks and tabs, and nothing else odd.
        assert!(html.contains("line\n\t&quot;&lt;x&gt;&quot;<span class=\"odd\">U+202E</span>"), "{html}");
    }

    #[test]
    fn the_page_is_complete_and_has_no_script_or_links() {
        let p = pending(simple());
        let html = page(p.request(), "abcd1234");
        for part in ["abcd1234", "bot (uid 1002)", "root", "echo hello", "in / en /", "bot-any", "2023-11-14 22:18:20 UTC"] {
            assert!(html.contains(part), "{part} is missing");
        }
        assert!(html.contains("default-src 'none'; style-src 'unsafe-inline'"));
        assert!(html.contains("color-scheme: light dark") && html.contains("noindex"));
        assert!(!html.contains("<script") && !html.contains("<a ") && !html.contains("<button") && !html.contains("<form"));
        assert!(html.contains("<title>host-a: compare with Nedry / compara con Nedry</title>"));
    }

    #[test]
    fn a_file_that_is_not_text_says_so() {
        let file = |bytes: &[u8]| AskFile { name: "f".into(), content: b64(bytes) };
        let of = |bytes: &[u8]| page(pending(Ask { files: vec![file(bytes)], ..simple() }).request(), "x");
        assert!(of(b"a\xff\0").contains("not only text") && of(b"a\xff\0").contains("U+0000"));
        assert!(!of("ñ\n".as_bytes()).contains("not only text"));
        assert!(text("\u{10fffd}\u{f0000}\u{8e2}", "").matches("odd").count() == 3);
    }

    #[test]
    fn utc_dates() {
        assert_eq!(utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc(1_700_000_000), "2023-11-14 22:13:20 UTC");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00:00 UTC");
    }

    #[test]
    fn the_page_is_0644_and_goes_away_on_drop() {
        let dir = temp("drop");
        let view = View::open(dir.to_str()).unwrap();
        assert_eq!(mode(&dir), 0o711);
        let p = pending(simple());
        let file = dir.join(format!("{}.html", p.request().id));
        let shown = view.show(&p, "abcd1234");
        assert_eq!(mode(&file), 0o644);
        assert!(std::fs::read_to_string(&file).unwrap().contains("abcd1234"));
        assert!(!dir.join(format!("{}.html.new", p.request().id)).exists());
        drop(shown);
        assert!(!file.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn leftovers_are_removed_and_other_things_stay() {
        let dir = temp("leftovers");
        std::fs::create_dir_all(dir.join("sub.html")).unwrap();
        for name in ["old.html", "old.html.new", "other.txt"] {
            std::fs::write(dir.join(name), "x").unwrap();
        }
        View::open(dir.to_str()).unwrap();
        assert!(!dir.join("old.html").exists() && !dir.join("old.html.new").exists());
        assert!(dir.join("other.txt").exists() && dir.join("sub.html").is_dir());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn links_and_open_folders_are_refused() {
        let dir = temp("refused");
        let target = temp("refused-target");
        std::fs::create_dir_all(&target).unwrap();
        let link = temp("refused-link");
        symlink(&target, &link).unwrap();
        assert!(View::open(link.to_str()).is_err());
        assert!(target.is_dir(), "the target of a link is not touched");

        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, Permissions::from_mode(0o777)).unwrap();
        assert!(View::open(dir.to_str()).is_err());
        std::fs::set_permissions(&dir, Permissions::from_mode(0o770)).unwrap();
        assert!(View::open(dir.to_str()).is_err());
        for path in [&dir, &target, &link] {
            let _ = std::fs::remove_file(path);
            let _ = std::fs::remove_dir_all(path);
        }
    }

    #[test]
    fn without_a_folder_nothing_is_written() {
        let view = View::open(None).unwrap();
        let p = pending(hostile());
        let shown = view.show(&p, "abcd1234");
        assert!(view.dir.is_none() && shown.0.is_none());
    }
}
