//! The approval page. Style, script and request travel in one response, and nothing else may load or run.

use axum::http::{HeaderValue, header};
use axum::response::{Html, IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use nedry_core::sha256;
use serde::Serialize;

const PAGE: &str = include_str!("../../../web/dist/page.html");
const STYLE: &str = include_str!("../../../web/dist/style.css");
const SCRIPT: &str = include_str!("../../../web/dist/app.js");
const WORKER: &str = include_str!("../../../web/dist/sw.js");
const MANIFEST: &str = include_str!("../../../web/dist/manifest.webmanifest");
/// The page that gives access to repositories, for whoever puts it on its own address.
pub const ACCESS: &str = include_str!("../../../web/dist/access/index.html");
const ICON_PNG: &[u8] = include_bytes!("../../../web/dist/icon.png");
const ICON: &str = include_str!("../../../web/dist/icon.svg");

pub struct Page {
    before: String,
    after: String,
    policy: String,
    /// The same, for the page that sends a form to GitHub. It comes back to this hub.
    form_policy: String,
    /// Changes when the page does, so that an open one knows that it is old.
    id: String,
}

fn source(code: &str) -> String {
    format!("'sha256-{}'", STANDARD.encode(sha256(&[code.as_bytes()])))
}

impl Page {
    pub fn new() -> Self {
        let (before, after) = PAGE.split_once("{{DATA}}").unwrap_or((PAGE, ""));
        let policy = format!(
            "default-src 'none'; script-src {}; style-src {}; img-src 'self'; connect-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            source(SCRIPT),
            source(STYLE)
        );
        Page {
            before: before.replace("{{STYLE}}", STYLE),
            after: after.replace("{{SCRIPT}}", SCRIPT),
            form_policy: policy.replace("form-action 'none'", "form-action https://github.com 'self'"),
            policy,
            id: nedry_core::b64(&sha256(&[PAGE.as_bytes(), SCRIPT.as_bytes(), STYLE.as_bytes()])),
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// `None` shows that the request does not exist.
    pub fn render(&self, view: Option<&impl Serialize>) -> Response {
        self.with(view, &self.policy)
    }

    pub fn render_form(&self, view: &impl Serialize) -> Response {
        self.with(Some(view), &self.form_policy)
    }

    fn with(&self, view: Option<&impl Serialize>, policy: &str) -> Response {
        let data = view.and_then(|v| serde_json::to_string(v).ok()).unwrap_or_else(|| "{}".into());
        // The values are base64url and fixed words, but nothing should be able to close the script element.
        let data = data.replace('<', "\\u003c");
        let mut response = Html(format!("{}{data}{}", self.before, self.after)).into_response();
        if let Ok(value) = HeaderValue::from_str(policy) {
            response.headers_mut().insert(header::CONTENT_SECURITY_POLICY, value);
        }
        response
    }
}

pub async fn icon() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/svg+xml")], ICON)
}

pub async fn icon_png() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/png")], ICON_PNG)
}

pub async fn worker() -> impl IntoResponse {
    let policy = "default-src 'none'; connect-src 'self'";
    ([(header::CONTENT_TYPE, "text/javascript"), (header::CONTENT_SECURITY_POLICY, policy)], WORKER)
}

pub async fn manifest() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/manifest+json")], MANIFEST)
}

/// Headers for every response.
pub async fn secure(mut response: Response) -> Response {
    let headers = response.headers_mut();
    for (name, value) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, "no-store"),
        (header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers.entry(header::CONTENT_SECURITY_POLICY).or_insert(HeaderValue::from_static("default-src 'none'"));
    response
}
