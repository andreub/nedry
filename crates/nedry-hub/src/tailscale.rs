//! The local API of the Tailscale daemon, by its unix socket. Only reads.

use std::io::{Error, ErrorKind, Result};
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const MAX_ANSWER: u64 = 1024 * 1024;

pub async fn get(socket: &str, path: &str, limit: Duration) -> Result<String> {
    let ask = async {
        let mut stream = UnixStream::connect(socket).await?;
        // HTTP/1.0, so the answer ends when the connection closes.
        let ask = format!("GET /localapi/v0/{path} HTTP/1.0\r\nHost: local-tailscaled.sock\r\n\r\n");
        stream.write_all(ask.as_bytes()).await?;
        let mut answer = Vec::new();
        stream.take(MAX_ANSWER).read_to_end(&mut answer).await?;
        let answer = String::from_utf8(answer).map_err(|_| Error::other("the answer is not text"))?;
        let (head, body) = answer.split_once("\r\n\r\n").ok_or(ErrorKind::UnexpectedEof)?;
        match head.split(' ').nth(1) {
            Some("200") => Ok(body.to_owned()),
            _ => Err(Error::other(format!("Tailscale: {}", body.trim()))),
        }
    };
    tokio::time::timeout(limit, ask).await.map_err(|_| Error::from(ErrorKind::TimedOut))?
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Status {
    /// Names that this node may have a certificate for. Empty until the node has joined.
    #[serde(default)]
    cert_domains: Option<Vec<String>>,
}

/// The certificate of this node with its key, in one PEM text. Tailscale keeps it and renews it when it is asked for it in time.
/// The first one takes up to a minute.
pub async fn certificate(socket: &str) -> Result<Vec<u8>> {
    let status = get(socket, "status?peers=false", Duration::from_secs(5)).await?;
    let status: Status = serde_json::from_str(&status).map_err(Error::other)?;
    let name = status.cert_domains.unwrap_or_default().into_iter().next();
    let name =
        name.ok_or_else(|| Error::new(ErrorKind::NotConnected, "the Tailscale node has not joined yet, or has no HTTPS names"))?;
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || ".-".contains(c)) {
        return Err(Error::other("the name of the node is not valid"));
    }
    Ok(get(socket, &format!("cert/{name}?type=pair"), Duration::from_secs(180)).await?.into_bytes())
}
