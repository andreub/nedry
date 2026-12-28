//! Who is behind a connection. It decides who may see the list, never what may run.

use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::connect_info::Connected;
use axum::serve::IncomingStream;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::Tls;

const MAX_ANSWER: u64 = 1024 * 1024;

/// Another provider (for example OIDC) would be one more line here.
#[derive(Debug, Default, Deserialize)]
#[serde(tag = "provider", rename_all = "lowercase")]
pub enum Provider {
    #[default]
    None,
    /// Asks the local Tailscale daemon. The device is known by its stable node id.
    Tailscale { socket: String },
}

#[derive(Debug, Clone, Serialize)]
pub struct Device {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Copy)]
pub struct Peer(pub SocketAddr);

impl Connected<IncomingStream<'_, Tls>> for Peer {
    fn connect_info(stream: IncomingStream<'_, Tls>) -> Self {
        Peer(*stream.remote_addr())
    }
}

impl Provider {
    /// `None` also when the provider fails: without an answer there is no access.
    pub async fn identify(&self, peer: Peer) -> Option<Device> {
        match self {
            Provider::None => None,
            Provider::Tailscale { socket } => tokio::time::timeout(Duration::from_secs(2), whois(socket, peer.0)).await.ok()?,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Whois {
    node: Node,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Node {
    #[serde(rename = "StableID")]
    stable_id: String,
    #[serde(default)]
    computed_name: String,
}

async fn whois(socket: &str, address: SocketAddr) -> Option<Device> {
    let mut stream = UnixStream::connect(socket).await.ok()?;
    let address = address.to_string().replace('[', "%5B").replace(']', "%5D").replace(':', "%3A");
    // HTTP/1.0, so the answer ends when the connection closes.
    let ask = format!("GET /localapi/v0/whois?addr={address} HTTP/1.0\r\nHost: local-tailscaled.sock\r\n\r\n");
    stream.write_all(ask.as_bytes()).await.ok()?;
    let mut answer = Vec::new();
    stream.take(MAX_ANSWER).read_to_end(&mut answer).await.ok()?;
    let answer = String::from_utf8(answer).ok()?;
    let (head, body) = answer.split_once("\r\n\r\n")?;
    if head.split(' ').nth(1) != Some("200") {
        return None;
    }
    let node = serde_json::from_str::<Whois>(body).ok()?.node;
    (!node.stable_id.is_empty()).then_some(Device { id: node.stable_id, name: node.computed_name })
}
