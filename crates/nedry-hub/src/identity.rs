//! Who is behind a connection. It decides who may see the list, never what may run.

use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::connect_info::Connected;
use axum::serve::IncomingStream;
use serde::{Deserialize, Serialize};

use crate::{Tls, tailscale};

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
            Provider::Tailscale { socket } => whois(socket, peer.0).await,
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
    let address = address.to_string().replace('[', "%5B").replace(']', "%5D").replace(':', "%3A");
    let answer = tailscale::get(socket, &format!("whois?addr={address}"), Duration::from_secs(2)).await.ok()?;
    let node = serde_json::from_str::<Whois>(&answer).ok()?.node;
    (!node.stable_id.is_empty()).then_some(Device { id: node.stable_id, name: node.computed_name })
}
