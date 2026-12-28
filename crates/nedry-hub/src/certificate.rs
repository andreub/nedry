//! The certificate in use, renewed without a restart, which would cut every connection.

use std::io::{ErrorKind, Result};
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::tailscale;

#[derive(Debug, Deserialize)]
#[serde(tag = "provider", rename_all = "lowercase", deny_unknown_fields)]
pub enum Source {
    /// Two PEM files that something else renews.
    Files { certificate: String, private_key: String },
    /// Asks the local Tailscale daemon for the certificate of its node. That daemon must allow it to the user of the hub
    /// (`TS_PERMIT_CERT_UID`). The key is never written to a file by the hub.
    Tailscale { socket: String },
}

type Pem = (Vec<u8>, Vec<u8>);

impl Source {
    async fn read(&self) -> Result<Pem> {
        match self {
            Source::Files { certificate, private_key } => Ok((std::fs::read(certificate)?, std::fs::read(private_key)?)),
            // Each reader takes from the text only what it needs.
            Source::Tailscale { socket } => tailscale::certificate(socket).await.map(|pair| (pair.clone(), pair)),
        }
    }
}

pub struct Certificate {
    source: Source,
    pem: Pem,
    pub acceptor: watch::Sender<TlsAcceptor>,
}

fn acceptor(pem: &Pem) -> Result<TlsAcceptor> {
    Ok(TlsAcceptor::from(nedry_http::server_config(&pem.0, &pem.1)?))
}

impl Certificate {
    /// Files must be there. A Tailscale node may still be joining, so the hub waits for it.
    pub async fn load(source: Source) -> Result<Self> {
        let mut told = String::new();
        let mut wait = Duration::from_secs(30);
        loop {
            let error = match source.read().await.and_then(|pem| Ok((acceptor(&pem)?, pem))) {
                Ok((acceptor, pem)) => return Ok(Certificate { source, pem, acceptor: watch::Sender::new(acceptor) }),
                Err(e) if matches!(source, Source::Files { .. }) => return Err(e),
                Err(e) => e,
            };
            let text = error.to_string();
            if text != told {
                eprintln!("nedry-hub: waiting for a certificate: {text}");
                told = text;
            }
            // Looking whether the node has joined costs nothing. The certificate authority limits failed attempts.
            if matches!(error.kind(), ErrorKind::NotConnected | ErrorKind::NotFound | ErrorKind::ConnectionRefused) {
                tokio::time::sleep(Duration::from_secs(1)).await;
            } else {
                tokio::time::sleep(wait).await;
                wait = wait.saturating_mul(2).min(Duration::from_secs(3600));
            }
        }
    }

    /// Two files are replaced one after the other: until they match, the old pair stays.
    async fn refresh(&mut self) -> Result<bool> {
        let pem = self.source.read().await?;
        if pem == self.pem {
            return Ok(false);
        }
        self.acceptor.send_replace(acceptor(&pem)?);
        self.pem = pem;
        Ok(true)
    }

    pub async fn keep_fresh(mut self, every: Duration) {
        loop {
            tokio::time::sleep(every).await;
            match self.refresh().await {
                Ok(false) => {}
                Ok(true) => eprintln!("nedry-hub: new certificate in use"),
                Err(e) => eprintln!("nedry-hub: cannot renew the certificate, the old one stays: {e}"),
            }
        }
    }
}
