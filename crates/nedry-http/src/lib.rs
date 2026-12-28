//! TLS that only speaks X25519MLKEM768, and the small HTTP client that hosts use to talk to the hub.

use std::io::{BufRead, BufReader, Error, ErrorKind, Read, Result, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, StreamOwned};

const MAX_HEAD_LINES: usize = 100;
const MAX_LINE: usize = 64 * 1024;

/// The only group is X25519MLKEM768, so a peer without it cannot connect.
fn provider() -> Arc<CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(p)
}

fn bad(e: impl std::fmt::Display) -> Error {
    Error::new(ErrorKind::InvalidData, e.to_string())
}

pub type ClientTls = ClientConfig;

pub fn client_config(ca_pem: &[u8]) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(cert.map_err(bad)?).map_err(bad)?;
    }
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(bad)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

pub fn server_config(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<ServerConfig>> {
    let certs = CertificateDer::pem_slice_iter(cert_pem).collect::<std::result::Result<Vec<_>, _>>().map_err(bad)?;
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(bad)?;
    let config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(bad)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(bad)?;
    Ok(Arc::new(config))
}

#[derive(Clone)]
pub struct Client {
    pub tls: Arc<ClientConfig>,
    /// Name in the certificate, and address to connect to (`host:port`).
    pub name: String,
    pub address: String,
    pub token: Option<String>,
}

pub struct Connection {
    io: BufReader<StreamOwned<ClientConnection, TcpStream>>,
}

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Client {
    pub fn connect(&self, read_timeout: Duration) -> Result<Connection> {
        // A name may have several addresses, and not all of them reachable from here (IPv6, for example).
        let mut last = bad("the name has no address");
        let mut tcp = None;
        for address in self.address.to_socket_addrs()? {
            match TcpStream::connect_timeout(&address, Duration::from_secs(5)) {
                Ok(open) => {
                    tcp = Some(open);
                    break;
                }
                Err(e) => last = e,
            }
        }
        let tcp = tcp.ok_or(last)?;
        tcp.set_nodelay(true)?;
        tcp.set_read_timeout(Some(read_timeout))?;
        tcp.set_write_timeout(Some(Duration::from_secs(10)))?;
        let name = ServerName::try_from(self.name.clone()).map_err(bad)?;
        let tls = ClientConnection::new(self.tls.clone(), name).map_err(bad)?;
        Ok(Connection { io: BufReader::new(StreamOwned::new(tls, tcp)) })
    }

    fn head(&self, method: &str, path: &str, version: &str, extra: &str, length: usize) -> String {
        let auth = self.token.as_ref().map_or(String::new(), |t| format!("Authorization: Bearer {t}\r\n"));
        format!(
            "{method} {path} HTTP/{version}\r\nHost: {}\r\n{auth}Content-Type: application/json\r\n{extra}Content-Length: {length}\r\n\r\n",
            self.name
        )
    }

    /// One request on an open connection, which stays open for the next one.
    pub fn send(&self, conn: &mut Connection, method: &str, path: &str, body: &[u8], max: usize) -> Result<Response> {
        self.send_with(conn, method, path, None, body, max)
    }

    /// Like `send`, with one more header.
    pub fn send_with(
        &self,
        conn: &mut Connection,
        method: &str,
        path: &str,
        extra: Option<(&str, &str)>,
        body: &[u8],
        max: usize,
    ) -> Result<Response> {
        let extra = match extra {
            Some((_, value)) if value.contains(['\r', '\n']) => return Err(bad("header not allowed")),
            Some((name, value)) => format!("{name}: {value}\r\n"),
            None => String::new(),
        };
        let mut message = self.head(method, path, "1.1", &extra, body.len()).into_bytes();
        message.extend_from_slice(body);
        conn.io.get_mut().write_all(&message)?;
        conn.io.get_mut().flush()?;
        let (status, length) = conn.read_head()?;
        // 204 never has a body, so servers leave the length out.
        let length = if status == 204 { 0 } else { length.ok_or_else(|| bad("answer without a length"))? };
        if length > max {
            return Err(bad("answer too long"));
        }
        let mut body = vec![0; length];
        conn.io.read_exact(&mut body)?;
        Ok(Response { status, body })
    }

    /// Uses the connection in `slot` if there is one, and leaves it open for the next time. An idle connection may have
    /// been closed by the other side: in that case, one more try with a new one.
    #[allow(clippy::too_many_arguments)]
    pub fn send_reusing(
        &self,
        slot: &mut Option<Connection>,
        timeout: Duration,
        method: &str,
        path: &str,
        extra: Option<(&str, &str)>,
        body: &[u8],
        max: usize,
    ) -> Result<Response> {
        if let Some(mut conn) = slot.take()
            && let Ok(answer) = self.send_with(&mut conn, method, path, extra, body, max)
        {
            *slot = Some(conn);
            return Ok(answer);
        }
        let mut conn = self.connect(timeout)?;
        let answer = self.send_with(&mut conn, method, path, extra, body, max)?;
        *slot = Some(conn);
        Ok(answer)
    }

    /// Opens a stream that never ends. HTTP/1.0 makes the server send plain lines instead of chunks.
    pub fn open_stream(&self, mut conn: Connection, path: &str) -> Result<Connection> {
        let head = self.head("GET", path, "1.0", "", 0);
        conn.io.get_mut().write_all(head.as_bytes())?;
        conn.io.get_mut().flush()?;
        match conn.read_head()? {
            (200, _) => Ok(conn),
            (status, _) => Err(bad(format!("the hub answered {status}"))),
        }
    }
}

impl Connection {
    /// Next line, without its end. Fails on a closed connection, a silence longer than the timeout, or a long line.
    pub fn read_line(&mut self) -> Result<String> {
        read_line(&mut self.io, MAX_LINE)
    }

    fn read_head(&mut self) -> Result<(u16, Option<usize>)> {
        let first = self.read_line()?;
        let status = first.split(' ').nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| bad("not HTTP"))?;
        let mut length = None;
        for _ in 0..MAX_HEAD_LINES {
            let line = self.read_line()?;
            if line.is_empty() {
                return Ok((status, length));
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = Some(value.trim().parse().map_err(bad)?);
            }
        }
        Err(bad("too many headers"))
    }
}

/// Reads one line of at most `max` bytes.
pub fn read_line(io: &mut impl BufRead, max: usize) -> Result<String> {
    let mut line = Vec::new();
    let limit = u64::try_from(max).unwrap_or(u64::MAX);
    io.take(limit).read_until(b'\n', &mut line)?;
    if line.pop() != Some(b'\n') {
        return Err(Error::new(ErrorKind::UnexpectedEof, "closed, or line too long"));
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map_err(bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_limited() {
        assert_eq!(read_line(&mut &b"abc\r\nrest"[..], 100).unwrap(), "abc");
        assert!(read_line(&mut &b"abc"[..], 100).is_err());
        assert!(read_line(&mut &b"abcdef\n"[..], 3).is_err());
    }
}
