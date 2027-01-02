//! TLS that only speaks X25519MLKEM768, and the small HTTP client that hosts use to talk to the hub.

use std::io::{BufRead, BufReader, Error, ErrorKind, Read, Result, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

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
    client_with(ca_pem, provider())
}

/// Only for the API of GitHub, which has no post-quantum key exchange. It is offered first, for the day that it has.
pub fn github_config(ca_pem: &[u8]) -> Result<Arc<ClientConfig>> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1];
    client_with(ca_pem, Arc::new(p))
}

fn client_with(ca_pem: &[u8], provider: Arc<CryptoProvider>) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(cert.map_err(bad)?).map_err(bad)?;
    }
    let config = ClientConfig::builder_with_provider(provider)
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
    /// One more header for every request.
    pub says: Option<(&'static str, String)>,
}

/// Name, address and path of an `https://` URL. Anything unusual is refused.
pub fn parse_url(url: &str) -> std::result::Result<(String, String, String), &'static str> {
    let rest = url.strip_prefix("https://").ok_or("the address must start with https://")?;
    let (host, path) = rest.split_once('/').map_or((rest, "/".to_owned()), |(h, p)| (h, format!("/{p}")));
    let (name, port) = host.rsplit_once(':').unwrap_or((host, "443"));
    let name_ok = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || ".-".contains(c));
    if !name_ok || port.parse::<u16>().is_err() || !path.chars().all(|c| c.is_ascii_graphic()) {
        return Err("the address is not valid");
    }
    Ok((name.to_ascii_lowercase(), format!("{name}:{port}"), path))
}

pub struct Connection {
    io: BufReader<StreamOwned<ClientConnection, Timed>>,
}

/// The timeout of a socket is for each read, so an answer that comes a byte at a time never ends. With `end`, it does.
struct Timed {
    tcp: TcpStream,
    /// Of each read.
    silence: Duration,
    end: Option<Instant>,
}

impl Timed {
    fn left(&self) -> Result<Option<Duration>> {
        let Some(end) = self.end else { return Ok(None) };
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() { Err(Error::new(ErrorKind::TimedOut, "it takes too long")) } else { Ok(Some(left)) }
    }
}
impl Read for Timed {
    fn read(&mut self, to: &mut [u8]) -> Result<usize> {
        if let Some(left) = self.left()? {
            self.tcp.set_read_timeout(Some(left.min(self.silence)))?;
        }
        self.tcp.read(to)
    }
}
impl Write for Timed {
    fn write(&mut self, from: &[u8]) -> Result<usize> {
        self.left()?;
        self.tcp.write(from)
    }
    fn flush(&mut self) -> Result<()> {
        self.tcp.flush()
    }
}

/// The start of an answer.
pub struct Head {
    pub status: u16,
    length: Option<usize>,
    headers: Vec<(String, String)>,
}

impl Head {
    /// `name` in lowercase.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, value)| value.as_str())
    }
}

pub struct Response {
    pub status: u16,
    pub head: Head,
    pub body: Vec<u8>,
    /// False if the body has no known length. It is not read, and the connection cannot be used again.
    pub complete: bool,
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
        let tcp = Timed { tcp, silence: read_timeout, end: None };
        Ok(Connection { io: BufReader::new(StreamOwned::new(tls, tcp)) })
    }

    fn head(&self, method: &str, path: &str, version: &str, extra: &str, length: usize) -> String {
        let auth = self.token.as_ref().map_or(String::new(), |t| format!("Authorization: Bearer {t}\r\n"));
        let says = self.says.as_ref().map_or(String::new(), |(name, value)| format!("{name}: {value}\r\n"));
        format!(
            "{method} {path} HTTP/{version}\r\nHost: {}\r\n{auth}{says}Content-Type: application/json\r\n{extra}Content-Length: {length}\r\n\r\n",
            self.name
        )
    }

    /// One request on an open connection, which stays open for the next one.
    pub fn send(&self, conn: &mut Connection, method: &str, path: &str, body: &[u8], max: usize) -> Result<Response> {
        self.send_with(conn, method, path, &[], body, max)
    }

    /// Like `send`, with more headers.
    pub fn send_with(
        &self,
        conn: &mut Connection,
        method: &str,
        path: &str,
        extra: &[(&str, &str)],
        body: &[u8],
        max: usize,
    ) -> Result<Response> {
        if extra.iter().any(|(_, value)| value.contains(['\r', '\n'])) {
            return Err(bad("header not allowed"));
        }
        let extra: String = extra.iter().map(|(name, value)| format!("{name}: {value}\r\n")).collect();
        let mut message = self.head(method, path, "1.1", &extra, body.len()).into_bytes();
        message.extend_from_slice(body);
        conn.io.get_mut().write_all(&message)?;
        conn.io.get_mut().flush()?;
        Self::answer(conn, max)
    }

    /// Posts `start` and then `size` bytes of `rest`, which is never whole in memory.
    pub fn send_long(
        &self,
        conn: &mut Connection,
        path: &str,
        start: &[u8],
        (rest, size): (impl Read, u64),
        max: usize,
    ) -> Result<Response> {
        let length = usize::try_from(size).ok().and_then(|s| s.checked_add(start.len())).ok_or_else(|| bad("too long"))?;
        let to = conn.io.get_mut();
        to.write_all(self.head("POST", path, "1.1", "", length).as_bytes())?;
        to.write_all(start)?;
        // The other side may say no before it has everything, and its answer says more than this error.
        let sent = std::io::copy(&mut rest.take(size), to).and_then(|n| to.flush().map(|()| n));
        match (Self::answer(conn, max), sent) {
            (Ok(answer), _) => Ok(answer),
            (Err(_), Err(e)) => Err(e),
            (Err(e), Ok(_)) => Err(e),
        }
    }

    fn answer(conn: &mut Connection, max: usize) -> Result<Response> {
        let head = conn.read_head()?;
        let status = head.status;
        if head.header("transfer-encoding").is_some_and(|t| t.eq_ignore_ascii_case("chunked")) {
            let body = read_chunks(&mut conn.io, max)?;
            return Ok(Response { status, head, body, complete: true });
        }
        // 204 never has a body, so servers leave the length out.
        let Some(length) = (if status == 204 { Some(0) } else { head.length }) else {
            // Only the status is of use, and the connection is not.
            return Ok(Response { status, head, body: Vec::new(), complete: false });
        };
        if length > max {
            return Err(bad("answer too long"));
        }
        let mut body = vec![0; length];
        conn.io.read_exact(&mut body)?;
        Ok(Response { status, head, body, complete: true })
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
        extra: &[(&str, &str)],
        body: &[u8],
        max: usize,
    ) -> Result<Response> {
        if let Some(mut conn) = slot.take()
            && let Ok(answer) = self.send_with(&mut conn, method, path, extra, body, max)
        {
            *slot = answer.complete.then_some(conn);
            return Ok(answer);
        }
        let mut conn = self.connect(timeout)?;
        let answer = self.send_with(&mut conn, method, path, extra, body, max)?;
        *slot = answer.complete.then_some(conn);
        Ok(answer)
    }

    /// Opens a stream that never ends. It is only one if the status is 200. HTTP/1.0 makes the server send plain lines instead of chunks.
    pub fn open_stream(&self, mut conn: Connection, path: &str) -> Result<(Head, Connection)> {
        let head = self.head("GET", path, "1.0", "", 0);
        conn.io.get_mut().write_all(head.as_bytes())?;
        conn.io.get_mut().flush()?;
        Ok((conn.read_head()?, conn))
    }
}

impl Connection {
    /// Nothing is read or sent after this moment.
    pub fn ends(&mut self, at: Instant) {
        self.io.get_mut().sock.end = Some(at);
    }

    /// Next line, without its end. Fails on a closed connection, a silence longer than the timeout, or a long line.
    pub fn read_line(&mut self) -> Result<String> {
        read_line(&mut self.io, MAX_LINE)
    }

    fn read_head(&mut self) -> Result<Head> {
        let first = self.read_line()?;
        let status = first.split(' ').nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| bad("not HTTP"))?;
        let mut head = Head { status, length: None, headers: Vec::new() };
        for _ in 0..MAX_HEAD_LINES {
            let line = self.read_line()?;
            if line.is_empty() {
                return Ok(head);
            }
            if let Some((name, value)) = line.split_once(':') {
                let (name, value) = (name.to_ascii_lowercase(), value.trim());
                if name == "content-length" {
                    head.length = Some(value.parse().map_err(bad)?);
                }
                head.headers.push((name, value.to_owned()));
            }
        }
        Err(bad("too many headers"))
    }
}

/// A body in pieces, each one after its length in hexadecimal.
fn read_chunks(io: &mut impl BufRead, max: usize) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = read_line(io, 1024)?;
        let length = line.split(';').next().unwrap_or_default().trim();
        let length = usize::from_str_radix(length, 16).map_err(bad)?;
        if length > max.saturating_sub(body.len()) {
            return Err(bad("answer too long"));
        }
        if length == 0 {
            for _ in 0..MAX_HEAD_LINES {
                if read_line(io, MAX_LINE)?.is_empty() {
                    return Ok(body);
                }
            }
            return Err(bad("too many headers"));
        }
        let mut piece = vec![0; length];
        io.read_exact(&mut piece)?;
        body.append(&mut piece);
        if !read_line(io, 2)?.is_empty() {
            return Err(bad("not HTTP"));
        }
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
    fn urls() {
        let ok = |n: &str, a: &str, p: &str| Ok((n.into(), a.into(), p.into()));
        assert_eq!(parse_url("https://a.example/x?y=1"), ok("a.example", "a.example:443", "/x?y=1"));
        assert_eq!(parse_url("https://A.example:8443"), ok("a.example", "A.example:8443", "/"));
        for bad in ["http://a", "https://", "https://a@b/", "https://a b/", "https://a:x/", "https://a/\r\nX: y", "https://a?b/"]
        {
            assert!(parse_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_body_in_pieces_is_whole_or_an_error() {
        let read = |text: &str, max| read_chunks(&mut text.as_bytes(), max).map(|b| String::from_utf8(b).unwrap());
        assert_eq!(read("3\r\nabc\r\nA;x=1\r\n0123456789\r\n0\r\n\r\n", 13).unwrap(), "abc0123456789");
        assert_eq!(read("0\r\nX: y\r\n\r\n", 0).unwrap(), "");
        for bad in
            ["3\r\nabc\r\n", "3\r\nabcd\r\n0\r\n\r\n", "e\r\n", "-1\r\n", "\r\n", "FFFFFFFFFFFFFFFF\r\n", "FFFFFFFFFFFFFFFFF\r\n"]
        {
            assert!(read(bad, 100).is_err(), "{bad:?}");
        }
        assert!(read("3\r\nabc\r\n3\r\nabc\r\n0\r\n\r\n", 5).is_err());
    }

    #[test]
    fn lines_are_limited() {
        assert_eq!(read_line(&mut &b"abc\r\nrest"[..], 100).unwrap(), "abc");
        assert!(read_line(&mut &b"abc"[..], 100).is_err());
        assert!(read_line(&mut &b"abcdef\n"[..], 3).is_err());
    }
}
