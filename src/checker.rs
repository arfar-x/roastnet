//! Public IP check. Every request is bound to the VPN interface and never falls back.
use crate::config::Config;
use crate::netinfo;
use socket2::{Domain, Socket, Type};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Packets of the check socket carry this firewall mark. The nftables rules match it.
/// It must differ from the fwmark of the VPN software (WireGuard's default is 51820).
pub const CHECK_MARK: u32 = 0x726f_6173;
const MAX_RESPONSE: usize = 4096;

#[derive(Debug, Clone, PartialEq)]
pub enum CheckError {
    /// The VPN interface is missing or down. No socket was opened.
    TunnelUnavailable(String),
    Socket(String),
    Connect(String),
    Tls(String),
    Http(String),
    Timeout,
    Invalid(String),
}

impl std::fmt::Display for CheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CheckError::TunnelUnavailable(s) => write!(f, "VPN tunnel unavailable: {s}"),
            CheckError::Socket(s) => write!(f, "socket setup failed: {s}"),
            CheckError::Connect(s) => write!(f, "connect failed: {s}"),
            CheckError::Tls(s) => write!(f, "TLS error: {s}"),
            CheckError::Http(s) => write!(f, "HTTP error: {s}"),
            CheckError::Timeout => write!(f, "timeout"),
            CheckError::Invalid(s) => write!(f, "invalid response: {s}"),
        }
    }
}

pub struct Checker {
    host: String,
    addr: SocketAddr,
    path: String,
    iface: String,
    timeout: Duration,
    tls: Arc<rustls::ClientConfig>,
}

impl Checker {
    pub fn new(cfg: &Config) -> Result<Checker, String> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(p) = &cfg.ip_check.ca_file {
            let f = std::fs::File::open(p).map_err(|e| format!("cannot open ca_file {}: {e}", p.display()))?;
            let mut n = 0;
            for c in rustls_pemfile::certs(&mut std::io::BufReader::new(f)) {
                let c = c.map_err(|e| format!("bad certificate in ca_file: {e}"))?;
                roots.add(c).map_err(|e| format!("bad certificate in ca_file: {e}"))?;
                n += 1;
            }
            if n == 0 {
                return Err(format!("ca_file {} has no certificate", p.display()));
            }
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Checker {
            host: cfg.ip_check.host.clone(),
            addr: SocketAddr::new(cfg.ip_check.address, cfg.ip_check.port),
            path: cfg.ip_check.path.clone(),
            iface: cfg.vpn.interface.clone(),
            timeout: Duration::from_secs(cfg.ip_check.timeout_seconds),
            tls: Arc::new(tls),
        })
    }

    pub fn check(&self) -> Result<IpAddr, CheckError> {
        let st = netinfo::iface_state(&self.iface);
        if !st.exists {
            return Err(CheckError::TunnelUnavailable(format!("interface {} does not exist", self.iface)));
        }
        if !st.up {
            return Err(CheckError::TunnelUnavailable(format!("interface {} is down", self.iface)));
        }
        let deadline = Instant::now() + self.timeout;
        let sock = Socket::new(Domain::for_address(self.addr), Type::STREAM, None)
            .map_err(|e| CheckError::Socket(e.to_string()))?;
        // Both calls must succeed. There is no fallback to another interface.
        sock.bind_device(Some(self.iface.as_bytes()))
            .map_err(|e| CheckError::Socket(format!("SO_BINDTODEVICE {}: {e}", self.iface)))?;
        sock.set_mark(CHECK_MARK).map_err(|e| CheckError::Socket(format!("SO_MARK: {e}")))?;
        sock.connect_timeout(&self.addr.into(), self.timeout).map_err(|e| match e.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => CheckError::Timeout,
            _ => CheckError::Connect(e.to_string()),
        })?;
        let tcp: TcpStream = sock.into();
        let name = rustls::pki_types::ServerName::try_from(self.host.clone())
            .map_err(|e| CheckError::Tls(format!("bad server name: {e}")))?;
        let conn = rustls::ClientConnection::new(self.tls.clone(), name).map_err(|e| CheckError::Tls(e.to_string()))?;
        let mut stream = rustls::StreamOwned::new(conn, tcp);

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: roastnet\r\nAccept: text/plain\r\nConnection: close\r\n\r\n",
            self.path, self.host
        );
        set_deadline(&stream.sock, deadline)?;
        stream.write_all(req.as_bytes()).map_err(map_io)?;
        let mut data = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            set_deadline(&stream.sock, deadline)?;
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    data.extend_from_slice(&buf[..n]);
                    if data.len() > MAX_RESPONSE {
                        return Err(CheckError::Invalid("response too large".into()));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !data.is_empty() => break,
                Err(e) => return Err(map_io(e)),
            }
        }
        parse_response(&data)
    }
}

fn set_deadline(tcp: &TcpStream, deadline: Instant) -> Result<(), CheckError> {
    let rem = deadline.checked_duration_since(Instant::now()).ok_or(CheckError::Timeout)?;
    let rem = rem.max(Duration::from_millis(1));
    tcp.set_read_timeout(Some(rem)).map_err(|e| CheckError::Socket(e.to_string()))?;
    tcp.set_write_timeout(Some(rem)).map_err(|e| CheckError::Socket(e.to_string()))?;
    Ok(())
}

fn map_io(e: std::io::Error) -> CheckError {
    match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => CheckError::Timeout,
        std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof => CheckError::Tls(e.to_string()),
        _ => CheckError::Connect(e.to_string()),
    }
}

/// Parses an HTTP/1.x response whose body is a single IP address.
pub fn parse_response(data: &[u8]) -> Result<IpAddr, CheckError> {
    let split = data
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| CheckError::Http("incomplete response".into()))?;
    let head = String::from_utf8_lossy(&data[..split]).to_string();
    let body = &data[split + 4..];
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    let mut it = status.split_whitespace();
    let proto = it.next().unwrap_or("");
    let code = it.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        return Err(CheckError::Http(format!("bad status line {status:?}")));
    }
    if code != "200" {
        return Err(CheckError::Http(format!("status {code}")));
    }
    let chunked = lines.any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    let body = if chunked { dechunk(body)? } else { body.to_vec() };
    let text = String::from_utf8(body).map_err(|_| CheckError::Invalid("body is not text".into()))?;
    let text = text.trim();
    if text.len() > 64 {
        return Err(CheckError::Invalid("body too long".into()));
    }
    let ip: IpAddr = text.parse().map_err(|_| CheckError::Invalid(format!("not an IP address: {:?}", truncate(text))))?;
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(CheckError::Invalid("not a usable address".into()));
    }
    Ok(ip)
}

fn truncate(s: &str) -> String {
    s.chars().take(40).collect()
}

fn dechunk(mut b: &[u8]) -> Result<Vec<u8>, CheckError> {
    let bad = || CheckError::Http("bad chunked body".into());
    let mut out = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n").ok_or_else(bad)?;
        let size_txt = std::str::from_utf8(&b[..eol]).map_err(|_| bad())?;
        let size = usize::from_str_radix(size_txt.split(';').next().unwrap_or("").trim(), 16).map_err(|_| bad())?;
        b = &b[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if b.len() < size {
            return Err(bad());
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size..];
        if !b.starts_with(b"\r\n") {
            return Err(bad());
        }
        b = &b[2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(body: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", body.len(), body).into_bytes()
    }

    #[test]
    fn parses_ipv4_and_ipv6() {
        assert_eq!(parse_response(&resp("203.0.113.5\n")).unwrap(), "203.0.113.5".parse::<IpAddr>().unwrap());
        assert_eq!(parse_response(&resp("2001:db8::7")).unwrap(), "2001:db8::7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn parses_chunked() {
        let r = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n203.0.\r\n5\r\n113.5\r\n0\r\n\r\n";
        assert_eq!(parse_response(r).unwrap(), "203.0.113.5".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn rejects_bad_responses() {
        assert!(matches!(parse_response(&resp("hello")), Err(CheckError::Invalid(_))));
        assert!(matches!(parse_response(&resp("0.0.0.0")), Err(CheckError::Invalid(_))));
        assert!(matches!(parse_response(&resp(&"1".repeat(100))), Err(CheckError::Invalid(_))));
        assert!(matches!(parse_response(b"HTTP/1.1 503 X\r\n\r\n1.2.3.4"), Err(CheckError::Http(_))));
        assert!(matches!(parse_response(b"garbage"), Err(CheckError::Http(_))));
        assert!(matches!(parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"), Err(CheckError::Http(_))));
    }
}
