//! A minimal HTTPS GET over TLS 1.3, for e4mc's broker (`https://broker.e4mc.link/getBestRelay`).
//!
//! The handshake is `tls13.rs`; this adds the TLS 1.3 record layer (RFC 8446 §5) with
//! TLS_AES_128_GCM_SHA256 and an HTTP/1.0 request, so the body is never chunked.

use crate::{quic_crypto as qc, tls13};
use rustls_pki_types::{ServerName, TrustAnchor};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::Arc,
    time::Duration,
};

const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
const ALERT: u8 = 21;
const CHANGE_CIPHER_SPEC: u8 = 20;
const MAX_RECORD: usize = 16384 + 256;

/// One direction's record protection: AES-128-GCM keyed from a traffic secret, with a per-key
/// record counter as the nonce (the same construction as QUIC's packet protection).
struct RecordKey {
    key: qc::PacketKey,
    seq: u64,
}

impl RecordKey {
    fn new(secret: &[u8; 32]) -> Self {
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        qc::expand_label(secret, b"key", &[], &mut key);
        qc::expand_label(secret, b"iv", &[], &mut iv);
        Self { key: qc::PacketKey::new(&key, iv), seq: 0 }
    }

    fn seal(&mut self, typ: u8, data: &[u8]) -> Vec<u8> {
        let mut inner = Vec::with_capacity(data.len() + 1 + qc::TAG_LEN);
        inner.extend_from_slice(data);
        inner.push(typ);
        let len = (inner.len() + qc::TAG_LEN) as u16;
        let header = [APPLICATION_DATA, 3, 3, (len >> 8) as u8, len as u8];
        let tag = self.key.seal(self.seq, &header, &mut inner).expect("AES-GCM seals");
        self.seq += 1;
        let mut record = header.to_vec();
        record.extend_from_slice(&inner);
        record.extend_from_slice(&tag);
        record
    }

    /// Opens a protected record; returns its real content type and content.
    fn open(&mut self, header: &[u8; 5], mut body: Vec<u8>) -> Result<(u8, Vec<u8>), String> {
        let n = self.key.open(self.seq, header, &mut body).ok_or("a TLS record failed to decrypt")?;
        self.seq += 1;
        body.truncate(n);
        // TLSInnerPlaintext: content, type, then zero padding.
        while body.last() == Some(&0) {
            body.pop();
        }
        let typ = body.pop().ok_or("an empty TLS record")?;
        Ok((typ, body))
    }
}

fn write_plain(tcp: &mut TcpStream, typ: u8, data: &[u8]) -> std::io::Result<()> {
    let mut record = vec![typ, 3, 1, (data.len() >> 8) as u8, data.len() as u8];
    record.extend_from_slice(data);
    tcp.write_all(&record)
}

fn read_record(tcp: &mut TcpStream) -> std::io::Result<([u8; 5], Vec<u8>)> {
    let mut header = [0u8; 5];
    tcp.read_exact(&mut header)?;
    let len = (header[3] as usize) << 8 | header[4] as usize;
    if len > MAX_RECORD {
        return Err(std::io::Error::other("oversized TLS record"));
    }
    let mut body = vec![0u8; len];
    tcp.read_exact(&mut body)?;
    Ok((header, body))
}

/// GET `https://{host}{path}`; returns the status code and body.
pub fn get(host: &str, path: &str) -> Result<(u16, Vec<u8>), String> {
    let addr = (host, 443)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {host}: {e}"))?
        .next()
        .ok_or_else(|| format!("{host} has no address"))?;
    get_from(addr, host, path, webpki_roots::TLS_SERVER_ROOTS)
}

/// GET `path` from `host` at `addr`, trusting `roots`.
pub(crate) fn get_from(
    addr: SocketAddr,
    host: &str,
    path: &str,
    roots: &'static [TrustAnchor<'static>],
) -> Result<(u16, Vec<u8>), String> {
    let tls_err = |e: quinn_proto::TransportError| format!("TLS: {}", e.reason);
    let io_err = |e: std::io::Error| format!("cannot reach {host}: {e}");
    let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(io_err)?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_nodelay(true);

    let name = ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
    let config = Arc::new(tls13::ClientConfig { alpn: Vec::new(), roots });
    let mut session = tls13::Session::new_tcp(config, name);
    write_plain(&mut tcp, HANDSHAKE, &session.take_outgoing()).map_err(io_err)?;

    let mut read_key: Option<RecordKey> = None;
    let mut sent_request = false;
    let mut response = Vec::new();
    loop {
        let (header, body) = match read_record(&mut tcp) {
            Ok(record) => record,
            // Some servers close without close_notify once the response is sent.
            Err(e) if sent_request && e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(io_err(e)),
        };
        match (header[0], read_key.as_mut()) {
            (CHANGE_CIPHER_SPEC, _) => continue, // middlebox compatibility, ignored
            (HANDSHAKE, None) => session.feed(&body).map_err(tls_err)?,
            (ALERT, None) => return Err(format!("{host} refused the TLS handshake (alert {:?})", body.get(1))),
            (APPLICATION_DATA, Some(key)) => {
                let (typ, content) = key.open(&header, body)?;
                match typ {
                    HANDSHAKE => session.feed(&content).map_err(tls_err)?,
                    APPLICATION_DATA => response.extend_from_slice(&content),
                    ALERT if content.get(1) == Some(&0) => break, // close_notify
                    ALERT => return Err(format!("{host} sent TLS alert {:?}", content.get(1))),
                    _ => return Err("unexpected TLS record type".into()),
                }
            }
            _ => return Err("unexpected TLS record".into()),
        }
        if read_key.is_none() {
            read_key = session.server_handshake_secret().map(|s| RecordKey::new(&s));
        }
        if !sent_request && let Some((client_hs, client_ap, server_ap)) = session.connected_secrets() {
            let finished = session.take_outgoing();
            tcp.write_all(&RecordKey::new(&client_hs).seal(HANDSHAKE, &finished)).map_err(io_err)?;
            let mut write_key = RecordKey::new(&client_ap);
            read_key = Some(RecordKey::new(&server_ap));
            let request = format!(
                "GET {path} HTTP/1.0\r\nHost: {host}\r\nAccept: application/json\r\nUser-Agent: e4mc-horizon\r\nConnection: close\r\n\r\n"
            );
            tcp.write_all(&write_key.seal(APPLICATION_DATA, request.as_bytes())).map_err(io_err)?;
            sent_request = true;
        }
        if response.len() > 1 << 20 {
            return Err("response too large".into());
        }
    }
    parse_response(&response)
}

fn parse_response(response: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let split = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no HTTP response")?;
    let head = String::from_utf8_lossy(&response[..split]);
    let mut body = response[split + 4..].to_vec();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or("bad HTTP status line")?;
    let chunked = head.lines().skip(1).any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    if chunked {
        body = dechunk(&body).ok_or("bad chunked body")?;
    }
    Ok((status, body))
}

fn dechunk(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&data[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(data.get(..size)?);
        data = data.get(size + 2..)?;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_plain_and_chunked() {
        let (s, b) = super::parse_response(b"HTTP/1.0 200 OK\r\nContent-Type: x\r\n\r\n{\"a\":1}").unwrap();
        assert_eq!((s, b.as_slice()), (200, &b"{\"a\":1}"[..]));
        let (s, b) = super::parse_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n{\"a\r\n4\r\n\":1}\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!((s, b.as_slice()), (200, &b"{\"a\":1}"[..]));
        assert_eq!(super::parse_response(b"HTTP/1.0 404 Not Found\r\n\r\n").unwrap().0, 404);
    }
}
