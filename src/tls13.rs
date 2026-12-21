//! A TLS 1.3 client (RFC 8446): for QUIC (RFC 9001) as quinn's `crypto::Session`, and over TCP for
//! the broker's HTTPS request (`https.rs` adds the record layer).
//!
//! QUIC carries TLS handshake messages in its own CRYPTO frames and protects packets itself, so
//! there it is only the handshake. This client does one full handshake with
//! the cipher suite QUIC requires (TLS_AES_128_GCM_SHA256) and an X25519 or P-256 key share; no
//! resumption, 0-RTT, HelloRetryRequest or client certificates, none of which e4mc uses. The
//! server's certificate chain, name and validity are checked by rustls-webpki against the Mozilla
//! roots in webpki-roots; its CertificateVerify signature and Finished MAC are checked here.

use crate::{quic_crypto as qc, sigalg};
use hmac::{Hmac, Mac};
use quinn_proto::{
    ConnectError, ConnectionId, Side, TransportError, TransportErrorCode,
    crypto::{self, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, UnsupportedVersion},
    transport_parameters::TransportParameters,
};
use rustls_pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use sha2::{Digest, Sha256};
use std::{any::Any, io, sync::Arc};

// Handshake message types.
const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
const NEW_SESSION_TICKET: u8 = 4;
const ENCRYPTED_EXTENSIONS: u8 = 8;
const CERTIFICATE: u8 = 11;
const CERTIFICATE_REQUEST: u8 = 13;
const CERTIFICATE_VERIFY: u8 = 15;
const FINISHED: u8 = 20;

// Extensions.
const EXT_SERVER_NAME: u16 = 0;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_ALPN: u16 = 16;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_KEY_SHARE: u16 = 51;
const EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 0x39;

const TLS13: u16 = 0x0304;
const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
const X25519: u16 = 0x001d;
const SECP256R1: u16 = 0x0017;

// Alerts (RFC 8446 §6), reported as QUIC CRYPTO_ERROR 0x100 + alert.
const UNEXPECTED_MESSAGE: u8 = 10;
const HANDSHAKE_FAILURE: u8 = 40;
const BAD_CERTIFICATE: u8 = 42;
const CERTIFICATE_EXPIRED: u8 = 45;
const ILLEGAL_PARAMETER: u8 = 47;
const UNKNOWN_CA: u8 = 48;
const DECODE_ERROR: u8 = 50;
const DECRYPT_ERROR: u8 = 51;
const PROTOCOL_VERSION: u8 = 70;
const MISSING_EXTENSION: u8 = 109;
const UNSUPPORTED_EXTENSION: u8 = 110;
const NO_APPLICATION_PROTOCOL: u8 = 120;

/// SHA-256("HelloRetryRequest"): a ServerHello with this random is a HelloRetryRequest.
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn alert(code: u8, reason: impl Into<String>) -> TransportError {
    TransportError { code: TransportErrorCode::crypto(code), frame: None, reason: reason.into() }
}

// ---------------------------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------------------------

fn with_len(out: &mut Vec<u8>, width: usize, f: impl FnOnce(&mut Vec<u8>)) {
    let at = out.len();
    out.resize(at + width, 0);
    f(out);
    let len = (out.len() - at - width) as u32;
    out[at..at + width].copy_from_slice(&len.to_be_bytes()[4 - width..]);
}

fn extension(out: &mut Vec<u8>, typ: u16, f: impl FnOnce(&mut Vec<u8>)) {
    out.extend_from_slice(&typ.to_be_bytes());
    with_len(out, 2, f);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TransportError> {
        if self.0.len() < n {
            return Err(alert(DECODE_ERROR, "truncated handshake message"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn uint(&mut self, width: usize) -> Result<usize, TransportError> {
        Ok(self.take(width)?.iter().fold(0usize, |n, b| n << 8 | *b as usize))
    }

    fn u8(&mut self) -> Result<u8, TransportError> {
        Ok(self.uint(1)? as u8)
    }

    fn u16(&mut self) -> Result<u16, TransportError> {
        Ok(self.uint(2)? as u16)
    }

    /// A length-prefixed (1, 2 or 3 bytes) field.
    fn vec(&mut self, width: usize) -> Result<Reader<'a>, TransportError> {
        let n = self.uint(width)?;
        Ok(Reader(self.take(n)?))
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn done(&self) -> Result<(), TransportError> {
        if self.0.is_empty() { Ok(()) } else { Err(alert(DECODE_ERROR, "trailing bytes in handshake message")) }
    }
}

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------

/// What every connection of an endpoint shares: the ALPN to require and the trust anchors.
pub struct ClientConfig {
    pub alpn: Vec<u8>,
    pub roots: &'static [TrustAnchor<'static>],
}

impl ClientConfig {
    /// ALPN `alpn`, trusting the Mozilla root store (webpki-roots).
    pub fn new(alpn: &[u8]) -> Self {
        Self { alpn: alpn.to_vec(), roots: webpki_roots::TLS_SERVER_ROOTS }
    }
}

impl crypto::ClientConfig for ClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        if version != 1 {
            return Err(UnsupportedVersion.into());
        }
        let name = ServerName::try_from(server_name.to_owned())
            .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?;
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        Ok(Box::new(Session::new(self, name, &encoded)))
    }
}

// ---------------------------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    ServerHello,
    EncryptedExtensions,
    Certificate,
    CertificateVerify,
    Finished,
    Connected,
    Failed,
}

/// What quinn's `Connection::handshake_data` returns for this session.
#[allow(dead_code)] // read through `Any` by whoever asks quinn for it
pub struct HandshakeData {
    /// The negotiated ALPN protocol.
    pub protocol: Option<Vec<u8>>,
}

pub(crate) struct Session {
    config: Arc<ClientConfig>,
    /// QUIC (transport parameters, empty session ID, ALPN required) or TLS over TCP.
    quic: bool,
    session_id: Vec<u8>,
    server_name: ServerName<'static>,
    state: State,
    transcript: Sha256,
    x25519: Option<x25519_dalek::StaticSecret>,
    p256: Option<p256::SecretKey>,
    /// Handshake bytes not yet split into whole messages.
    incoming: Vec<u8>,
    /// Handshake bytes for quinn to send at the current level.
    outgoing: Vec<u8>,
    /// Keys for the next level, handed to quinn by the next `write_handshake`.
    next_keys: Option<Keys>,
    handshake_secret: [u8; 32],
    client_hs: [u8; 32],
    server_hs: [u8; 32],
    /// The current 1-RTT traffic secrets, from which key updates derive.
    client_ap: [u8; 32],
    server_ap: [u8; 32],
    transport_params: Option<Vec<u8>>,
    alpn: Option<Vec<u8>>,
    certs: Vec<CertificateDer<'static>>,
    got_handshake_data: bool,
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("system random source");
    bytes
}

fn hmac(key: &[u8], data: &[u8]) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac
}

impl Session {
    /// A session for TLS over TCP: its ClientHello is ready in `take_outgoing`.
    pub(crate) fn new_tcp(config: Arc<ClientConfig>, server_name: ServerName<'static>) -> Self {
        Self::with_mode(config, server_name, None)
    }

    fn new(config: Arc<ClientConfig>, server_name: ServerName<'static>, transport_params: &[u8]) -> Self {
        Self::with_mode(config, server_name, Some(transport_params))
    }

    fn with_mode(config: Arc<ClientConfig>, server_name: ServerName<'static>, transport_params: Option<&[u8]>) -> Self {
        let x25519 = x25519_dalek::StaticSecret::from(random::<32>());
        let p256 = loop {
            // A random 32-byte string is a valid P-256 scalar except with probability ~2^-32.
            if let Ok(key) = p256::SecretKey::from_slice(&random::<32>()) {
                break key;
            }
        };
        let quic = transport_params.is_some();
        let mut session = Self {
            config,
            quic,
            // QUIC requires an empty legacy_session_id; over TCP a random one keeps middleboxes
            // that expect TLS 1.2 happy (RFC 8446 §D.4).
            session_id: if quic { Vec::new() } else { random::<32>().to_vec() },
            server_name,
            state: State::ServerHello,
            transcript: Sha256::new(),
            x25519: Some(x25519),
            p256: Some(p256),
            incoming: Vec::new(),
            outgoing: Vec::new(),
            next_keys: None,
            handshake_secret: [0; 32],
            client_hs: [0; 32],
            server_hs: [0; 32],
            client_ap: [0; 32],
            server_ap: [0; 32],
            transport_params: None,
            alpn: None,
            certs: Vec::new(),
            got_handshake_data: false,
        };
        let hello = session.client_hello(transport_params);
        session.transcript.update(&hello);
        session.outgoing = hello;
        session
    }

    fn client_hello(&self, transport_params: Option<&[u8]>) -> Vec<u8> {
        let x25519_public = x25519_dalek::PublicKey::from(self.x25519.as_ref().expect("fresh session"));
        let p256_public = self.p256.as_ref().expect("fresh session").public_key();
        let p256_point = p256::EncodedPoint::from(p256_public);
        let mut out = vec![CLIENT_HELLO];
        with_len(&mut out, 3, |m| {
            m.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version
            m.extend_from_slice(&random::<32>());
            with_len(m, 1, |s| s.extend_from_slice(&self.session_id));
            with_len(m, 2, |c| c.extend_from_slice(&TLS_AES_128_GCM_SHA256.to_be_bytes()));
            m.extend_from_slice(&[1, 0]); // legacy_compression_methods: null
            with_len(m, 2, |e| {
                if let ServerName::DnsName(dns) = &self.server_name {
                    extension(e, EXT_SERVER_NAME, |x| {
                        with_len(x, 2, |list| {
                            list.push(0); // host_name
                            with_len(list, 2, |n| n.extend_from_slice(dns.as_ref().as_bytes()));
                        })
                    });
                }
                extension(e, EXT_SUPPORTED_GROUPS, |x| {
                    with_len(x, 2, |g| {
                        g.extend_from_slice(&X25519.to_be_bytes());
                        g.extend_from_slice(&SECP256R1.to_be_bytes());
                    })
                });
                extension(e, EXT_SIGNATURE_ALGORITHMS, |x| {
                    with_len(x, 2, |s| {
                        for scheme in sigalg::OFFERED {
                            s.extend_from_slice(&scheme.to_be_bytes());
                        }
                    })
                });
                if !self.config.alpn.is_empty() {
                    extension(e, EXT_ALPN, |x| {
                        with_len(x, 2, |list| with_len(list, 1, |p| p.extend_from_slice(&self.config.alpn)))
                    });
                }
                extension(e, EXT_SUPPORTED_VERSIONS, |x| {
                    with_len(x, 1, |v| v.extend_from_slice(&TLS13.to_be_bytes()))
                });
                extension(e, EXT_KEY_SHARE, |x| {
                    with_len(x, 2, |shares| {
                        shares.extend_from_slice(&X25519.to_be_bytes());
                        with_len(shares, 2, |k| k.extend_from_slice(x25519_public.as_bytes()));
                        shares.extend_from_slice(&SECP256R1.to_be_bytes());
                        with_len(shares, 2, |k| k.extend_from_slice(p256_point.as_bytes()));
                    })
                });
                if let Some(params) = transport_params {
                    extension(e, EXT_QUIC_TRANSPORT_PARAMETERS, |x| x.extend_from_slice(params));
                }
            });
        });
        out
    }

    fn transcript_hash(&self) -> [u8; 32] {
        self.transcript.clone().finalize().into()
    }

    fn handle(&mut self, message: &[u8]) -> Result<(), TransportError> {
        let typ = message[0];
        let body = &message[4..];
        match (self.state, typ) {
            (State::ServerHello, SERVER_HELLO) => self.server_hello(body)?,
            (State::EncryptedExtensions, ENCRYPTED_EXTENSIONS) => self.encrypted_extensions(body)?,
            (State::Certificate, CERTIFICATE) => self.certificate(body)?,
            (State::Certificate, CERTIFICATE_REQUEST) => {
                return Err(alert(HANDSHAKE_FAILURE, "the server asked for a client certificate"));
            }
            (State::CertificateVerify, CERTIFICATE_VERIFY) => self.certificate_verify(body)?,
            (State::Finished, FINISHED) => {
                self.server_finished(body)?;
                // The transcript for the 1-RTT keys ends with the server's Finished; the client's
                // Finished (already added) only matters for resumption, which isn't used.
                return Ok(());
            }
            // Session tickets are for resumption, which isn't used.
            (State::Connected, NEW_SESSION_TICKET) => return Ok(()),
            _ => {
                return Err(alert(UNEXPECTED_MESSAGE, format!("unexpected handshake message {typ} in {:?}", self.state)));
            }
        }
        self.transcript.update(message);
        Ok(())
    }

    fn server_hello(&mut self, body: &[u8]) -> Result<(), TransportError> {
        let mut r = Reader(body);
        let _legacy_version = r.u16()?;
        if r.take(32)? == HRR_RANDOM {
            return Err(alert(HANDSHAKE_FAILURE, "the server sent a HelloRetryRequest"));
        }
        if r.vec(1)?.0 != self.session_id.as_slice() {
            return Err(alert(ILLEGAL_PARAMETER, "legacy_session_id_echo doesn't match"));
        }
        if r.u16()? != TLS_AES_128_GCM_SHA256 {
            return Err(alert(ILLEGAL_PARAMETER, "cipher suite not offered"));
        }
        if r.u8()? != 0 {
            return Err(alert(ILLEGAL_PARAMETER, "compression method not offered"));
        }
        let mut extensions = r.vec(2)?;
        r.done()?;
        let (mut version, mut share) = (None, None);
        while !extensions.is_empty() {
            let typ = extensions.u16()?;
            let mut data = extensions.vec(2)?;
            match typ {
                EXT_SUPPORTED_VERSIONS => version = Some(data.u16()?),
                EXT_KEY_SHARE => share = Some((data.u16()?, data.vec(2)?.0)),
                _ => return Err(alert(UNSUPPORTED_EXTENSION, format!("extension {typ} in ServerHello"))),
            }
            data.done()?;
        }
        if version != Some(TLS13) {
            return Err(alert(PROTOCOL_VERSION, "the server didn't choose TLS 1.3"));
        }
        let (group, key) = share.ok_or_else(|| alert(MISSING_EXTENSION, "no key_share in ServerHello"))?;
        let shared: [u8; 32] = match group {
            X25519 => {
                let key: [u8; 32] = key.try_into().map_err(|_| alert(ILLEGAL_PARAMETER, "bad X25519 share"))?;
                let secret = self.x25519.take().expect("one ServerHello");
                let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(key));
                if !shared.was_contributory() {
                    return Err(alert(ILLEGAL_PARAMETER, "low-order X25519 share"));
                }
                shared.to_bytes()
            }
            SECP256R1 => {
                let public = p256::PublicKey::from_sec1_bytes(key)
                    .map_err(|_| alert(ILLEGAL_PARAMETER, "bad P-256 share"))?;
                let secret = self.p256.take().expect("one ServerHello");
                let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
                (*shared.raw_secret_bytes()).into()
            }
            _ => return Err(alert(ILLEGAL_PARAMETER, "key share group not offered")),
        };
        self.x25519 = None;
        self.p256 = None;

        // Key schedule (RFC 8446 §7.1), no PSK.
        let mut with_hello = self.transcript.clone();
        with_hello.update([SERVER_HELLO]);
        with_hello.update(&(body.len() as u32).to_be_bytes()[1..]);
        with_hello.update(body);
        let hello_hash: [u8; 32] = with_hello.finalize().into();
        let empty_hash: [u8; 32] = Sha256::digest([]).into();
        let early = qc::extract(&[0; 32], &[0; 32]);
        let derived = qc::expand_label32(&early, b"derived", &empty_hash);
        self.handshake_secret = qc::extract(&derived, &shared);
        self.client_hs = qc::expand_label32(&self.handshake_secret, b"c hs traffic", &hello_hash);
        self.server_hs = qc::expand_label32(&self.handshake_secret, b"s hs traffic", &hello_hash);
        self.next_keys = Some(qc::keys(&self.client_hs, &self.server_hs));
        self.state = State::EncryptedExtensions;
        Ok(())
    }

    fn encrypted_extensions(&mut self, body: &[u8]) -> Result<(), TransportError> {
        let mut r = Reader(body);
        let mut extensions = r.vec(2)?;
        r.done()?;
        while !extensions.is_empty() {
            let typ = extensions.u16()?;
            let mut data = extensions.vec(2)?;
            match typ {
                EXT_ALPN => {
                    let mut list = data.vec(2)?;
                    let protocol = list.vec(1)?.0.to_vec();
                    list.done()?;
                    if protocol != self.config.alpn {
                        return Err(alert(NO_APPLICATION_PROTOCOL, "the server chose another ALPN"));
                    }
                    self.alpn = Some(protocol);
                }
                EXT_QUIC_TRANSPORT_PARAMETERS => self.transport_params = Some(data.0.to_vec()),
                _ => {}
            }
        }
        if self.quic && self.alpn.is_none() {
            return Err(alert(NO_APPLICATION_PROTOCOL, "the relay chose no ALPN"));
        }
        if self.quic && self.transport_params.is_none() {
            return Err(alert(MISSING_EXTENSION, "no QUIC transport parameters"));
        }
        self.state = State::Certificate;
        Ok(())
    }

    fn certificate(&mut self, body: &[u8]) -> Result<(), TransportError> {
        let mut r = Reader(body);
        if !r.vec(1)?.is_empty() {
            return Err(alert(ILLEGAL_PARAMETER, "non-empty certificate_request_context"));
        }
        let mut list = r.vec(3)?;
        r.done()?;
        while !list.is_empty() {
            let cert = list.vec(3)?.0;
            let _extensions = list.vec(2)?;
            self.certs.push(CertificateDer::from(cert.to_vec()));
        }
        let Some(end) = self.certs.first() else {
            return Err(alert(BAD_CERTIFICATE, "no certificate"));
        };
        let end = webpki::EndEntityCert::try_from(end).map_err(cert_error)?;
        end.verify_for_usage(
            sigalg::ALL,
            self.config.roots,
            &self.certs[1..],
            UnixTime::now(),
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(cert_error)?;
        end.verify_is_valid_for_subject_name(&self.server_name).map_err(cert_error)?;
        self.state = State::CertificateVerify;
        Ok(())
    }

    fn certificate_verify(&mut self, body: &[u8]) -> Result<(), TransportError> {
        let mut r = Reader(body);
        let scheme = r.u16()?;
        let signature = r.vec(2)?.0;
        r.done()?;
        let alg = sigalg::for_scheme(scheme)
            .ok_or_else(|| alert(ILLEGAL_PARAMETER, format!("signature scheme {scheme:#06x} not allowed")))?;
        let mut message = vec![0x20u8; 64];
        message.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        message.extend_from_slice(&self.transcript_hash());
        let end = webpki::EndEntityCert::try_from(&self.certs[0]).map_err(cert_error)?;
        end.verify_signature(alg, &message, signature)
            .map_err(|_| alert(DECRYPT_ERROR, "bad CertificateVerify signature"))?;
        self.state = State::Finished;
        Ok(())
    }

    fn server_finished(&mut self, body: &[u8]) -> Result<(), TransportError> {
        let finished_key = qc::expand_label32(&self.server_hs, b"finished", &[]);
        hmac(&finished_key, &self.transcript_hash())
            .verify_slice(body)
            .map_err(|_| alert(DECRYPT_ERROR, "bad server Finished"))?;
        let mut message = vec![FINISHED];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(body);
        self.transcript.update(&message);

        let through_server_finished = self.transcript_hash();
        let empty_hash: [u8; 32] = Sha256::digest([]).into();
        let derived = qc::expand_label32(&self.handshake_secret, b"derived", &empty_hash);
        let master = qc::extract(&derived, &[0; 32]);
        self.client_ap = qc::expand_label32(&master, b"c ap traffic", &through_server_finished);
        self.server_ap = qc::expand_label32(&master, b"s ap traffic", &through_server_finished);

        let client_finished_key = qc::expand_label32(&self.client_hs, b"finished", &[]);
        let verify_data = hmac(&client_finished_key, &through_server_finished).finalize().into_bytes();
        let mut finished = vec![FINISHED];
        with_len(&mut finished, 3, |m| m.extend_from_slice(&verify_data));
        self.transcript.update(&finished);
        self.outgoing.extend_from_slice(&finished);
        self.next_keys = Some(qc::keys(&self.client_ap, &self.server_ap));
        self.state = State::Connected;
        Ok(())
    }
}

/// What `https.rs` needs from a TCP session.
impl Session {
    /// Feeds handshake bytes from the server.
    pub(crate) fn feed(&mut self, bytes: &[u8]) -> Result<(), TransportError> {
        crypto::Session::read_handshake(self, bytes).map(|_| ())
    }

    /// Handshake bytes to send (plaintext ClientHello, then the encrypted client Finished).
    pub(crate) fn take_outgoing(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.outgoing)
    }

    /// The server's handshake traffic secret, once the ServerHello is in.
    pub(crate) fn server_handshake_secret(&self) -> Option<[u8; 32]> {
        (self.state != State::ServerHello).then_some(self.server_hs)
    }

    /// The handshake is done: the client Finished is in `take_outgoing`, and these are the
    /// client handshake secret (for that Finished) and both application traffic secrets.
    pub(crate) fn connected_secrets(&self) -> Option<([u8; 32], [u8; 32], [u8; 32])> {
        (self.state == State::Connected).then_some((self.client_hs, self.client_ap, self.server_ap))
    }
}

fn cert_error(e: webpki::Error) -> TransportError {
    let code = match e {
        webpki::Error::UnknownIssuer => UNKNOWN_CA,
        webpki::Error::CertExpired { .. } | webpki::Error::CertNotValidYet { .. } => CERTIFICATE_EXPIRED,
        _ => BAD_CERTIFICATE,
    };
    alert(code, format!("the server's certificate was refused: {e:?}"))
}

impl crypto::Session for Session {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        qc::initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.got_handshake_data.then(|| Box::new(HandshakeData { protocol: self.alpn.clone() }) as Box<dyn Any>)
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        (!self.certs.is_empty()).then(|| Box::new(self.certs.clone()) as Box<dyn Any>)
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn crypto::PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        Some(false)
    }

    fn is_handshaking(&self) -> bool {
        self.state != State::Connected
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        if self.state == State::Failed {
            return Err(alert(HANDSHAKE_FAILURE, "the handshake already failed"));
        }
        self.incoming.extend_from_slice(buf);
        let mut ready = false;
        while self.incoming.len() >= 4 {
            let len = (self.incoming[1] as usize) << 16 | (self.incoming[2] as usize) << 8 | self.incoming[3] as usize;
            if len > 1 << 17 {
                self.state = State::Failed;
                return Err(alert(DECODE_ERROR, "handshake message too large"));
            }
            if self.incoming.len() < 4 + len {
                break;
            }
            let message: Vec<u8> = self.incoming.drain(..4 + len).collect();
            if let Err(e) = self.handle(&message) {
                self.state = State::Failed;
                return Err(e);
            }
            if !self.got_handshake_data && (self.alpn.is_some() || self.state == State::Connected) {
                self.got_handshake_data = true;
                ready = true;
            }
        }
        Ok(ready)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        match &self.transport_params {
            None => Ok(None),
            Some(buf) => TransportParameters::read(Side::Client, &mut io::Cursor::new(buf))
                .map(Some)
                .map_err(Into::into),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        buf.append(&mut self.outgoing);
        self.next_keys.take()
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn crypto::PacketKey>>> {
        if self.state != State::Connected {
            return None;
        }
        // RFC 9001 §6.1: the next generation's secrets; header protection keys don't change.
        self.client_ap = qc::expand_label32(&self.client_ap, b"quic ku", &[]);
        self.server_ap = qc::expand_label32(&self.server_ap, b"quic ku", &[]);
        Some(KeyPair {
            local: Box::new(qc::PacketKey::from_secret(&self.client_ap)),
            remote: Box::new(qc::PacketKey::from_secret(&self.server_ap)),
        })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        // RFC 9001 §5.8: the Retry integrity tag, AES-128-GCM with a fixed key over the pseudo-packet.
        const KEY: [u8; 16] = [
            0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
        ];
        const NONCE: [u8; 12] = [0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb];
        if payload.len() < qc::TAG_LEN {
            return false;
        }
        let mut pseudo = Vec::with_capacity(1 + orig_dst_cid.len() + header.len() + payload.len());
        pseudo.push(orig_dst_cid.len() as u8);
        pseudo.extend_from_slice(orig_dst_cid);
        pseudo.extend_from_slice(header);
        let aad_len = pseudo.len() + payload.len() - qc::TAG_LEN;
        pseudo.extend_from_slice(payload);
        let (aad, tag) = pseudo.split_at_mut(aad_len);
        // An empty plaintext: the nonce counter is 0, so the "packet number" is 0 with this IV.
        qc::PacketKey::new(&KEY, NONCE).open(0, aad, tag).is_some()
    }

    fn export_keying_material(&self, _: &mut [u8], _: &[u8], _: &[u8]) -> Result<(), ExportKeyingMaterialError> {
        Err(ExportKeyingMaterialError)
    }
}
