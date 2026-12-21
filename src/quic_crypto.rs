//! QUIC packet protection and key derivation (RFC 9001), on pure-Rust RustCrypto crates.
//!
//! Horizon links `ring` and `aws-lc` into the game, and on Windows its launcher refuses a mod that
//! would compile either again. It also refuses any mod using rustls (rustls-webpki's weak
//! `ring?/alloc` feature puts ring in Cargo's dependency graph). So e4mc carries its own TLS 1.3
//! client for QUIC (`tls13.rs`) and these primitives, for the one cipher suite QUIC requires:
//! TLS_AES_128_GCM_SHA256.

use aes::cipher::{BlockEncrypt, generic_array::GenericArray};
use aes_gcm::{AeadInPlace, Aes128Gcm, KeyInit, Nonce as GcmNonce, Tag as GcmTag};
use bytes::BytesMut;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use quinn_proto::{
    Side,
    crypto::{self, CryptoError, KeyPair, Keys},
};
use sha2::Sha256;

pub const TAG_LEN: usize = 16;
const SAMPLE_LEN: usize = 16;

/// The QUIC v1 initial salt (RFC 9001 §5.2).
const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// HKDF-Extract with SHA-256.
pub fn extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    prk.into()
}

/// TLS 1.3 HKDF-Expand-Label (RFC 8446 §7.1) with SHA-256.
pub fn expand_label(secret: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
    let mut info = Vec::with_capacity(4 + 6 + label.len() + context.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    Hkdf::<Sha256>::from_prk(secret)
        .expect("a 32-byte secret is a valid PRK")
        .expand(&info, out)
        .expect("output length within HKDF limits");
}

pub fn expand_label32(secret: &[u8], label: &[u8], context: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    expand_label(secret, label, context, &mut out);
    out
}

/// AEAD_AES_128_GCM packet protection with a QUIC packet-number nonce.
pub struct PacketKey {
    cipher: Aes128Gcm,
    iv: [u8; 12],
}

impl PacketKey {
    pub fn from_secret(secret: &[u8]) -> Self {
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        expand_label(secret, b"quic key", &[], &mut key);
        expand_label(secret, b"quic iv", &[], &mut iv);
        Self::new(&key, iv)
    }

    pub fn new(key: &[u8; 16], iv: [u8; 12]) -> Self {
        Self { cipher: Aes128Gcm::new_from_slice(key).expect("16-byte key"), iv }
    }

    fn nonce(&self, packet: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        for (n, p) in nonce[4..].iter_mut().zip(packet.to_be_bytes()) {
            *n ^= p;
        }
        nonce
    }

    pub fn seal(&self, packet: u64, header: &[u8], payload: &mut [u8]) -> Option<[u8; TAG_LEN]> {
        let nonce = self.nonce(packet);
        let tag = self
            .cipher
            .encrypt_in_place_detached(GcmNonce::from_slice(&nonce), header, payload)
            .ok()?;
        Some(tag.into())
    }

    /// Opens `payload` (ciphertext followed by the tag) in place; returns the plaintext length.
    pub fn open(&self, packet: u64, header: &[u8], payload: &mut [u8]) -> Option<usize> {
        let plain_len = payload.len().checked_sub(TAG_LEN)?;
        let nonce = self.nonce(packet);
        let (body, tag) = payload.split_at_mut(plain_len);
        let tag = GcmTag::clone_from_slice(tag);
        self.cipher
            .decrypt_in_place_detached(GcmNonce::from_slice(&nonce), header, body, &tag)
            .ok()?;
        Some(plain_len)
    }
}

impl crypto::PacketKey for PacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload_tag) = buf.split_at_mut(header_len);
        let (payload, tag_storage) = payload_tag.split_at_mut(payload_tag.len() - TAG_LEN);
        if let Some(tag) = self.seal(packet, header, payload) {
            tag_storage.copy_from_slice(&tag);
        }
    }

    fn decrypt(&self, packet: u64, header: &[u8], payload: &mut BytesMut) -> Result<(), CryptoError> {
        let plain_len = self.open(packet, header, payload.as_mut()).ok_or(CryptoError)?;
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    // RFC 9001 §6.6 limits for AEAD_AES_128_GCM.
    fn confidentiality_limit(&self) -> u64 {
        1 << 23
    }

    fn integrity_limit(&self) -> u64 {
        1 << 52
    }
}

/// AES-128 header protection (RFC 9001 §5.4.3).
pub struct HeaderKey(aes::Aes128);

impl HeaderKey {
    pub fn from_secret(secret: &[u8]) -> Self {
        let mut hp = [0u8; 16];
        expand_label(secret, b"quic hp", &[], &mut hp);
        Self::new(&hp)
    }

    pub fn new(key: &[u8; 16]) -> Self {
        Self(aes::Aes128::new_from_slice(key).expect("16-byte key"))
    }

    /// XORs the header-protection mask into the first byte and the packet number. `masked` says
    /// whether `first` is currently protected (when removing protection).
    pub fn apply(&self, sample: &[u8], first: &mut u8, packet_number: &mut [u8], masked: bool) {
        let mut block = GenericArray::clone_from_slice(&sample[..SAMPLE_LEN]);
        self.0.encrypt_block(&mut block);
        let (first_mask, pn_mask) = block.split_first().expect("16-byte block");
        let bits = if *first & 0x80 == 0x80 { 0x0f } else { 0x1f };
        let first_plain = if masked { *first ^ (first_mask & bits) } else { *first };
        let pn_len = (first_plain & 0x03) as usize + 1;
        *first ^= first_mask & bits;
        for (dst, m) in packet_number.iter_mut().zip(pn_mask).take(pn_len) {
            *dst ^= m;
        }
    }

    fn xor(&self, pn_offset: usize, packet: &mut [u8], masked: bool) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = Ord::min(pn_offset + 3, rest.len());
        self.apply(&sample[..SAMPLE_LEN], &mut first[0], &mut rest[pn_offset - 1..pn_end], masked);
    }
}

impl crypto::HeaderKey for HeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.xor(pn_offset, packet, true);
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.xor(pn_offset, packet, false);
    }

    fn sample_size(&self) -> usize {
        SAMPLE_LEN
    }
}

/// Packet and header keys for both directions from two traffic secrets.
pub fn keys(local: &[u8; 32], remote: &[u8; 32]) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(HeaderKey::from_secret(local)),
            remote: Box::new(HeaderKey::from_secret(remote)),
        },
        packet: KeyPair {
            local: Box::new(PacketKey::from_secret(local)),
            remote: Box::new(PacketKey::from_secret(remote)),
        },
    }
}

/// The Initial keys for destination connection ID `dst_cid` (RFC 9001 §5.2).
pub fn initial_keys(dst_cid: &[u8], side: Side) -> Keys {
    let initial = extract(&INITIAL_SALT_V1, dst_cid);
    let client = expand_label32(&initial, b"client in", &[]);
    let server = expand_label32(&initial, b"server in", &[]);
    match side {
        Side::Client => keys(&client, &server),
        Side::Server => keys(&server, &client),
    }
}

/// The endpoint's stateless-reset key: HMAC-SHA256 with a random key, as quinn's default
/// `EndpointConfig` makes with ring.
pub struct ResetKey([u8; 64]);

impl ResetKey {
    pub fn random() -> Self {
        let mut key = [0u8; 64];
        getrandom::fill(&mut key).expect("system random source");
        Self(key)
    }

    fn mac(&self) -> Hmac<Sha256> {
        <Hmac<Sha256> as Mac>::new_from_slice(&self.0).expect("HMAC takes any key length")
    }
}

impl crypto::HmacKey for ResetKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let mut mac = self.mac();
        mac.update(data);
        signature_out.copy_from_slice(&mac.finalize().into_bytes());
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let mut mac = self.mac();
        mac.update(data);
        mac.verify_slice(signature).map_err(|_| CryptoError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// RFC 9001 Appendix A.1: the Initial secrets for DCID 8394c8f03e515708.
    #[test]
    fn rfc9001_initial_secrets() {
        let initial = extract(&INITIAL_SALT_V1, &hex("8394c8f03e515708"));
        let client = expand_label32(&initial, b"client in", &[]);
        assert_eq!(client.to_vec(), hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"));
        let mut key = [0u8; 16];
        expand_label(&client, b"quic key", &[], &mut key);
        assert_eq!(key.to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        let mut iv = [0u8; 12];
        expand_label(&client, b"quic iv", &[], &mut iv);
        assert_eq!(iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        let mut hp = [0u8; 16];
        expand_label(&client, b"quic hp", &[], &mut hp);
        assert_eq!(hp.to_vec(), hex("9f50449e04a0e810283a1e9933adedd2"));
        let server = expand_label32(&initial, b"server in", &[]);
        assert_eq!(server.to_vec(), hex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"));
    }

    /// RFC 9001 Appendix A.2: the client Initial's header protection.
    #[test]
    fn rfc9001_header_protection() {
        let hp = HeaderKey::new(&hex("9f50449e04a0e810283a1e9933adedd2").try_into().unwrap());
        let sample = hex("d1b1c98dd7689fb8ec11d242b123dc9b");
        let mut first = 0xc3u8;
        let mut pn = hex("00000002");
        hp.apply(&sample, &mut first, &mut pn, false);
        assert_eq!((first, pn.clone()), (0xc0, hex("7b9aec34")));
        hp.apply(&sample, &mut first, &mut pn, true);
        assert_eq!((first, pn), (0xc3, hex("00000002")));
    }

    /// RFC 9001 Appendix A.3: the server Initial, sealed with AES-128-GCM.
    #[test]
    fn rfc9001_server_initial_payload() {
        let pk = PacketKey::new(
            &hex("cf3a5331653c364c88f0f379b6067e37").try_into().unwrap(),
            hex("0ac1493ca1905853b0bba03e").try_into().unwrap(),
        );
        let header = hex("c1000000010008f067a5502a4262b50040750001");
        let mut payload = hex(concat!(
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988",
            "cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c940d89",
            "690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304"
        ));
        let tag = pk.seal(1, &header, &mut payload).unwrap();
        assert_eq!(tag.to_vec(), hex("3d20398c276456cbc42158407dd074ee"));
        let mut sealed = payload.clone();
        sealed.extend_from_slice(&tag);
        let n = pk.open(1, &header, &mut sealed).unwrap();
        assert_eq!(sealed[0], 0x02);
        assert_eq!(n, sealed.len() - 16);
    }
}
