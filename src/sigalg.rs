//! Certificate and CertificateVerify signature algorithms for rustls-webpki, on RustCrypto.
//!
//! rustls-webpki checks the chain, names and validity; it asks these for each signature. They
//! cover what web PKI certificates use: ECDSA P-256/P-384, RSA PKCS#1 v1.5 and PSS, Ed25519.

use rustls_pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::fmt;

pub struct Alg {
    name: &'static str,
    public_key: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
    verify: fn(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool,
}

impl fmt::Debug for Alg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (RustCrypto)", self.name)
    }
}

impl SignatureVerificationAlgorithm for Alg {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        if (self.verify)(public_key, message, signature) { Ok(()) } else { Err(InvalidSignature) }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature
    }
}

fn p256_verify(pk: &[u8], digest: &[u8], sig: &[u8]) -> bool {
    use p256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
    let (Ok(key), Ok(sig)) = (VerifyingKey::from_sec1_bytes(pk), Signature::from_der(sig)) else {
        return false;
    };
    key.verify_prehash(digest, &sig).is_ok()
}

fn p384_verify(pk: &[u8], digest: &[u8], sig: &[u8]) -> bool {
    use p384::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
    let (Ok(key), Ok(sig)) = (VerifyingKey::from_sec1_bytes(pk), Signature::from_der(sig)) else {
        return false;
    };
    key.verify_prehash(digest, &sig).is_ok()
}

fn rsa_key(pk: &[u8]) -> Option<rsa::RsaPublicKey> {
    use rsa::{pkcs1::DecodeRsaPublicKey, traits::PublicKeyParts};
    let key = rsa::RsaPublicKey::from_pkcs1_der(pk).ok()?;
    // As rustls-webpki's ring backend: 2048 bits at least.
    (key.n().bits() >= 2048).then_some(key)
}

fn pkcs1<D>(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool
where
    D: Digest + sha2::digest::const_oid::AssociatedOid,
{
    use rsa::signature::Verifier;
    let (Some(key), Ok(sig)) = (rsa_key(pk), rsa::pkcs1v15::Signature::try_from(sig)) else {
        return false;
    };
    rsa::pkcs1v15::VerifyingKey::<D>::new(key).verify(msg, &sig).is_ok()
}

fn pss<D>(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool
where
    D: Digest + sha2::digest::FixedOutputReset,
{
    use rsa::signature::Verifier;
    let (Some(key), Ok(sig)) = (rsa_key(pk), rsa::pss::Signature::try_from(sig)) else {
        return false;
    };
    rsa::pss::VerifyingKey::<D>::new(key).verify(msg, &sig).is_ok()
}

fn ed25519(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = <[u8; 32]>::try_from(pk) else { return false };
    let (Ok(key), Ok(sig)) = (ed25519_dalek::VerifyingKey::from_bytes(&pk), ed25519_dalek::Signature::from_slice(sig)) else {
        return false;
    };
    key.verify_strict(msg, &sig).is_ok()
}

pub static ECDSA_P256_SHA256: Alg = Alg {
    name: "ECDSA_P256_SHA256",
    public_key: alg_id::ECDSA_P256,
    signature: alg_id::ECDSA_SHA256,
    verify: |pk, m, s| p256_verify(pk, &Sha256::digest(m), s),
};
pub static ECDSA_P256_SHA384: Alg = Alg {
    name: "ECDSA_P256_SHA384",
    public_key: alg_id::ECDSA_P256,
    signature: alg_id::ECDSA_SHA384,
    verify: |pk, m, s| p256_verify(pk, &Sha384::digest(m), s),
};
pub static ECDSA_P384_SHA256: Alg = Alg {
    name: "ECDSA_P384_SHA256",
    public_key: alg_id::ECDSA_P384,
    signature: alg_id::ECDSA_SHA256,
    verify: |pk, m, s| p384_verify(pk, &Sha256::digest(m), s),
};
pub static ECDSA_P384_SHA384: Alg = Alg {
    name: "ECDSA_P384_SHA384",
    public_key: alg_id::ECDSA_P384,
    signature: alg_id::ECDSA_SHA384,
    verify: |pk, m, s| p384_verify(pk, &Sha384::digest(m), s),
};
pub static RSA_PKCS1_SHA256: Alg = Alg {
    name: "RSA_PKCS1_SHA256",
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PKCS1_SHA256,
    verify: pkcs1::<Sha256>,
};
pub static RSA_PKCS1_SHA384: Alg = Alg {
    name: "RSA_PKCS1_SHA384",
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PKCS1_SHA384,
    verify: pkcs1::<Sha384>,
};
pub static RSA_PKCS1_SHA512: Alg = Alg {
    name: "RSA_PKCS1_SHA512",
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PKCS1_SHA512,
    verify: pkcs1::<Sha512>,
};
pub static RSA_PSS_SHA256: Alg = Alg {
    name: "RSA_PSS_SHA256",
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PSS_SHA256,
    verify: pss::<Sha256>,
};
pub static RSA_PSS_SHA384: Alg = Alg {
    name: "RSA_PSS_SHA384",
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PSS_SHA384,
    verify: pss::<Sha384>,
};
pub static RSA_PSS_SHA512: Alg = Alg {
    name: "RSA_PSS_SHA512",
    public_key: alg_id::RSA_ENCRYPTION,
    signature: alg_id::RSA_PSS_SHA512,
    verify: pss::<Sha512>,
};
pub static ED25519: Alg = Alg {
    name: "ED25519",
    public_key: alg_id::ED25519,
    signature: alg_id::ED25519,
    verify: ed25519,
};

/// Every algorithm, for certificate chains.
pub static ALL: &[&dyn SignatureVerificationAlgorithm] = &[
    &ECDSA_P256_SHA256,
    &ECDSA_P256_SHA384,
    &ECDSA_P384_SHA256,
    &ECDSA_P384_SHA384,
    &RSA_PKCS1_SHA256,
    &RSA_PKCS1_SHA384,
    &RSA_PKCS1_SHA512,
    &RSA_PSS_SHA256,
    &RSA_PSS_SHA384,
    &RSA_PSS_SHA512,
    &ED25519,
];

/// The algorithm for a TLS 1.3 CertificateVerify `SignatureScheme` (RFC 8446 §4.2.3); PKCS#1
/// v1.5 and SHA-1 are not allowed there.
pub fn for_scheme(scheme: u16) -> Option<&'static Alg> {
    Some(match scheme {
        0x0403 => &ECDSA_P256_SHA256,
        0x0503 => &ECDSA_P384_SHA384,
        0x0804 => &RSA_PSS_SHA256,
        0x0805 => &RSA_PSS_SHA384,
        0x0806 => &RSA_PSS_SHA512,
        0x0807 => &ED25519,
        _ => return None,
    })
}

/// The schemes offered in `signature_algorithms`: those above, plus PKCS#1 v1.5, which TLS 1.3
/// allows in certificates (not in CertificateVerify).
pub const OFFERED: [u16; 9] = [0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501, 0x0601];
