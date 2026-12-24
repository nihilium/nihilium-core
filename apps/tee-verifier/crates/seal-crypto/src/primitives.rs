//! Thin wrappers over the hash, KDF and AEAD primitives, so each is configured in one place.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use sha2::Sha512;
use sha3::{Digest, Keccak256};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// HKDF-SHA-512 (extract then expand). `info` is the concatenation of the given parts.
pub(crate) fn hkdf<const N: usize>(salt: &[u8], ikm: &[u8], info: &[&[u8]]) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    Hkdf::<Sha512>::new(Some(salt), ikm)
        .expand_multi_info(info, out.as_mut())
        .expect("output length is far below the HKDF limit");
    out
}

/// AES-256-GCM with an all-zero nonce. Only for keys that encrypt exactly one message: every
/// caller derives the key from fresh randomness (a package nonce, an ephemeral key).
pub(crate) fn seal_once(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    Aes256Gcm::new_from_slice(key)
        .expect("32-byte key")
        .encrypt(&Nonce::default(), Payload { msg: plaintext, aad })
        .expect("plaintext is far below the AES-GCM limit")
}

pub(crate) fn open_once(key: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Aes256Gcm::new_from_slice(key)
        .expect("32-byte key")
        .decrypt(&Nonce::default(), Payload { msg: ciphertext, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}
