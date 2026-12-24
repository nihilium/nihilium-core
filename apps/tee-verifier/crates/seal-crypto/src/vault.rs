//! Everything the payload needs derives from the vault seed `v`: the payload key and the
//! deposit key pair for append-only storage (whitepaper §6.6).

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::hybrid_kem::{decrypt_with, encrypt_to, HybridPublic, HybridSecret};
use crate::labels;
use crate::primitives::hkdf;

fn payload_key(vault_seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    hkdf(labels::PAYLOAD, vault_seed, &[])
}

fn deposit_secret(vault_seed: &[u8; 32]) -> HybridSecret {
    HybridSecret::derive(vault_seed, labels::DEPOSIT_P521, labels::DEPOSIT_MLKEM)
}

/// The public deposit key. Anyone holding it can add data to the seal; nobody can read
/// deposits without the vault seed.
pub fn deposit_public_key(vault_seed: &[u8; 32]) -> HybridPublic {
    deposit_secret(vault_seed).public()
}

/// Encrypts the payload under the vault seed: `nonce (12) || AES-256-GCM`. The nonce is random
/// because nothing stops a caller from encrypting twice under one seed.
pub fn payload_encrypt<R: CryptoRng + ?Sized>(vault_seed: &[u8; 32], plaintext: &[u8], rng: &mut R) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    rng.fill_bytes(&mut nonce);
    let ct = Aes256Gcm::new_from_slice(payload_key(vault_seed).as_ref())
        .expect("32-byte key")
        .encrypt(&Nonce::from(nonce), Payload { msg: plaintext, aad: labels::PAYLOAD })
        .expect("plaintext is below the AES-GCM limit");
    [nonce.as_slice(), &ct].concat()
}

pub fn payload_decrypt(vault_seed: &[u8; 32], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < 12 + 16 {
        return Err(Error::Decrypt);
    }
    let nonce: [u8; 12] = blob[..12].try_into().expect("length checked");
    Aes256Gcm::new_from_slice(payload_key(vault_seed).as_ref())
        .expect("32-byte key")
        .decrypt(&Nonce::from(nonce), Payload { msg: &blob[12..], aad: labels::PAYLOAD })
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

/// Adds one item to a seal, given only its public deposit key.
pub fn deposit_encrypt<R: CryptoRng + ?Sized>(key: &HybridPublic, plaintext: &[u8], rng: &mut R) -> Result<Vec<u8>> {
    encrypt_to(key, labels::DEPOSIT, &[], plaintext, rng)
}

pub fn deposit_decrypt(vault_seed: &[u8; 32], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    decrypt_with(&deposit_secret(vault_seed), labels::DEPOSIT, &[], blob)
}
