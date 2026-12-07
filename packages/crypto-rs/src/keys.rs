//! Key generation and derivation. A key is a scalar sk (mod r) with pk = sk·G. There is no clamping or
//! cofactor shift: the subgroup has prime order, so any non-zero scalar is a valid key.
//!
//! Keys derived from a secret (an env-var hex string, a wallet seed and so on) use HKDF-SHA512 with a suite-bound
//! salt and a purpose label, followed by a wide reduction mod r. The HE key and the signing key derived from the
//! same secret are independent.
use crate::curve::{self, Affine};
use crate::field::{fs_from_wide_be, random_fs, Fs};
use crate::params::tag;
use crate::{Error, Result};
use ark_ff::Zero;
use hkdf::Hkdf;
use rand::{CryptoRng, RngCore};
use sha2::Sha512;

pub const PURPOSE_HE: &str = "he";
pub const PURPOSE_SIGNING: &str = "signing";
/// Minimum entropy-bearing length of a secret given to `derive_scalar`.
pub const MIN_SECRET_BYTES: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keypair {
    pub sk: Fs,
    pub pk: Affine,
}

impl Keypair {
    pub fn from_scalar(sk: Fs) -> Result<Self> {
        if sk.is_zero() {
            return Err(Error::Invalid("zero private key".into()));
        }
        Ok(Keypair { sk, pk: curve::mul_base(&sk) })
    }

    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let sk = random_fs(rng);
        Keypair { sk, pk: curve::mul_base(&sk) }
    }
}

/// Decode a hex secret ("0x…" optional). An odd number of digits is left-padded with a zero, so the digits are
/// read as one big-endian integer.
pub fn secret_from_hex(hex_secret: &str) -> Result<Vec<u8>> {
    let h = hex_secret.trim().trim_start_matches("0x");
    let padded = if h.len() % 2 == 1 { format!("0{h}") } else { h.to_string() };
    hex::decode(&padded).map_err(|e| Error::Parse(format!("secret hex: {e}")))
}

/// HKDF-SHA512(salt = keyderiv tag, ikm = secret, info = purpose) → 64 bytes → mod r. A zero result (probability
/// 2^-252) retries with a counter appended to the info.
pub fn derive_scalar(secret: &[u8], purpose: &str) -> Result<Fs> {
    if secret.len() < MIN_SECRET_BYTES {
        return Err(Error::Invalid(format!("secret must be at least {MIN_SECRET_BYTES} bytes")));
    }
    if purpose.is_empty() {
        return Err(Error::Invalid("empty key-derivation purpose".into()));
    }
    let hk = Hkdf::<Sha512>::new(Some(tag::KEYDERIV.as_bytes()), secret);
    for counter in 0u8..=255 {
        let mut info = purpose.as_bytes().to_vec();
        if counter > 0 {
            info.push(counter);
        }
        let mut okm = [0u8; 64];
        hk.expand(&info, &mut okm).expect("64 bytes is a valid HKDF-SHA512 length");
        let s = fs_from_wide_be(&okm);
        if !s.is_zero() {
            return Ok(s);
        }
    }
    unreachable!("256 consecutive zero scalars")
}

pub fn derive_keypair(secret: &[u8], purpose: &str) -> Result<Keypair> {
    Keypair::from_scalar(derive_scalar(secret, purpose)?)
}

pub fn derive_he_keypair(hex_secret: &str) -> Result<Keypair> {
    derive_keypair(&secret_from_hex(hex_secret)?, PURPOSE_HE)
}

pub fn derive_signing_keypair(hex_secret: &str) -> Result<Keypair> {
    derive_keypair(&secret_from_hex(hex_secret)?, PURPOSE_SIGNING)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "0x6b1d4c2f0e9a8b7c6d5e4f30211203f4e5d6c7b8a9908172635445362718090a";

    #[test]
    fn purposes_are_independent_and_deterministic() {
        let he = derive_he_keypair(SECRET).unwrap();
        let sig = derive_signing_keypair(SECRET).unwrap();
        assert_ne!(he.sk, sig.sk);
        assert_eq!(he, derive_he_keypair(SECRET).unwrap());
        assert_eq!(he.pk, curve::mul_base(&he.sk));
        assert!(curve::in_subgroup(&he.pk));
    }

    #[test]
    fn hex_parsing() {
        assert_eq!(secret_from_hex("0xabc").unwrap(), vec![0x0a, 0xbc]);
        assert_eq!(secret_from_hex("ABCD").unwrap(), vec![0xab, 0xcd]);
        assert!(secret_from_hex("0xzz").is_err());
        // leading zeros are significant: they change the byte string, so they change the key
        let a = derive_he_keypair(&format!("0x00{}", &SECRET[2..])).unwrap();
        assert_ne!(a, derive_he_keypair(SECRET).unwrap());
    }

    #[test]
    fn short_secrets_rejected() {
        assert!(derive_he_keypair("0x01").is_err());
        assert!(derive_scalar(&[1u8; 16], "").is_err());
        assert!(Keypair::from_scalar(Fs::zero()).is_err());
    }
}
