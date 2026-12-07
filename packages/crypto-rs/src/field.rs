//! Field helpers. Conversions from outside data are strict: values must be canonical and are never reduced
//! silently. The exceptions are explicitly named `*_mod_order` / `*_wide`.
use crate::{Error, Result};
use ark_ff::{BigInteger, PrimeField, UniformRand, Zero};
use num_bigint::BigUint;
use num_traits::Num;
use rand::{CryptoRng, RngCore};

/// BLS12-381 scalar field: the circuit field and the base field of Bandersnatch.
pub type Fq = ark_bls12_381::Fr;
/// Scalar field of the Bandersnatch prime-order subgroup (r ≈ 2^252.5).
pub type Fs = ark_ed_on_bls12_381_bandersnatch::Fr;

pub fn fq_modulus() -> BigUint {
    Fq::MODULUS.into()
}

pub fn fs_modulus() -> BigUint {
    Fs::MODULUS.into()
}

/// Parse a non-negative integer, given in decimal or as `0x`-prefixed hex.
pub fn parse_biguint(s: &str) -> Result<BigUint> {
    let s = s.trim();
    let parsed = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if h.is_empty() {
            return Err(Error::Parse(format!("empty hex literal {s:?}")));
        }
        BigUint::from_str_radix(h, 16)
    } else {
        BigUint::from_str_radix(s, 10)
    };
    parsed.map_err(|_| Error::Parse(format!("not an integer: {s:?}")))
}

pub fn fq_from_biguint(v: &BigUint) -> Result<Fq> {
    if *v >= fq_modulus() {
        return Err(Error::NonCanonical(format!("{v} >= field modulus")));
    }
    Ok(Fq::from_le_bytes_mod_order(&v.to_bytes_le()))
}

pub fn fq_from_str(s: &str) -> Result<Fq> {
    fq_from_biguint(&parse_biguint(s)?)
}

pub fn fq_to_biguint(x: &Fq) -> BigUint {
    x.into_bigint().into()
}

pub fn fq_to_dec(x: &Fq) -> String {
    fq_to_biguint(x).to_str_radix(10)
}

/// 32-byte big-endian encoding (the Solidity / EVM word encoding).
pub fn fq_to_be32(x: &Fq) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&x.into_bigint().to_bytes_be());
    out
}

pub fn fq_from_be32(b: &[u8]) -> Result<Fq> {
    if b.len() != 32 {
        return Err(Error::Invalid(format!("expected 32 bytes, got {}", b.len())));
    }
    fq_from_biguint(&BigUint::from_bytes_be(b))
}

pub fn fs_from_biguint(v: &BigUint) -> Result<Fs> {
    if *v >= fs_modulus() {
        return Err(Error::NonCanonical(format!("{v} >= subgroup order")));
    }
    Ok(Fs::from_le_bytes_mod_order(&v.to_bytes_le()))
}

pub fn fs_from_str(s: &str) -> Result<Fs> {
    fs_from_biguint(&parse_biguint(s)?)
}

pub fn fs_to_biguint(x: &Fs) -> BigUint {
    x.into_bigint().into()
}

pub fn fs_to_dec(x: &Fs) -> String {
    fs_to_biguint(x).to_str_radix(10)
}

pub fn fs_to_be32(x: &Fs) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&x.into_bigint().to_bytes_be());
    out
}

/// Reduce an arbitrary big-endian byte string mod r. Use it with at least 64 bytes of uniform input
/// (a "wide" reduction): the bias is then below 2^-260.
pub fn fs_from_wide_be(bytes: &[u8]) -> Fs {
    Fs::from_be_bytes_mod_order(bytes)
}

/// Reduce a circuit-field element mod r. Used for Fiat-Shamir challenges computed with the sponge: c·P == (c mod r)·P
/// for any P in the subgroup, which is exactly what the circuit computes with all 255 bits of c.
pub fn fs_from_fq(x: &Fq) -> Fs {
    Fs::from_le_bytes_mod_order(&x.into_bigint().to_bytes_le())
}

/// Embed a subgroup scalar into the circuit field (always possible: r < p).
pub fn fq_from_fs(x: &Fs) -> Fq {
    Fq::from_le_bytes_mod_order(&x.into_bigint().to_bytes_le())
}

/// A uniformly random non-zero scalar.
pub fn random_fs<R: RngCore + CryptoRng>(rng: &mut R) -> Fs {
    loop {
        let s = Fs::rand(rng);
        if !s.is_zero() {
            return s;
        }
    }
}

pub fn random_fq<R: RngCore + CryptoRng>(rng: &mut R) -> Fq {
    Fq::rand(rng)
}

/// Uniform integer below 2^bits (bits <= 256).
pub fn random_bits<R: RngCore + CryptoRng>(rng: &mut R, bits: u32) -> BigUint {
    assert!(bits > 0 && bits <= 256);
    let mut buf = [0u8; 32];
    rng.fill_bytes(&mut buf);
    let v = BigUint::from_bytes_be(&buf);
    v >> (256 - bits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params;

    #[test]
    fn moduli_match_params() {
        assert_eq!(fq_modulus().to_str_radix(10), params::FIELD_MODULUS);
        assert_eq!(fs_modulus().to_str_radix(10), params::SUBGROUP_ORDER);
        assert_eq!(fs_modulus().bits() as u32, params::SUBGROUP_ORDER_BITS);
    }

    #[test]
    fn strict_parsing() {
        let p = fq_modulus();
        assert!(fq_from_biguint(&(&p - 1u32)).is_ok());
        assert!(matches!(fq_from_biguint(&p), Err(Error::NonCanonical(_))));
        assert!(matches!(fs_from_biguint(&fs_modulus()), Err(Error::NonCanonical(_))));
        assert_eq!(fq_from_str("0x10").unwrap(), fq_from_str("16").unwrap());
        assert!(fq_from_str("0x").is_err());
        assert!(fq_from_str("-1").is_err());
        assert!(fq_from_str("12a").is_err());
    }

    #[test]
    fn be32_roundtrip() {
        let x = fq_from_str("123456789012345678901234567890").unwrap();
        assert_eq!(fq_from_be32(&fq_to_be32(&x)).unwrap(), x);
    }
}
