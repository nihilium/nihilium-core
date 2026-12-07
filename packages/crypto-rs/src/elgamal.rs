//! Exponential (additively homomorphic) EC-ElGamal over Bandersnatch, on 31-bit chunks.
//!
//! A 248-bit message is split into 8 chunks of 31 bits. Each chunk m_i is encrypted as
//!   eph_i = n_i·G,   c_i = m_i·G + n_i·pk
//! Adding two ciphertexts chunk-wise adds the plaintexts. Each chunk of a sum of two encryptions stays below 2^32,
//! the decoding range of `dlog::DlogTable`, and `combine_with_carry` folds the carries back into one integer.
use crate::curve::{self, Affine};
use crate::dlog::DlogTable;
use crate::field::{random_fs, Fs};
use crate::params::{DLOG_BITS_PER_CHUNK, DLOG_NUM_CHUNKS};
use crate::{Error, Result};
use num_bigint::BigUint;
use num_traits::{ToPrimitive, Zero};
use rand::{CryptoRng, RngCore};

pub const BITS_PER_CHUNK: u32 = DLOG_BITS_PER_CHUNK;
pub const NUM_CHUNKS: usize = DLOG_NUM_CHUNKS as usize;
/// Largest message bit length that fits the chunking (248).
pub const MESSAGE_BITS: u32 = DLOG_BITS_PER_CHUNK * DLOG_NUM_CHUNKS;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    pub ephemeral: Vec<Affine>,
    pub points: Vec<Affine>,
}

/// Split into exactly NUM_CHUNKS little-endian chunks of BITS_PER_CHUNK bits.
pub fn split(m: &BigUint) -> Result<Vec<u64>> {
    if m.bits() > MESSAGE_BITS as u64 {
        return Err(Error::OutOfRange(format!("message has {} bits, max {MESSAGE_BITS}", m.bits())));
    }
    let mask = BigUint::from((1u64 << BITS_PER_CHUNK) - 1);
    Ok((0..NUM_CHUNKS)
        .map(|i| ((m >> (i as u32 * BITS_PER_CHUNK)) & &mask).to_u64().unwrap())
        .collect())
}

/// Recombine chunks whose values may exceed BITS_PER_CHUNK (after homomorphic additions), propagating carries.
pub fn combine_with_carry(chunks: &[u64]) -> BigUint {
    let mut out = BigUint::zero();
    for (i, c) in chunks.iter().enumerate() {
        out += BigUint::from(*c) << (i as u32 * BITS_PER_CHUNK);
    }
    out
}

pub fn encode(m: u64) -> Affine {
    curve::mul_base(&Fs::from(m))
}

fn check_pk(pk: &Affine) -> Result<()> {
    if pk.is_zero() || !pk.is_on_curve() || !curve::in_subgroup(pk) {
        return Err(Error::InvalidPoint("HE public key must be a non-identity subgroup point".into()));
    }
    Ok(())
}

pub fn encrypt_chunks(chunks: &[u64], pk: &Affine, nonces: &[Fs]) -> Result<Ciphertext> {
    check_pk(pk)?;
    if chunks.len() != nonces.len() {
        return Err(Error::Invalid("one nonce per chunk".into()));
    }
    let mut ephemeral = Vec::with_capacity(chunks.len());
    let mut points = Vec::with_capacity(chunks.len());
    for (m, n) in chunks.iter().zip(nonces) {
        ephemeral.push(curve::mul_base(n));
        points.push(curve::add(&encode(*m), &curve::mul(pk, n)));
    }
    Ok(Ciphertext { ephemeral, points })
}

pub fn encrypt_with_nonces(m: &BigUint, pk: &Affine, nonces: &[Fs]) -> Result<Ciphertext> {
    encrypt_chunks(&split(m)?, pk, nonces)
}

/// Encrypt; returns the ciphertext and the nonces (secret, needed only for proofs about the encryption).
pub fn encrypt<R: RngCore + CryptoRng>(m: &BigUint, pk: &Affine, rng: &mut R) -> Result<(Ciphertext, Vec<Fs>)> {
    let nonces: Vec<Fs> = (0..NUM_CHUNKS).map(|_| random_fs(rng)).collect();
    Ok((encrypt_with_nonces(m, pk, &nonces)?, nonces))
}

pub fn add(a: &Ciphertext, b: &Ciphertext) -> Result<Ciphertext> {
    if a.points.len() != b.points.len() || a.ephemeral.len() != b.ephemeral.len() {
        return Err(Error::Invalid("ciphertexts have different chunk counts".into()));
    }
    Ok(Ciphertext {
        ephemeral: a.ephemeral.iter().zip(&b.ephemeral).map(|(x, y)| curve::add(x, y)).collect(),
        points: a.points.iter().zip(&b.points).map(|(x, y)| curve::add(x, y)).collect(),
    })
}

pub fn rerandomize(ct: &Ciphertext, pk: &Affine, z: &[Fs]) -> Result<Ciphertext> {
    check_pk(pk)?;
    if z.len() != ct.points.len() {
        return Err(Error::Invalid("one rerandomisation scalar per chunk".into()));
    }
    Ok(Ciphertext {
        ephemeral: ct.ephemeral.iter().zip(z).map(|(e, zi)| curve::add(e, &curve::mul_base(zi))).collect(),
        points: ct.points.iter().zip(z).map(|(c, zi)| curve::add(c, &curve::mul(pk, zi))).collect(),
    })
}

/// The encoded plaintext points m_i·G = c_i − sk·eph_i.
pub fn decrypt_points(sk: &Fs, ct: &Ciphertext) -> Result<Vec<Affine>> {
    if ct.points.len() != ct.ephemeral.len() {
        return Err(Error::Invalid("ciphertext/ephemeral length mismatch".into()));
    }
    Ok(ct.points.iter().zip(&ct.ephemeral).map(|(c, e)| curve::sub(c, &curve::mul(e, sk))).collect())
}

pub fn decrypt(sk: &Fs, ct: &Ciphertext, table: &DlogTable) -> Result<BigUint> {
    let pts = decrypt_points(sk, ct)?;
    let chunks = table.solve_all(&pts)?;
    Ok(combine_with_carry(&chunks))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::field::random_bits;
    use crate::keys::Keypair;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::sync::OnceLock;

    pub(crate) fn table() -> &'static DlogTable {
        static T: OnceLock<DlogTable> = OnceLock::new();
        T.get_or_init(|| DlogTable::new(16, 32))
    }

    #[test]
    fn split_combine() {
        let m: BigUint = (BigUint::from(1u32) << 248u32) - 1u32;
        let c = split(&m).unwrap();
        assert_eq!(c.len(), 8);
        assert!(c.iter().all(|x| *x == (1 << 31) - 1));
        assert_eq!(combine_with_carry(&c), m);
        assert!(split(&(BigUint::from(1u32) << 248)).is_err());
        assert_eq!(split(&BigUint::zero()).unwrap(), vec![0; 8]);
        // carries: chunk 0 = 2^31 carries into chunk 1
        assert_eq!(combine_with_carry(&[1 << 31, 0]), BigUint::from(1u64 << 31));
    }

    #[test]
    fn homomorphic_roundtrip_with_boundaries() {
        let mut rng = ChaCha20Rng::seed_from_u64(11);
        let kp = Keypair::generate(&mut rng);
        let max: BigUint = (BigUint::from(1u32) << 248u32) - 1u32;
        for (a, b) in [
            (max.clone(), max.clone()),
            (BigUint::zero(), BigUint::zero()),
            (random_bits(&mut rng, 248), random_bits(&mut rng, 248)),
        ] {
            let (ca, _) = encrypt(&a, &kp.pk, &mut rng).unwrap();
            let (cb, _) = encrypt(&b, &kp.pk, &mut rng).unwrap();
            assert_eq!(decrypt(&kp.sk, &ca, table()).unwrap(), a);
            let sum = add(&ca, &cb).unwrap();
            assert_eq!(decrypt(&kp.sk, &sum, table()).unwrap(), &a + &b);
            let z: Vec<Fs> = (0..NUM_CHUNKS).map(|_| random_fs(&mut rng)).collect();
            let rr = rerandomize(&sum, &kp.pk, &z).unwrap();
            assert_ne!(rr, sum);
            assert_eq!(decrypt(&kp.sk, &rr, table()).unwrap(), &a + &b);
        }
    }

    #[test]
    fn rejects_bad_keys_and_wrong_key_fails() {
        let mut rng = ChaCha20Rng::seed_from_u64(12);
        let kp = Keypair::generate(&mut rng);
        let m = BigUint::from(5u32);
        assert!(encrypt(&m, &curve::identity(), &mut rng).is_err());
        let pt = curve::Affine::new_unchecked(-kp.pk.x, -kp.pk.y);
        assert!(encrypt(&m, &pt, &mut rng).is_err());
        let (ct, _) = encrypt(&random_bits(&mut rng, 248), &kp.pk, &mut rng).unwrap();
        let other = Keypair::generate(&mut rng);
        assert!(decrypt(&other.sk, &ct, table()).is_err(), "wrong key decodes to out-of-range points");
    }
}
