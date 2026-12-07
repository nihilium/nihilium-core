//! Chaum-Pedersen DLEQ proofs, used to attribute partial decryptions.
//!
//! A processor holding sk publishes D = sk·ek for an ElGamal ephemeral key ek, with a proof that
//! dlog_G(pk) == dlog_ek(D). The partial can then be attributed to the registered pk, which makes it slashable
//! (whitepaper §7.2, §8.2). Attribution composes linearly: a partial made with Σ sk_i attributes to Σ pk_i.
//!
//! Challenge: c = SHA-512(dleq tag ‖ B1 ‖ P1 ‖ B2 ‖ P2 ‖ A1 ‖ A2) mod r, a wide reduction with 64-byte points.
use crate::curve::{self, Affine};
use crate::field::{fs_from_str, fs_from_wide_be, fs_to_dec, random_fs, Fs};
use crate::params::tag;
use crate::Result;
use ark_ff::Zero;
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DleqProof {
    pub c: Fs,
    pub z: Fs,
}

fn challenge(points: [&Affine; 6]) -> Fs {
    let mut h = Sha512::new();
    h.update(tag::DLEQ.as_bytes());
    for p in points {
        h.update(curve::to_bytes(p));
    }
    fs_from_wide_be(&h.finalize())
}

fn valid(p: &Affine) -> bool {
    p.is_on_curve() && curve::in_subgroup(p)
}

/// Prove that P1 = x·B1 and P2 = x·B2 for the same x.
pub fn prove<R: RngCore + CryptoRng>(x: &Fs, b1: &Affine, b2: &Affine, rng: &mut R) -> DleqProof {
    let p1 = curve::mul(b1, x);
    let p2 = curve::mul(b2, x);
    let v = random_fs(rng);
    let a1 = curve::mul(b1, &v);
    let a2 = curve::mul(b2, &v);
    let c = challenge([b1, &p1, b2, &p2, &a1, &a2]);
    DleqProof { c, z: v + c * x }
}

pub fn verify(b1: &Affine, p1: &Affine, b2: &Affine, p2: &Affine, proof: &DleqProof) -> bool {
    if ![b1, p1, b2, p2].iter().all(|p| valid(p)) || b1.is_zero() || b2.is_zero() {
        return false;
    }
    if proof.c.is_zero() || proof.z.is_zero() {
        return false;
    }
    let a1 = curve::sub(&curve::mul(b1, &proof.z), &curve::mul(p1, &proof.c));
    let a2 = curve::sub(&curve::mul(b2, &proof.z), &curve::mul(p2, &proof.c));
    challenge([b1, p1, b2, p2, &a1, &a2]) == proof.c
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributablePartial {
    pub d: Affine,
    pub proof: DleqProof,
}

/// D = sk·ek with a proof that binds D to pk = sk·G. `sk` may be a sum of keys (a layer-stripping partial).
pub fn prove_partial<R: RngCore + CryptoRng>(sk: &Fs, ek: &Affine, rng: &mut R) -> AttributablePartial {
    AttributablePartial { d: curve::mul(ek, sk), proof: prove(sk, &curve::generator(), ek, rng) }
}

pub fn attribute_partial(pk: &Affine, ek: &Affine, partial: &AttributablePartial) -> bool {
    verify(&curve::generator(), pk, ek, &partial.d, &partial.proof)
}

/// Which subset of the candidate keys produced a combined partial. Exponential in the number of candidates
/// (2^n subsets), so it is capped at `max_candidates`.
pub fn attribute_combined(
    candidates: &[Affine],
    ek: &Affine,
    partial: &AttributablePartial,
    min_size: usize,
    max_candidates: usize,
) -> Result<Option<Vec<usize>>> {
    let n = candidates.len();
    if n > max_candidates || n >= 32 {
        return Err(crate::Error::Invalid(format!("{n} candidates exceeds max_candidates={max_candidates}")));
    }
    for mask in 1u32..(1u32 << n) {
        let idx: Vec<usize> = (0..n).filter(|i| mask & (1 << i) != 0).collect();
        if idx.len() < min_size.max(1) {
            continue;
        }
        let sum = idx.iter().skip(1).fold(candidates[idx[0]], |acc, &i| curve::add(&acc, &candidates[i]));
        if attribute_partial(&sum, ek, partial) {
            return Ok(Some(idx));
        }
    }
    Ok(None)
}

/// Transport form: D as a 64-byte point hex, c and z as decimal strings.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SerializedPartial {
    #[serde(rename = "D")]
    pub d: String,
    pub c: String,
    pub z: String,
}

impl SerializedPartial {
    pub fn from_partial(p: &AttributablePartial) -> Self {
        SerializedPartial { d: curve::to_hex(&p.d), c: fs_to_dec(&p.proof.c), z: fs_to_dec(&p.proof.z) }
    }

    pub fn to_partial(&self) -> Result<AttributablePartial> {
        Ok(AttributablePartial {
            d: curve::from_hex(&self.d)?,
            proof: DleqProof { c: fs_from_str(&self.c)?, z: fs_from_str(&self.z)? },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Keypair;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn partial_attribution() {
        let mut rng = ChaCha20Rng::seed_from_u64(31);
        let kp = Keypair::generate(&mut rng);
        let ek = curve::mul_base(&random_fs(&mut rng));
        let part = prove_partial(&kp.sk, &ek, &mut rng);
        assert!(attribute_partial(&kp.pk, &ek, &part));
        // wrong key / wrong ek / wrong D / tampered proof
        let other = Keypair::generate(&mut rng);
        assert!(!attribute_partial(&other.pk, &ek, &part));
        assert!(!attribute_partial(&kp.pk, &curve::add(&ek, &curve::generator()), &part));
        let mut bad = part.clone();
        bad.d = curve::add(&bad.d, &curve::generator());
        assert!(!attribute_partial(&kp.pk, &ek, &bad));
        let mut bad = part.clone();
        bad.proof.z += Fs::from(1u64);
        assert!(!attribute_partial(&kp.pk, &ek, &bad));
        // D outside the subgroup
        let mut bad = part.clone();
        bad.d = curve::Affine::new_unchecked(-part.d.x, -part.d.y);
        assert!(!attribute_partial(&kp.pk, &ek, &bad));
        // serialization
        let s = SerializedPartial::from_partial(&part);
        assert_eq!(s.to_partial().unwrap(), part);
    }

    #[test]
    fn combined_attribution() {
        let mut rng = ChaCha20Rng::seed_from_u64(32);
        let keys: Vec<Keypair> = (0..5).map(|_| Keypair::generate(&mut rng)).collect();
        let ek = curve::mul_base(&random_fs(&mut rng));
        let sum_sk = keys[0].sk + keys[2].sk + keys[3].sk;
        let part = prove_partial(&sum_sk, &ek, &mut rng);
        let pks: Vec<Affine> = keys.iter().map(|k| k.pk).collect();
        assert_eq!(attribute_combined(&pks, &ek, &part, 1, 20).unwrap(), Some(vec![0, 2, 3]));
        assert_eq!(attribute_combined(&pks[..2], &ek, &part, 1, 20).unwrap(), None);
        assert!(attribute_combined(&pks, &ek, &part, 1, 4).is_err());
    }
}
