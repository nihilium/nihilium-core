//! Schnorr signatures over Bandersnatch with a Poseidon2 challenge. These replace the previous EdDSA signatures.
//!
//!   c = Sponge(SCHNORR_CHALLENGE; R.x, R.y, A.x, A.y, m)          (a circuit field element)
//!   s = k + (c mod r)·sk  (mod r)
//!   verify:  A, R in the subgroup, A != O, s < r, and s·G == R + c·A
//!
//! The circuit decomposes c into exactly 255 strict bits and multiplies A by that integer. Since A has order r,
//! this equals (c mod r)·A. The nonce is hedged: HKDF over the secret key, the message and 32 fresh random bytes.
//! It stays unpredictable if either the RNG or the key is good.
use crate::curve::{self, Affine};
use crate::field::{fq_to_be32, fs_from_fq, fs_from_wide_be, fs_to_be32, Fq, Fs};
use crate::params::{domain, tag};
use crate::poseidon2;
use crate::{Error, Result};
use ark_ff::Zero;
use hkdf::Hkdf;
use rand::{CryptoRng, RngCore};
use sha2::Sha512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub r: Affine,
    pub s: Fs,
}

/// The challenge as a circuit field element, the value the circuit computes.
pub fn challenge(r: &Affine, a: &Affine, m: &Fq) -> Fq {
    let (rx, ry) = curve::xy(r);
    let (ax, ay) = curve::xy(a);
    poseidon2::hash_unchecked(domain::SCHNORR_CHALLENGE, &[rx, ry, ax, ay, *m])
}

fn nonce(sk: &Fs, m: &Fq, aux: &[u8; 32]) -> Fs {
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(&fs_to_be32(sk));
    ikm.extend_from_slice(aux);
    let hk = Hkdf::<Sha512>::new(Some(tag::SCHNORR_NONCE.as_bytes()), &ikm);
    for counter in 0u8..=255 {
        let mut info = fq_to_be32(m).to_vec();
        info.push(counter);
        let mut okm = [0u8; 64];
        hk.expand(&info, &mut okm).expect("valid length");
        let k = fs_from_wide_be(&okm);
        if !k.is_zero() {
            return k;
        }
    }
    unreachable!()
}

/// Sign with fixed auxiliary randomness; used for deterministic test vectors.
pub fn sign_with_aux(sk: &Fs, m: &Fq, aux: &[u8; 32]) -> Result<Signature> {
    if sk.is_zero() {
        return Err(Error::Invalid("zero signing key".into()));
    }
    let pk = curve::mul_base(sk);
    let k = nonce(sk, m, aux);
    let r = curve::mul_base(&k);
    let c = fs_from_fq(&challenge(&r, &pk, m));
    Ok(Signature { r, s: k + c * sk })
}

pub fn sign<R: RngCore + CryptoRng>(sk: &Fs, m: &Fq, rng: &mut R) -> Result<Signature> {
    let mut aux = [0u8; 32];
    rng.fill_bytes(&mut aux);
    sign_with_aux(sk, m, &aux)
}

/// Verify a signature. Points are assumed to come from `curve::point_from_xy` (on the curve and in the subgroup).
/// The checks are repeated here so a hand-built `Affine` cannot get around them.
pub fn verify(pk: &Affine, m: &Fq, sig: &Signature) -> bool {
    if pk.is_zero() || !pk.is_on_curve() || !curve::in_subgroup(pk) {
        return false;
    }
    if !sig.r.is_on_curve() || !curve::in_subgroup(&sig.r) {
        return false;
    }
    let c = fs_from_fq(&challenge(&sig.r, pk, m));
    curve::mul_base(&sig.s) == curve::add(&sig.r, &curve::mul(pk, &c))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::{fs_modulus, random_fq};
    use crate::keys::Keypair;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn sign_verify_and_negatives() {
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let kp = Keypair::generate(&mut rng);
        let m = random_fq(&mut rng);
        let sig = sign(&kp.sk, &m, &mut rng).unwrap();
        assert!(verify(&kp.pk, &m, &sig));

        // wrong message
        assert!(!verify(&kp.pk, &(m + Fq::from(1u64)), &sig));
        // wrong key
        let other = Keypair::generate(&mut rng);
        assert!(!verify(&other.pk, &m, &sig));
        // s + 1
        let bad = Signature { r: sig.r, s: sig.s + Fs::from(1u64) };
        assert!(!verify(&kp.pk, &m, &bad));
        // R outside the subgroup (R + T)
        let rt = curve::Affine::new_unchecked(-sig.r.x, -sig.r.y);
        assert!(!verify(&kp.pk, &m, &Signature { r: rt, s: sig.s }));
        // A outside the subgroup (A + T) and the identity
        let at = curve::Affine::new_unchecked(-kp.pk.x, -kp.pk.y);
        assert!(!verify(&at, &m, &sig));
        assert!(!verify(&curve::identity(), &m, &sig));
        // s is reduced mod r by construction: its integer value is below r
        assert!(crate::field::fs_to_biguint(&sig.s) < fs_modulus());
    }

    #[test]
    fn nonce_is_hedged() {
        let mut rng = ChaCha20Rng::seed_from_u64(8);
        let kp = Keypair::generate(&mut rng);
        let m = Fq::from(42u64);
        let a = sign_with_aux(&kp.sk, &m, &[1u8; 32]).unwrap();
        let b = sign_with_aux(&kp.sk, &m, &[2u8; 32]).unwrap();
        assert_ne!(a.r, b.r);
        assert_eq!(a, sign_with_aux(&kp.sk, &m, &[1u8; 32]).unwrap());
        assert!(verify(&kp.pk, &m, &a) && verify(&kp.pk, &m, &b));
    }
}
