//! EIP-2537 encodings, the canonical wire format for proofs.
//!
//! - Fp: 64 bytes, 16 zero bytes followed by the 48-byte big-endian value (which must be < p).
//! - G1: x ‖ y (128 bytes). G2: x.c0 ‖ x.c1 ‖ y.c0 ‖ y.c1 (256 bytes). The point at infinity is all zeros.
//! - Groth16 proof: A (G1) ‖ B (G2) ‖ C (G1) = 512 bytes.
//!
//! Decoding is strict: zero padding, canonical coordinates, on the curve, and in the prime-order subgroup.
use crate::{Curve, Fq, G1Affine, G2Affine};
use ark_bls12_381::Fq2;
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::Proof;
use num_bigint::BigUint;

pub const FP_BYTES: usize = 64;
pub const G1_BYTES: usize = 128;
pub const G2_BYTES: usize = 256;
pub const PROOF_BYTES: usize = 512;

pub fn fp_to_bytes(x: &Fq) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[16..].copy_from_slice(&x.into_bigint().to_bytes_be());
    out
}

pub fn fp_from_bytes(b: &[u8]) -> Result<Fq, String> {
    if b.len() != FP_BYTES {
        return Err("Fp element must be 64 bytes".into());
    }
    if b[..16].iter().any(|&x| x != 0) {
        return Err("Fp element has non-zero padding".into());
    }
    let v = BigUint::from_bytes_be(&b[16..]);
    if v >= Fq::MODULUS.into() {
        return Err("Fp element is not canonical".into());
    }
    Ok(Fq::from_be_bytes_mod_order(&b[16..]))
}

pub fn g1_to_bytes(p: &G1Affine) -> [u8; 128] {
    let mut out = [0u8; 128];
    if let Some((x, y)) = p.xy() {
        out[..64].copy_from_slice(&fp_to_bytes(&x));
        out[64..].copy_from_slice(&fp_to_bytes(&y));
    }
    out
}

pub fn g1_from_bytes(b: &[u8]) -> Result<G1Affine, String> {
    if b.len() != G1_BYTES {
        return Err("G1 point must be 128 bytes".into());
    }
    if b.iter().all(|&x| x == 0) {
        return Ok(G1Affine::zero());
    }
    let p = G1Affine::new_unchecked(fp_from_bytes(&b[..64])?, fp_from_bytes(&b[64..])?);
    if !p.is_on_curve() {
        return Err("G1 point not on curve".into());
    }
    if !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err("G1 point not in the subgroup".into());
    }
    Ok(p)
}

pub fn g2_to_bytes(p: &G2Affine) -> [u8; 256] {
    let mut out = [0u8; 256];
    if let Some((x, y)) = p.xy() {
        out[..64].copy_from_slice(&fp_to_bytes(&x.c0));
        out[64..128].copy_from_slice(&fp_to_bytes(&x.c1));
        out[128..192].copy_from_slice(&fp_to_bytes(&y.c0));
        out[192..].copy_from_slice(&fp_to_bytes(&y.c1));
    }
    out
}

pub fn g2_from_bytes(b: &[u8]) -> Result<G2Affine, String> {
    if b.len() != G2_BYTES {
        return Err("G2 point must be 256 bytes".into());
    }
    if b.iter().all(|&x| x == 0) {
        return Ok(G2Affine::zero());
    }
    let x = Fq2::new(fp_from_bytes(&b[..64])?, fp_from_bytes(&b[64..128])?);
    let y = Fq2::new(fp_from_bytes(&b[128..192])?, fp_from_bytes(&b[192..])?);
    let p = G2Affine::new_unchecked(x, y);
    if !p.is_on_curve() {
        return Err("G2 point not on curve".into());
    }
    if !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err("G2 point not in the subgroup".into());
    }
    Ok(p)
}

pub fn proof_to_bytes(p: &Proof<Curve>) -> [u8; PROOF_BYTES] {
    let mut out = [0u8; PROOF_BYTES];
    out[..128].copy_from_slice(&g1_to_bytes(&p.a));
    out[128..384].copy_from_slice(&g2_to_bytes(&p.b));
    out[384..].copy_from_slice(&g1_to_bytes(&p.c));
    out
}

pub fn proof_from_bytes(b: &[u8]) -> Result<Proof<Curve>, String> {
    if b.len() != PROOF_BYTES {
        return Err(format!("proof must be {PROOF_BYTES} bytes, got {}", b.len()));
    }
    Ok(Proof { a: g1_from_bytes(&b[..128])?, b: g2_from_bytes(&b[128..384])?, c: g1_from_bytes(&b[384..])? })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ec::CurveGroup;
    use ark_ff::UniformRand;
    use rand::SeedableRng;

    #[test]
    fn roundtrip_and_rejections() {
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(9);
        let a = ark_bls12_381::G1Projective::rand(&mut rng).into_affine();
        let b = ark_bls12_381::G2Projective::rand(&mut rng).into_affine();
        let c = ark_bls12_381::G1Projective::rand(&mut rng).into_affine();
        let proof = Proof::<Curve> { a, b, c };
        let bytes = proof_to_bytes(&proof);
        assert_eq!(proof_from_bytes(&bytes).unwrap(), proof);
        assert!(proof_from_bytes(&bytes[..511]).is_err());
        // non-zero padding
        let mut bad = bytes;
        bad[0] = 1;
        assert!(proof_from_bytes(&bad).is_err());
        // off curve
        let mut bad = bytes;
        bad[127] ^= 1;
        assert!(proof_from_bytes(&bad).is_err());
        // swapped G2 c0/c1 is (almost surely) not on the twist
        let mut bad = bytes;
        let (x0, x1) = (bytes[128..192].to_vec(), bytes[192..256].to_vec());
        bad[128..192].copy_from_slice(&x1);
        bad[192..256].copy_from_slice(&x0);
        assert!(proof_from_bytes(&bad).is_err());
        // infinity
        assert!(g1_from_bytes(&[0u8; 128]).unwrap().is_zero());
        // p itself is not canonical
        let mut fp = [0u8; 64];
        fp[16..].copy_from_slice(&BigUint::from(Fq::MODULUS).to_bytes_be());
        assert!(fp_from_bytes(&fp).is_err());
    }
}
