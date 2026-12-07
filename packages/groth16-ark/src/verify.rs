//! Groth16 verification from the EIP-2537 proof bytes. The same checks as the Solidity verifier: proof length,
//! encoding, curve and subgroup membership, public-input count, and public inputs below r.
use crate::{eip2537, fr_from_str, Curve, Fr};
use ark_groth16::{prepare_verifying_key, Groth16, PreparedVerifyingKey, VerifyingKey};

pub fn verify(vk: &VerifyingKey<Curve>, proof: &[u8], public: &[Fr]) -> Result<bool, String> {
    verify_with(&prepare_verifying_key(vk), proof, public)
}

/// `verify` against a key that was prepared once (the pairing with alpha·beta precomputed).
pub fn verify_with(pvk: &PreparedVerifyingKey<Curve>, proof: &[u8], public: &[Fr]) -> Result<bool, String> {
    if public.len() + 1 != pvk.vk.gamma_abc_g1.len() {
        return Ok(false);
    }
    let Ok(proof) = eip2537::proof_from_bytes(proof) else { return Ok(false) };
    Groth16::<Curve>::verify_proof(pvk, &proof, public).map_err(|e| e.to_string())
}

/// Public inputs as decimal or hex strings; anything malformed or >= r makes the result false.
pub fn verify_strs(vk: &VerifyingKey<Curve>, proof: &[u8], public: &[String]) -> bool {
    verify_prepared(&prepare_verifying_key(vk), proof, public)
}

/// `verify_strs` against a prepared key.
pub fn verify_prepared(pvk: &PreparedVerifyingKey<Curve>, proof: &[u8], public: &[String]) -> bool {
    let Ok(public) = public.iter().map(|s| fr_from_str(s)).collect::<Result<Vec<_>, _>>() else { return false };
    verify_with(pvk, proof, &public).unwrap_or(false)
}
