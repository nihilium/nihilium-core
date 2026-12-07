//! arkworks Groth16 toolchain on BLS12-381 for circom circuits. It replaces snarkjs entirely:
//!
//! - `r1cs`: read the circom `.r1cs` (the constraint matrices);
//! - `setup`: arkworks key generation over those matrices (`ark-setup dev`, deterministic and INSECURE for now);
//! - `arkkey`: the proving-key (`.arkkey`) and verifying-key (`.arkvk`) file formats;
//! - `prove` / `wtns`: prove from a circom witness;
//! - `eip2537`: the 512-byte proof encoding the EVM precompiles use, which is the proof format everywhere;
//! - `verify`: native and wasm verification;
//! - `solidity`: the on-chain verifier generator (`vk2sol`).
//!
//! circom is only the compiler (`--prime bls12381`). The QAP is arkworks' standard libsnark reduction (see `qap`).
pub mod arkkey;
pub mod ceremony;
pub mod eip2537;
pub mod qap;
pub mod r1cs;
pub mod setup;
pub mod solidity;
pub mod verify;
pub mod wtns;

#[cfg(all(target_arch = "wasm32", feature = "wasm-bindings"))]
mod wasm;

use ark_ff::{BigInteger, PrimeField, UniformRand};
use ark_groth16::{Groth16, Proof};
use qap::MatrixReduction;
use num_bigint::BigUint;
use serde_json::json;

pub type Curve = ark_bls12_381::Bls12_381;
pub type Fr = ark_bls12_381::Fr;
pub type Fq = ark_bls12_381::Fq;
pub type G1Affine = ark_bls12_381::G1Affine;
pub type G2Affine = ark_bls12_381::G2Affine;

/// Curve id stored in key files: 1 = BLS12-381. (The retired v1 key files were BN254.)
pub const CURVE_ID: u8 = 1;

/// Re-exported so embedders (crypto-rs) can name the key types without a second dependency.
pub use ark_groth16;
pub use arkkey::{read_ark_key, read_ark_vk, write_ark_key, write_ark_vk, ProvingArtifact, VerifyingArtifact};

/// Parse a canonical scalar-field element (decimal or 0x-hex). Values >= r are rejected, not reduced.
pub fn fr_from_str(s: &str) -> Result<Fr, String> {
    let s = s.trim();
    let n = if let Some(h) = s.strip_prefix("0x") {
        BigUint::parse_bytes(h.as_bytes(), 16)
    } else {
        BigUint::parse_bytes(s.as_bytes(), 10)
    }
    .ok_or_else(|| format!("not an integer: {s:?}"))?;
    if n >= Fr::MODULUS.into() {
        return Err(format!("{s} is not below the BLS12-381 scalar field modulus"));
    }
    Ok(Fr::from_le_bytes_mod_order(&n.to_bytes_le()))
}

pub fn fr_to_dec(f: &Fr) -> String {
    BigUint::from_bytes_le(&f.into_bigint().to_bytes_le()).to_string()
}

fn check_witness(key: &ProvingArtifact, witness: &[Fr]) -> Result<(), String> {
    if witness.len() != key.n_vars {
        return Err(format!("witness has {} elements, key expects {}", witness.len(), key.n_vars));
    }
    Ok(())
}

/// Prove with the full witness in circom wire order (`witness[0] == 1`, then public signals, then private).
/// Returns the proof and the public signals `witness[1..=n_public]`.
pub fn prove(key: &ProvingArtifact, witness: &[Fr]) -> Result<(Proof<Curve>, Vec<Fr>), String> {
    let mut rng = rand::rngs::OsRng;
    let r = Fr::rand(&mut rng);
    let s = Fr::rand(&mut rng);
    prove_inner(key, witness, r, s)
}

fn prove_inner(key: &ProvingArtifact, witness: &[Fr], r: Fr, s: Fr) -> Result<(Proof<Curve>, Vec<Fr>), String> {
    check_witness(key, witness)?;
    let proof = Groth16::<Curve, MatrixReduction>::create_proof_with_reduction_and_matrices(
        &key.pk,
        r,
        s,
        &key.matrices,
        key.matrices.num_instance_variables,
        key.matrices.num_constraints,
        witness,
    )
    .map_err(|e| e.to_string())?;
    Ok((proof, witness[1..=key.n_public].to_vec()))
}

/// `{ proof: "0x…" (512-byte EIP-2537 encoding), publicSignals: [decimal…] }`
pub fn proof_json(proof: &Proof<Curve>, public_signals: &[Fr]) -> serde_json::Value {
    json!({
        "proof": format!("0x{}", hex::encode(eip2537::proof_to_bytes(proof))),
        "publicSignals": public_signals.iter().map(fr_to_dec).collect::<Vec<_>>(),
    })
}

/// `prove` with caller-chosen blinding factors, to compare the wasm and native provers bit for bit. Two proofs that
/// share `r`, `s` leak the witness, so this exists only with the `fixed-randomness` feature (Node test builds).
#[cfg(feature = "fixed-randomness")]
pub fn prove_with_randomness(key: &ProvingArtifact, witness: &[Fr], r: Fr, s: Fr) -> Result<(Proof<Curve>, Vec<Fr>), String> {
    prove_inner(key, witness, r, s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r1cs::tests::{cubic, cubic_witness};

    #[test]
    fn prove_verify_synthetic() {
        let key = setup::dev_setup(&cubic(), [7u8; 32], 1).unwrap();
        let w = cubic_witness(3);
        let (proof, public) = prove(&key, &w).unwrap();
        assert_eq!(public, vec![Fr::from(35u64)]);
        let bytes = eip2537::proof_to_bytes(&proof);
        assert!(verify::verify(&key.pk.vk, &bytes, &public).unwrap());
        assert!(!verify::verify(&key.pk.vk, &bytes, &[Fr::from(36u64)]).unwrap());
        // wrong witness length
        assert!(prove(&key, &w[..4]).is_err());
        // a witness that violates a constraint does not give a valid proof
        let mut bad = w.clone();
        bad[3] += Fr::from(1u64);
        if let Ok((p, pubs)) = prove(&key, &bad) {
            assert!(!verify::verify(&key.pk.vk, &eip2537::proof_to_bytes(&p), &pubs).unwrap());
        }
    }

    #[test]
    fn strict_scalars() {
        assert!(fr_from_str("52435875175126190479447740508185965837690552500527637822603658699938581184513").is_err());
        assert_eq!(fr_from_str("0x10").unwrap(), Fr::from(16u64));
    }
}
