//! arkworks Groth16 prover that consumes the existing snarkjs/circom artifacts unchanged:
//! the `.zkey` from the trusted setup and the `.wtns` produced by the circom witness wasm.
//! Output is shaped exactly like `snarkjs.groth16.fullProve` so callers need no changes.
pub mod arkkey;
pub mod qap;
pub mod wtns;
pub mod zkey;

#[cfg(target_arch = "wasm32")]
mod wasm;

use ark_bn254::{Bn254, Fr};
use ark_ff::{BigInteger, PrimeField, UniformRand};
use ark_groth16::{Groth16, Proof};
use num_bigint::BigUint;
use serde_json::json;

pub use qap::CircomReduction;
pub use zkey::{read_zkey, ZKey};

/// Loads a proving key from either a snarkjs `.zkey` or the native format in `arkkey`.
pub fn read_any_key(bytes: &[u8]) -> Result<ZKey, String> {
    if arkkey::is_ark_key(bytes) {
        arkkey::read_ark_key(bytes).map_err(|e| format!("invalid ark key: {e}"))
    } else {
        read_zkey(bytes).map_err(|e| format!("invalid zkey: {e}"))
    }
}

/// Proves with the given full witness (`witness[0] == 1`, then public signals, then private).
/// Returns the proof and the public signals `witness[1..=n_public]`.
pub fn prove(zkey: &ZKey, witness: &[Fr]) -> Result<(Proof<Bn254>, Vec<Fr>), String> {
    if witness.len() != zkey.n_vars {
        return Err(format!(
            "witness has {} elements, zkey expects {}",
            witness.len(),
            zkey.n_vars
        ));
    }
    let mut rng = rand::rngs::OsRng;
    let r = Fr::rand(&mut rng);
    let s = Fr::rand(&mut rng);
    let proof = Groth16::<Bn254, CircomReduction>::create_proof_with_reduction_and_matrices(
        &zkey.pk,
        r,
        s,
        &zkey.matrices,
        zkey.matrices.num_instance_variables,
        zkey.matrices.num_constraints,
        witness,
    )
    .map_err(|e| e.to_string())?;
    Ok((proof, witness[1..=zkey.n_public].to_vec()))
}

fn dec<F: PrimeField>(f: &F) -> String {
    BigUint::from_bytes_le(&f.into_bigint().to_bytes_le()).to_string()
}

/// `{ proof, publicSignals }` exactly as `snarkjs.groth16.fullProve` returns it:
/// decimal strings, projective "1" coordinates, Fq2 as [c0 (real), c1 (imaginary)].
pub fn to_snarkjs_json(proof: &Proof<Bn254>, public_signals: &[Fr]) -> serde_json::Value {
    json!({
        "proof": {
            "pi_a": [dec(&proof.a.x), dec(&proof.a.y), "1"],
            "pi_b": [
                [dec(&proof.b.x.c0), dec(&proof.b.x.c1)],
                [dec(&proof.b.y.c0), dec(&proof.b.y.c1)],
                ["1", "0"]
            ],
            "pi_c": [dec(&proof.c.x), dec(&proof.c.y), "1"],
            "protocol": "groth16",
            "curve": "bn128"
        },
        "publicSignals": public_signals.iter().map(dec).collect::<Vec<_>>()
    })
}

/// `prove` with caller-chosen blinding factors `r`, `s` (snarkjs draws the same two, in that
/// order). Only for reproducing a proof bit for bit: two proofs sharing `r`, `s` leak the witness.
// Kept below everything else on purpose: panic messages embed line numbers, so code added above
// would change the browser wasm builds that are pinned on IPFS (ark_prover*.wasm). For the same
// reason it only exists with the `fixed-randomness` feature (the Node build).
#[cfg(feature = "fixed-randomness")]
pub fn prove_with_randomness(zkey: &ZKey, witness: &[Fr], r: Fr, s: Fr) -> Result<(Proof<Bn254>, Vec<Fr>), String> {
    if witness.len() != zkey.n_vars {
        return Err(format!("witness has {} elements, zkey expects {}", witness.len(), zkey.n_vars));
    }
    let proof = Groth16::<Bn254, CircomReduction>::create_proof_with_reduction_and_matrices(
        &zkey.pk,
        r,
        s,
        &zkey.matrices,
        zkey.matrices.num_instance_variables,
        zkey.matrices.num_constraints,
        witness,
    )
    .map_err(|e| e.to_string())?;
    Ok((proof, witness[1..=zkey.n_public].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_groth16::prepare_verifying_key;
    use std::path::PathBuf;

    fn artifact(rel: &str) -> Option<Vec<u8>> {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join(rel);
        std::fs::read(&p).ok()
    }

    fn roundtrip(circuit: &str, expected_public: usize) {
        let zkey_path = format!("zkp-circuits/circom-circuits/build/{circuit}/groth16_pkey.zkey");
        let wtns_path = format!("zkp-circuits/bench/fixtures/{circuit}.wtns");
        let (Some(zk), Some(wt)) = (artifact(&zkey_path), artifact(&wtns_path)) else {
            eprintln!("skipping {circuit}: build artifacts or fixtures missing");
            return;
        };
        let zkey = read_zkey(&zk).expect("zkey parses");
        assert_eq!(zkey.n_public, expected_public);
        let witness = wtns::read_wtns(&wt).expect("wtns parses");
        let (proof, public) = prove(&zkey, &witness).expect("proves");
        let pvk = prepare_verifying_key(&zkey.pk.vk);
        assert!(Groth16::<Bn254, CircomReduction>::verify_proof(&pvk, &proof, &public).unwrap());
        let mut bad = public.clone();
        bad[0] += Fr::from(1u64);
        assert!(!Groth16::<Bn254, CircomReduction>::verify_proof(&pvk, &proof, &bad).unwrap());
    }

    #[test]
    fn ark_key_roundtrip() {
        let zkey_path = "zkp-circuits/circom-circuits/build/opening_proof/groth16_pkey.zkey";
        let wtns_path = "zkp-circuits/bench/fixtures/opening_proof.wtns";
        let (Some(zk), Some(wt)) = (artifact(zkey_path), artifact(wtns_path)) else {
            eprintln!("skipping ark_key_roundtrip: build artifacts or fixtures missing");
            return;
        };
        let zkey = read_zkey(&zk).unwrap();
        let witness = wtns::read_wtns(&wt).unwrap();
        for compress in [false, true] {
            let bytes = arkkey::write_ark_key(&zkey, compress).unwrap();
            let back = read_any_key(&bytes).unwrap();
            assert_eq!(back.pk, zkey.pk);
            assert_eq!(back.matrices.a, zkey.matrices.a);
            assert_eq!(back.matrices.b, zkey.matrices.b);
            let (proof, public) = prove(&back, &witness).unwrap();
            let pvk = prepare_verifying_key(&zkey.pk.vk);
            assert!(Groth16::<Bn254, CircomReduction>::verify_proof(&pvk, &proof, &public).unwrap());
        }
    }

    #[test]
    fn hash_tie_roundtrip() {
        roundtrip("hash_tie", 2);
    }

    #[test]
    fn opening_proof_roundtrip() {
        roundtrip("opening_proof", 11);
    }
}
