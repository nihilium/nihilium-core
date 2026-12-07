//! wasm-bindgen surface. The proving key is parsed once into an `ArkProver` handle that lives in wasm memory, so
//! each `prove()` only pays for copying the witness and computing the proof.
use wasm_bindgen::prelude::*;

use crate::{fr_from_str, proof_json, prove, read_ark_key, read_ark_vk, verify, wtns::read_wtns, ProvingArtifact};

/// `await initThreadPool(n)` once before proving; only present in the wasm-threads build.
#[cfg(feature = "wasm-threads")]
#[allow(unused_imports)] // re-exported to JS by its #[wasm_bindgen] attribute, not via Rust
pub use wasm_bindgen_rayon::init_thread_pool;

#[wasm_bindgen]
pub struct ArkProver {
    key: ProvingArtifact,
}

#[wasm_bindgen]
impl ArkProver {
    /// Accepts an `.arkkey` (v2, BLS12-381).
    #[wasm_bindgen(constructor)]
    pub fn new(key: &[u8]) -> Result<ArkProver, JsError> {
        Ok(ArkProver { key: read_ark_key(key).map_err(|e| JsError::new(&e))? })
    }

    /// Prove from a circom `.wtns` buffer. Returns `JSON.stringify({ proof: "0x" + 512-byte EIP-2537 hex,
    /// publicSignals: [decimal...] })`.
    pub fn prove(&self, wtns: &[u8]) -> Result<String, JsError> {
        let witness = read_wtns(wtns).map_err(|e| JsError::new(&e))?;
        let (proof, public) = prove(&self.key, &witness).map_err(|e| JsError::new(&e))?;
        Ok(proof_json(&proof, &public).to_string())
    }

    #[wasm_bindgen(getter, js_name = numPublic)]
    pub fn num_public(&self) -> usize {
        self.key.n_public
    }

    #[wasm_bindgen(getter, js_name = insecureDevSetup)]
    pub fn insecure_dev_setup(&self) -> bool {
        self.key.insecure_dev
    }

    /// `prove` with fixed blinding factors (decimal strings), to compare with the native prover bit for bit.
    /// Testing only, so absent from the browser builds: reusing `r`, `s` leaks the witness.
    #[cfg(feature = "fixed-randomness")]
    #[wasm_bindgen(js_name = proveWithRandomness)]
    pub fn prove_with_randomness(&self, wtns: &[u8], r: &str, s: &str) -> Result<String, JsError> {
        let fr = |v: &str| fr_from_str(v).map_err(|e| JsError::new(&e));
        let witness = read_wtns(wtns).map_err(|e| JsError::new(&e))?;
        let (proof, public) =
            crate::prove_with_randomness(&self.key, &witness, fr(r)?, fr(s)?).map_err(|e| JsError::new(&e))?;
        Ok(proof_json(&proof, &public).to_string())
    }
}

/// Verify an EIP-2537 proof against an `.arkvk`. Public signals are decimal or hex strings. Returns false for any
/// malformed input.
#[wasm_bindgen(js_name = verifyProof)]
pub fn verify_proof(vk: &[u8], proof: &[u8], public_signals: Vec<String>) -> Result<bool, JsError> {
    let v = read_ark_vk(vk).map_err(|e| JsError::new(&e))?;
    let _ = fr_from_str; // keep the import used in builds without fixed-randomness
    Ok(verify::verify_strs(&v.vk, proof, &public_signals))
}
