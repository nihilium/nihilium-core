//! wasm-bindgen surface. The zkey is parsed once into an `ArkProver` handle that lives in wasm
//! memory; each `prove()` only pays for the witness copy and the proof itself.
use wasm_bindgen::prelude::*;

use crate::{prove, read_any_key, to_snarkjs_json, wtns::read_wtns, ZKey};

/// `await initThreadPool(n)` once before proving; only present in the wasm-threads build.
#[cfg(feature = "wasm-threads")]
#[allow(unused_imports)] // re-exported to JS by its #[wasm_bindgen] attribute, not via Rust
pub use wasm_bindgen_rayon::init_thread_pool;

#[wasm_bindgen]
pub struct ArkProver {
    zkey: ZKey,
}

#[wasm_bindgen]
impl ArkProver {
    /// Accepts a snarkjs `.zkey` or a native ark key (see `arkkey`), detected by magic bytes.
    #[wasm_bindgen(constructor)]
    pub fn new(key: &[u8]) -> Result<ArkProver, JsError> {
        let zkey = read_any_key(key).map_err(|e| JsError::new(&e))?;
        Ok(ArkProver { zkey })
    }

    /// Proves from a circom `.wtns` buffer; returns `JSON.stringify({proof, publicSignals})`.
    pub fn prove(&self, wtns: &[u8]) -> Result<String, JsError> {
        let witness = read_wtns(wtns).map_err(|e| JsError::new(&e))?;
        let (proof, public) = prove(&self.zkey, &witness).map_err(|e| JsError::new(&e))?;
        Ok(to_snarkjs_json(&proof, &public).to_string())
    }

    #[wasm_bindgen(getter, js_name = numPublic)]
    pub fn num_public(&self) -> usize {
        self.zkey.n_public
    }

    /// `prove` with fixed blinding factors (decimal strings), to reproduce a snarkjs proof bit for
    /// bit. Testing only, so absent from the browser builds: reusing `r`, `s` leaks the witness.
    #[cfg(feature = "fixed-randomness")]
    #[wasm_bindgen(js_name = proveWithRandomness)]
    pub fn prove_with_randomness(&self, wtns: &[u8], r: &str, s: &str) -> Result<String, JsError> {
        use crate::prove_with_randomness;
        use std::str::FromStr;
        let fr = |v: &str| ark_bn254::Fr::from_str(v).map_err(|_| JsError::new(&format!("not a field element: {v}")));
        let witness = read_wtns(wtns).map_err(|e| JsError::new(&e))?;
        let (proof, public) = prove_with_randomness(&self.zkey, &witness, fr(r)?, fr(s)?).map_err(|e| JsError::new(&e))?;
        Ok(to_snarkjs_json(&proof, &public).to_string())
    }
}
