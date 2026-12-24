//! wasm-bindgen API used by `@nihilium-pq/crypto-rs` (Node and browser). Scalars and field elements cross the boundary
//! as decimal or 0x-hex strings, points as [x, y] string pairs, and compound values as JSON strings. Every input is
//! parsed strictly: non-canonical values, off-curve points and points outside the subgroup are errors.
use crate::curve::{self, Affine};
use crate::field::{fq_from_str, fq_to_dec, fs_from_str, fs_to_dec};
use crate::{circuit_inputs, params, poseidon2, Error};
use rand::rngs::OsRng;
use wasm_bindgen::prelude::*;

fn js(e: Error) -> JsError {
    JsError::new(&e.to_string())
}

fn point(x: &str, y: &str) -> Result<Affine, JsError> {
    curve::point_from_strs(x, y).map_err(js)
}

fn pair(p: &Affine) -> Vec<String> {
    curve::to_dec(p).to_vec()
}

// ------------------------------------------------------------------------------------- suite / hashing

/// JSON: suite id and name, field modulus, subgroup order, generator, domains.
#[wasm_bindgen]
pub fn suite_info() -> String {
    let domains: serde_json::Map<String, serde_json::Value> =
        params::domain::ALL.iter().map(|(k, v)| (k.to_string(), serde_json::json!(v))).collect();
    serde_json::json!({
        "suiteId": params::SUITE_ID,
        "suiteName": params::SUITE_NAME,
        "fieldModulus": params::FIELD_MODULUS,
        "subgroupOrder": params::SUBGROUP_ORDER,
        "generator": [params::GENERATOR_X, params::GENERATOR_Y],
        "domains": domains,
    })
    .to_string()
}

/// `p2-sponge-v1` hash. `domain` is a domain name from params/domains.toml or a numeric id.
#[wasm_bindgen]
pub fn poseidon2_hash(domain: &str, inputs: Vec<String>) -> Result<String, JsError> {
    let id = match domain.parse::<u64>() {
        Ok(n) => n,
        Err(_) => poseidon2::domain_id(domain).map_err(js)?,
    };
    Ok(fq_to_dec(&poseidon2::hash_strs(id, &inputs).map_err(js)?))
}

/// The raw t = 3 permutation (for tests).
#[wasm_bindgen]
pub fn poseidon2_permute(state: Vec<String>) -> Result<Vec<String>, JsError> {
    if state.len() != 3 {
        return Err(JsError::new("state must have 3 elements"));
    }
    let mut s = [fq_from_str(&state[0]).map_err(js)?, fq_from_str(&state[1]).map_err(js)?, fq_from_str(&state[2]).map_err(js)?];
    poseidon2::permute3(&mut s);
    Ok(s.iter().map(fq_to_dec).collect())
}

// ------------------------------------------------------------------------------------------- curve
// The reference the circuit tests compare `bandersnatch.circom` against. Nothing in the protocol calls these.

#[wasm_bindgen]
pub fn base_mul(scalar: &str) -> Result<Vec<String>, JsError> {
    Ok(pair(&curve::mul_base(&fs_from_str(scalar).map_err(js)?)))
}

#[wasm_bindgen]
pub fn point_mul(x: &str, y: &str, scalar: &str) -> Result<Vec<String>, JsError> {
    Ok(pair(&curve::mul(&point(x, y)?, &fs_from_str(scalar).map_err(js)?)))
}

#[wasm_bindgen]
pub fn point_add(x1: &str, y1: &str, x2: &str, y2: &str) -> Result<Vec<String>, JsError> {
    Ok(pair(&curve::add(&point(x1, y1)?, &point(x2, y2)?)))
}

#[wasm_bindgen]
pub fn point_neg(x: &str, y: &str) -> Result<Vec<String>, JsError> {
    Ok(pair(&curve::neg(&point(x, y)?)))
}

/// A uniformly random non-zero scalar mod r.
#[wasm_bindgen]
pub fn random_scalar() -> String {
    fs_to_dec(&crate::field::random_fs(&mut OsRng))
}

// ---------------------------------------------------------------------------------------------------------------
// Groth16 verification (BLS12-381, EIP-2537 proof bytes). Proving lives in @nihilium-pq/groth16-ark.

/// A parsed `.arkvk`, with the pairing-ready key cached. The key must belong to the active suite.
#[wasm_bindgen]
pub struct Groth16Verifier {
    pvk: groth16_ark::ark_groth16::PreparedVerifyingKey<groth16_ark::Curve>,
    n_public: usize,
    insecure_dev: bool,
}

#[wasm_bindgen]
impl Groth16Verifier {
    #[wasm_bindgen(constructor)]
    pub fn new(arkvk: &[u8]) -> Result<Groth16Verifier, JsError> {
        let a = groth16_ark::read_ark_vk(arkvk).map_err(|e| JsError::new(&e))?;
        if a.suite_id != params::SUITE_ID {
            return Err(JsError::new(&format!(
                "verifying key is for suite {}, the active suite is {}",
                a.suite_id,
                params::SUITE_ID
            )));
        }
        Ok(Groth16Verifier { pvk: groth16_ark::ark_groth16::prepare_verifying_key(&a.vk), n_public: a.n_public, insecure_dev: a.insecure_dev })
    }

    #[wasm_bindgen(getter, js_name = numPublic)]
    pub fn num_public(&self) -> usize {
        self.n_public
    }

    #[wasm_bindgen(getter, js_name = insecureDevSetup)]
    pub fn insecure_dev_setup(&self) -> bool {
        self.insecure_dev
    }

    /// `proof`: the 512-byte EIP-2537 encoding. `public_signals`: decimal or 0x-hex, each < r. Any malformed input
    /// gives false, never an exception.
    pub fn verify(&self, proof: &[u8], public_signals: Vec<String>) -> bool {
        groth16_ark::verify::verify_prepared(&self.pvk, proof, &public_signals)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Circuit inputs (hash_tie): see `circuit_inputs` for the layout.

/// Low 248 bits of Sponge(HASH_TIE; pre_image): hash_tie's `tied_hash`.
#[wasm_bindgen]
pub fn hash_tie_digest(pre_image: &str) -> Result<String, JsError> {
    let x = fq_from_str(pre_image).map_err(|e| JsError::new(&format!("pre_image: {e}")))?;
    Ok(fq_to_dec(&circuit_inputs::hash_tie_digest(&x)))
}
