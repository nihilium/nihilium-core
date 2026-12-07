//! wasm-bindgen API used by `@nihilium/crypto-rs` (Node and browser). Scalars and field elements cross the boundary
//! as decimal or 0x-hex strings, points as [x, y] string pairs, and compound values as JSON strings. Every input is
//! parsed strictly: non-canonical values, off-curve points and points outside the subgroup are errors.
use crate::curve::{self, Affine};
use crate::dlog::DlogTable;
use crate::elgamal::{self, Ciphertext};
use crate::field::{fq_from_str, fq_to_dec, fs_from_str, fs_to_dec, parse_biguint, Fs};
use crate::keys::{self, Keypair};
use crate::{circuit_inputs, dleq, dte, ecies, params, pok, poseidon2, schnorr, Error};
use num_bigint::BigUint;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

fn js(e: Error) -> JsError {
    JsError::new(&e.to_string())
}

fn json_err(e: serde_json::Error) -> JsError {
    JsError::new(&format!("invalid JSON: {e}"))
}

fn point(x: &str, y: &str) -> Result<Affine, JsError> {
    curve::point_from_strs(x, y).map_err(js)
}

fn pair(p: &Affine) -> Vec<String> {
    curve::to_dec(p).to_vec()
}

#[derive(Serialize, Deserialize)]
struct CiphertextJson {
    ephemeral_keys: Vec<[String; 2]>,
    encrypted_messages: Vec<[String; 2]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    nonces: Vec<String>,
}

fn ct_to_json(ct: &Ciphertext, nonces: &[Fs]) -> String {
    serde_json::to_string(&CiphertextJson {
        ephemeral_keys: ct.ephemeral.iter().map(curve::to_dec).collect(),
        encrypted_messages: ct.points.iter().map(curve::to_dec).collect(),
        nonces: nonces.iter().map(fs_to_dec).collect(),
    })
    .unwrap()
}

fn ct_from_json(s: &str) -> Result<Ciphertext, JsError> {
    let c: CiphertextJson = serde_json::from_str(s).map_err(json_err)?;
    let conv = |v: &Vec<[String; 2]>| v.iter().map(|[x, y]| point(x, y)).collect::<Result<Vec<_>, _>>();
    Ok(Ciphertext { ephemeral: conv(&c.ephemeral_keys)?, points: conv(&c.encrypted_messages)? })
}

fn keypair_json(kp: &Keypair) -> String {
    serde_json::json!({ "sk": fs_to_dec(&kp.sk), "pk": curve::to_dec(&kp.pk) }).to_string()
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
        "bitsPerChunk": params::DLOG_BITS_PER_CHUNK,
        "numChunks": params::DLOG_NUM_CHUNKS,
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

/// On the curve and in the prime-order subgroup.
#[wasm_bindgen]
pub fn point_is_valid(x: &str, y: &str) -> bool {
    curve::point_from_strs(x, y).is_ok()
}

/// The subgroup-check witness Q with 4·Q == P.
#[wasm_bindgen]
pub fn point_quarter(x: &str, y: &str) -> Result<Vec<String>, JsError> {
    Ok(pair(&curve::quarter(&point(x, y)?).map_err(js)?))
}

#[wasm_bindgen]
pub fn point_to_hex(x: &str, y: &str) -> Result<String, JsError> {
    Ok(curve::to_hex(&point(x, y)?))
}

#[wasm_bindgen]
pub fn point_from_hex(h: &str) -> Result<Vec<String>, JsError> {
    Ok(pair(&curve::from_hex(h).map_err(js)?))
}

/// A uniformly random non-zero scalar mod r.
#[wasm_bindgen]
pub fn random_scalar() -> String {
    fs_to_dec(&crate::field::random_fs(&mut OsRng))
}

/// Reduce any non-negative integer mod r (for scalars that come out of other protocols).
#[wasm_bindgen]
pub fn scalar_mod_order(v: &str) -> Result<String, JsError> {
    let n = parse_biguint(v).map_err(js)? % crate::field::fs_modulus();
    Ok(n.to_str_radix(10))
}

// -------------------------------------------------------------------------------------------- keys

/// JSON {sk, pk: [x, y]} with a fresh random key.
#[wasm_bindgen]
pub fn generate_keypair() -> String {
    keypair_json(&Keypair::generate(&mut OsRng))
}

#[wasm_bindgen]
pub fn keypair_from_scalar(sk: &str) -> Result<String, JsError> {
    Ok(keypair_json(&Keypair::from_scalar(fs_from_str(sk).map_err(js)?).map_err(js)?))
}

/// Derive a keypair from a hex secret. `purpose` is "he" or "signing" (any other non-empty label also works).
#[wasm_bindgen]
pub fn derive_keypair(hex_secret: &str, purpose: &str) -> Result<String, JsError> {
    let secret = keys::secret_from_hex(hex_secret).map_err(js)?;
    Ok(keypair_json(&keys::derive_keypair(&secret, purpose).map_err(js)?))
}

// ----------------------------------------------------------------------------------------- schnorr

/// JSON {R: [x, y], s}.
#[wasm_bindgen]
pub fn schnorr_sign(sk: &str, m: &str) -> Result<String, JsError> {
    let sig = schnorr::sign(&fs_from_str(sk).map_err(js)?, &fq_from_str(m).map_err(js)?, &mut OsRng).map_err(js)?;
    Ok(serde_json::json!({ "R": curve::to_dec(&sig.r), "s": fs_to_dec(&sig.s) }).to_string())
}

#[wasm_bindgen]
pub fn schnorr_verify(pk_x: &str, pk_y: &str, m: &str, r_x: &str, r_y: &str, s: &str) -> bool {
    let run = || -> crate::Result<bool> {
        let pk = curve::point_from_strs_nonidentity(pk_x, pk_y)?;
        let r = curve::point_from_strs(r_x, r_y)?;
        let sig = schnorr::Signature { r, s: fs_from_str(s)? };
        Ok(schnorr::verify(&pk, &fq_from_str(m)?, &sig))
    };
    run().unwrap_or(false)
}

// ------------------------------------------------------------------------------------- HE / ElGamal

#[wasm_bindgen]
pub fn he_split(message: &str) -> Result<Vec<String>, JsError> {
    let m = parse_biguint(message).map_err(js)?;
    Ok(elgamal::split(&m).map_err(js)?.iter().map(|c| c.to_string()).collect())
}

#[wasm_bindgen]
pub fn he_combine(chunks: Vec<String>) -> Result<String, JsError> {
    let c = chunks
        .iter()
        .map(|s| s.parse::<u64>().map_err(|_| JsError::new(&format!("bad chunk {s:?}"))))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(elgamal::combine_with_carry(&c).to_str_radix(10))
}

/// Encrypt a message (below 2^248). `nonces` empty → random. Returns JSON
/// {ephemeral_keys, encrypted_messages, nonces}; nonces are included only if `export_nonces`.
#[wasm_bindgen]
pub fn he_encrypt(message: &str, pk_x: &str, pk_y: &str, nonces: Vec<String>, export_nonces: bool) -> Result<String, JsError> {
    let m = parse_biguint(message).map_err(js)?;
    let pk = point(pk_x, pk_y)?;
    let nonces: Vec<Fs> = if nonces.is_empty() {
        (0..elgamal::NUM_CHUNKS).map(|_| crate::field::random_fs(&mut OsRng)).collect()
    } else {
        nonces.iter().map(|s| fs_from_str(s)).collect::<crate::Result<_>>().map_err(js)?
    };
    let ct = elgamal::encrypt_with_nonces(&m, &pk, &nonces).map_err(js)?;
    Ok(ct_to_json(&ct, if export_nonces { &nonces } else { &[] }))
}

#[wasm_bindgen]
pub fn he_add(a: &str, b: &str) -> Result<String, JsError> {
    Ok(ct_to_json(&elgamal::add(&ct_from_json(a)?, &ct_from_json(b)?).map_err(js)?, &[]))
}

#[wasm_bindgen]
pub fn he_rerandomize(ct: &str, pk_x: &str, pk_y: &str) -> Result<String, JsError> {
    let ct = ct_from_json(ct)?;
    let z: Vec<Fs> = (0..ct.points.len()).map(|_| crate::field::random_fs(&mut OsRng)).collect();
    Ok(ct_to_json(&elgamal::rerandomize(&ct, &point(pk_x, pk_y)?, &z).map_err(js)?, &[]))
}

/// The decrypted, still-encoded chunk points m_i·G as JSON [[x, y], ...].
#[wasm_bindgen]
pub fn he_decrypt_points(sk: &str, ct: &str) -> Result<String, JsError> {
    let pts = elgamal::decrypt_points(&fs_from_str(sk).map_err(js)?, &ct_from_json(ct)?).map_err(js)?;
    Ok(serde_json::to_string(&pts.iter().map(curve::to_dec).collect::<Vec<_>>()).unwrap())
}

/// In-memory baby-step giant-step table. Build it once and reuse it.
#[wasm_bindgen]
pub struct DlogSolver {
    inner: DlogTable,
}

#[wasm_bindgen]
impl DlogSolver {
    /// `baby_bits` = log2 of the table size (20 by default), `max_bits` = decoding range (32 by default).
    #[wasm_bindgen(constructor)]
    pub fn new(baby_bits: Option<u32>, max_bits: Option<u32>) -> Result<DlogSolver, JsError> {
        let baby = baby_bits.unwrap_or(20);
        let max = max_bits.unwrap_or(params::DLOG_DECODE_BITS);
        if !(1..=28).contains(&baby) || max < baby || max > 48 {
            return Err(JsError::new("invalid DlogSolver parameters"));
        }
        Ok(DlogSolver { inner: DlogTable::new(baby, max) })
    }

    /// The discrete log of (x, y) as a decimal string, or undefined if it is out of range.
    pub fn solve(&self, x: &str, y: &str) -> Result<Option<String>, JsError> {
        Ok(self.inner.solve(&point(x, y)?).map(|m| m.to_string()))
    }

    /// Full HE decryption: chunk-wise decrypt, solve and combine with carries.
    pub fn decrypt(&self, sk: &str, ct: &str) -> Result<String, JsError> {
        let m = elgamal::decrypt(&fs_from_str(sk).map_err(js)?, &ct_from_json(ct)?, &self.inner).map_err(js)?;
        Ok(m.to_str_radix(10))
    }
}

// ------------------------------------------------------------------------------------------- ECIES

/// JSON {alg, R: {x, y}, iv, ct}.
#[wasm_bindgen]
pub fn ecies_encrypt(pk_x: &str, pk_y: &str, plaintext: &[u8]) -> Result<String, JsError> {
    let c = ecies::encrypt(&point(pk_x, pk_y)?, plaintext, &mut OsRng).map_err(js)?;
    Ok(serde_json::to_string(&ecies::EciesBlob::from_ciphertext(&c)).unwrap())
}

#[wasm_bindgen]
pub fn ecies_decrypt(sk: &str, blob: &str) -> Result<Vec<u8>, JsError> {
    let b: ecies::EciesBlob = serde_json::from_str(blob).map_err(json_err)?;
    ecies::decrypt(&fs_from_str(sk).map_err(js)?, &b.to_ciphertext().map_err(js)?).map_err(js)
}

// -------------------------------------------------------------------------------------------- DLEQ

/// JSON {D, c, z}: the partial decryption sk·ek with its DLEQ proof.
#[wasm_bindgen]
pub fn dleq_prove_partial(sk: &str, ek_x: &str, ek_y: &str) -> Result<String, JsError> {
    let p = dleq::prove_partial(&fs_from_str(sk).map_err(js)?, &point(ek_x, ek_y)?, &mut OsRng);
    Ok(serde_json::to_string(&dleq::SerializedPartial::from_partial(&p)).unwrap())
}

#[wasm_bindgen]
pub fn dleq_attribute(pk_x: &str, pk_y: &str, ek_x: &str, ek_y: &str, partial: &str) -> bool {
    let run = || -> Result<bool, JsError> {
        let p: dleq::SerializedPartial = serde_json::from_str(partial).map_err(json_err)?;
        Ok(dleq::attribute_partial(&point(pk_x, pk_y)?, &point(ek_x, ek_y)?, &p.to_partial().map_err(js)?))
    };
    run().unwrap_or(false)
}

/// JSON array of candidate indices, or null.
#[wasm_bindgen]
pub fn dleq_attribute_combined(candidates: &str, ek_x: &str, ek_y: &str, partial: &str, min_size: usize, max_candidates: usize) -> Result<String, JsError> {
    let cands: Vec<[String; 2]> = serde_json::from_str(candidates).map_err(json_err)?;
    let cands = cands.iter().map(|[x, y]| point(x, y)).collect::<Result<Vec<_>, _>>()?;
    let p: dleq::SerializedPartial = serde_json::from_str(partial).map_err(json_err)?;
    let res = dleq::attribute_combined(&cands, &point(ek_x, ek_y)?, &p.to_partial().map_err(js)?, min_size, max_candidates)
        .map_err(js)?;
    Ok(serde_json::to_string(&res).unwrap())
}

// --------------------------------------------------------------------------------------------- DTE

/// `pub_keys` is JSON [[x, y], ...]. Returns the sealed package as JSON.
#[wasm_bindgen]
pub fn dte_encrypt(message: &[u8], pub_keys: &str, threshold: usize, m: usize) -> Result<String, JsError> {
    let pks: Vec<[String; 2]> = serde_json::from_str(pub_keys).map_err(json_err)?;
    let pks = pks.iter().map(|[x, y]| point(x, y)).collect::<Result<Vec<_>, _>>()?;
    let pkg = dte::encrypt(message, &pks, threshold, m, &mut OsRng).map_err(js)?;
    Ok(serde_json::to_string(&pkg).unwrap())
}

#[wasm_bindgen]
pub fn dte_decrypt(private_keys: Vec<String>, package: &str) -> Result<Vec<u8>, JsError> {
    let sks = private_keys.iter().map(|s| fs_from_str(s)).collect::<crate::Result<Vec<_>>>().map_err(js)?;
    let pkg: dte::FdtSealedPackage = serde_json::from_str(package).map_err(json_err)?;
    dte::decrypt(&sks, &pkg).map_err(js)
}

// --------------------------------------------------------------------------------------------- PoK

/// Registry proof of possession. Returns JSON {keyX, keyY, keyType, Rx, Ry, s, Qx, Qy, abi}.
#[wasm_bindgen]
pub fn pok_prove(sk: &str, chain_id: &str, registry: &str, sender: &str, key_type: u8) -> Result<String, JsError> {
    let chain: u64 = BigUint::try_from(parse_biguint(chain_id).map_err(js)?)
        .ok()
        .and_then(|b| u64::try_from(b).ok())
        .ok_or_else(|| JsError::new("chain id must fit in 64 bits"))?;
    let ctx = pok::PokContext {
        chain_id: chain,
        registry: pok::parse_address(registry).map_err(js)?,
        sender: pok::parse_address(sender).map_err(js)?,
        key_type,
    };
    let p = pok::prove(&fs_from_str(sk).map_err(js)?, &ctx, &mut OsRng).map_err(js)?;
    let [kx, ky] = curve::to_dec(&p.key);
    let [rx, ry] = curve::to_dec(&p.r);
    let [qx, qy] = curve::to_dec(&p.q);
    Ok(serde_json::json!({
        "keyX": kx, "keyY": ky, "keyType": key_type, "Rx": rx, "Ry": ry, "s": fs_to_dec(&p.s), "Qx": qx, "Qy": qy,
        "abi": format!("0x{}", hex::encode(pok::abi_encode_args(&ctx, &p))),
    })
    .to_string())
}

// ---------------------------------------------------------------------------------------------------------------
// Groth16 verification (BLS12-381, EIP-2537 proof bytes). Proving lives in @nihilium/groth16-ark.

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
// Circuit inputs (opening_proof, hash_tie): see `circuit_inputs` for the layouts.

fn fq_arg(name: &str, s: &str) -> Result<crate::Fq, JsError> {
    fq_from_str(s).map_err(|e| JsError::new(&format!("{name}: {e}")))
}

/// JSON {severed, metadataCommit, unsealRootCommit}: the commitments a seal request carries.
#[wasm_bindgen]
pub fn seal_commitments(preimage: &str, metadata_root: &str, unseal_root: &str) -> Result<String, JsError> {
    let c = circuit_inputs::SealCommitments::new(
        &fq_arg("preimage", preimage)?,
        &fq_arg("metadata_root", metadata_root)?,
        &fq_arg("unseal_root", unseal_root)?,
    );
    Ok(serde_json::json!({
        "severed": fq_to_dec(&c.severed),
        "metadataCommit": fq_to_dec(&c.metadata_commit),
        "unsealRootCommit": fq_to_dec(&c.unseal_root_commit),
    })
    .to_string())
}

/// The message a processor signs over its seal response (decimal).
#[wasm_bindgen]
pub fn seal_message(
    original: &str,
    cpk_x: &str,
    cpk_y: &str,
    severed: &str,
    metadata_commit: &str,
    unseal_root_commit: &str,
    random: &str,
) -> Result<String, JsError> {
    let c = circuit_inputs::SealCommitments {
        severed: fq_arg("severed", severed)?,
        metadata_commit: fq_arg("metadata_commit", metadata_commit)?,
        unseal_root_commit: fq_arg("unseal_root_commit", unseal_root_commit)?,
    };
    let m = circuit_inputs::seal_message(&ct_from_json(original)?, &point(cpk_x, cpk_y)?, &c, &fq_arg("random", random)?);
    Ok(fq_to_dec(&m))
}

/// JSON {points, ephemeral}: the two ciphertext hashes (public signals 4 and 3 of the opening proof).
#[wasm_bindgen]
pub fn hash_ciphertext(ct: &str) -> Result<String, JsError> {
    let ct = ct_from_json(ct)?;
    Ok(serde_json::json!({
        "points": fq_to_dec(&circuit_inputs::hash_ct_points(&ct.points)),
        "ephemeral": fq_to_dec(&circuit_inputs::hash_ct_ephemeral(&ct.ephemeral)),
    })
    .to_string())
}

#[wasm_bindgen]
pub fn reveal_value(preimage: &str, random: &str) -> Result<String, JsError> {
    Ok(fq_to_dec(&circuit_inputs::reveal_value(&fq_arg("preimage", preimage)?, &fq_arg("random", random)?)))
}

#[wasm_bindgen]
pub fn metadata_root_hash(metadata_root: &str) -> Result<String, JsError> {
    Ok(fq_to_dec(&circuit_inputs::metadata_root_hash(&fq_arg("metadata_root", metadata_root)?)))
}

/// Low 248 bits of Sponge(HASH_TIE; pre_image): hash_tie's `tied_hash`.
#[wasm_bindgen]
pub fn hash_tie_digest(pre_image: &str) -> Result<String, JsError> {
    Ok(fq_to_dec(&circuit_inputs::hash_tie_digest(&fq_arg("pre_image", pre_image)?)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OpeningProofRequestJson {
    signing_key: [String; 2],
    signature: SignatureJson,
    he_key: [String; 2],
    original: CiphertextJson,
    cpk: [String; 2],
    random: String,
    preimage: String,
    unseal_root: String,
    metadata_root: String,
    input_add: String,
    #[serde(default)]
    nonces: Vec<String>,
}

#[derive(Deserialize)]
struct SignatureJson {
    #[serde(rename = "R")]
    r: [String; 2],
    s: String,
}

/// Build the opening-proof witness input. Request JSON (decimal strings): {signingKey: [x, y], signature: {R: [x, y],
/// s}, heKey: [x, y], original: {ephemeral_keys, encrypted_messages}, cpk: [x, y], random, preimage, unsealRoot,
/// metadataRoot, inputAdd, nonces?} (no nonces → random). Returns JSON {input, publicSignals (11, decimal),
/// ciphertext: {ephemeral_keys, encrypted_messages}, combinedKey: [x, y]}. Fails where the circuit would.
#[wasm_bindgen]
pub fn opening_proof_inputs(request: &str) -> Result<String, JsError> {
    let r: OpeningProofRequestJson = serde_json::from_str(request).map_err(json_err)?;
    let conv = |v: &Vec<[String; 2]>| v.iter().map(|[x, y]| point(x, y)).collect::<Result<Vec<_>, _>>();
    let nonces: Vec<Fs> = if r.nonces.is_empty() {
        (0..elgamal::NUM_CHUNKS).map(|_| crate::field::random_fs(&mut OsRng)).collect()
    } else {
        r.nonces.iter().map(|s| fs_from_str(s)).collect::<crate::Result<_>>().map_err(js)?
    };
    let req = circuit_inputs::OpeningProofRequest {
        signing_key: point(&r.signing_key[0], &r.signing_key[1])?,
        signature: schnorr::Signature { r: point(&r.signature.r[0], &r.signature.r[1])?, s: fs_from_str(&r.signature.s).map_err(js)? },
        he_key: point(&r.he_key[0], &r.he_key[1])?,
        original: Ciphertext { ephemeral: conv(&r.original.ephemeral_keys)?, points: conv(&r.original.encrypted_messages)? },
        cpk: point(&r.cpk[0], &r.cpk[1])?,
        random: fq_arg("random", &r.random)?,
        preimage: fq_arg("preimage", &r.preimage)?,
        unseal_root: fq_arg("unsealRoot", &r.unseal_root)?,
        metadata_root: parse_biguint(&r.metadata_root).map_err(js)?,
        input_add: parse_biguint(&r.input_add).map_err(js)?,
        nonces,
    };
    let out = circuit_inputs::opening_proof(&req).map_err(js)?;
    Ok(serde_json::json!({
        "input": out.input,
        "publicSignals": out.public_signals.iter().map(fq_to_dec).collect::<Vec<_>>(),
        "ciphertext": serde_json::from_str::<serde_json::Value>(&ct_to_json(&out.ciphertext, &[])).unwrap(),
        "combinedKey": curve::to_dec(&out.combined_key),
    })
    .to_string())
}
