//! Key release inside the enclave (whitepaper §3.2, §7).
//!
//! The enclave holds a processor's key material: the hybrid signing key packages are signed
//! with, and the storage key that wraps the one-time private keys travelling inside them. The
//! operator service outside holds none of it. It asks this module for packages at sealing and
//! for a release at unsealing, and this module does not take the operator's word for anything:
//!
//! - `GET  /key/identity`: the hybrid verifying key. The response is an envelope signed by the
//!   enclave's attested key, so a client that verifies the envelope and its quote knows the
//!   hybrid key lives in this image.
//! - `POST /key/package`: fresh one-time keys for a set of commitments, wrapped and signed.
//! - `POST /key/release`: the one-time private keys of a package, encrypted to the requester.
//!   Only to the requester the condition path was proven for; see rule 3.
//!
//! A release happens only if all of this holds:
//!
//! 1. The package is this enclave's: its wrapped keys open under the storage key, with the
//!    package body as associated data, and the openings match its commitments.
//! 2. The package is for the chain of this image's policy.
//! 3. The condition path starts with the opening step: the pinned OpeningVerifier, required to
//!    hold, on exactly this package's commitments, the request's openings and the hash of the
//!    request's reply key, verified at once. Later steps take the requester's key hash from
//!    there, so a path proven for one requester does not verify for another reply key.
//! 4. The path shows the package's reveal value published in a data stream, through the pinned
//!    inclusion verifiers. (That the data stream is a registered one is the evaluator's rule.)
//! 5. The path holds at the **finalized** head, evaluated by the in-process verifier against
//!    proven state, and its hash is under the package's unseal root.
//!
//! The reply is encrypted to the requester's one-time key and bound to the package and the
//! request, so the operator relaying it learns nothing.
//!
//! One exception, chosen by the requester: a request with an empty reply key carries the
//! reserved requester value "public" in its opening step, and its keys are returned in the
//! clear, for posting on-chain in a forced execution. A path proven for a reply key can never
//! be turned into such a request.

use std::sync::Arc;

use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::sol;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use nihilium_seal as seal;
use serde::{Deserialize, Serialize};
use tee_envelope::payload::{AbiPayload, codes};
use tee_envelope::server::{EnvelopeRouter, Enveloped, error};
use tee_evaluator::{ConditionSpec, Outcome, PathProof, Step};
use tee_header::BlockSel;
use tee_policy::PolicyConfig;

use crate::{App, KeyReleaseModule};

/// `ErrorPayload.code` values of this module.
pub mod key_codes {
    /// The policy of this image pins no opening verifier or inclusion verifiers.
    pub const NOT_CONFIGURED: &str = "key_release_not_configured";
    /// The package is not this enclave's, or the openings are not the package's.
    pub const NOT_OUR_PACKAGE: &str = "not_our_package";
    /// The request breaks one of the structural rules (opening step, publication).
    pub const BAD_PATH: &str = "bad_condition_path";
    /// The verifier evaluated the path at the finalized head: it does not hold.
    pub const DOES_NOT_HOLD: &str = "condition_does_not_hold";
    /// The verifier could not decide. Not a refusal on the merits: ask again.
    pub const UNAVAILABLE: &str = "condition_unavailable";
}

sol! {
    /// `GET /key/identity`.
    #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    struct KeyIdentityPayload {
        /// P-521 point then ML-DSA-87 key, 2725 bytes.
        bytes hybridVerifyingKey;
        /// keccak256 of the encoded key: what a processor registry stores.
        bytes32 hybridKeyId;
    }

    /// `POST /key/package`.
    #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    struct PackagePayload {
        bytes body;
        bytes wrapped;
        bytes hybridSignature;
    }

    /// `POST /key/release`.
    #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    struct ReleasePayload {
        /// The one-time private keys, encrypted to the request's reply key. When `clear` is
        /// set: the 130 key bytes themselves.
        bytes reply;
        /// The requester asked for a release in the clear (empty reply key).
        bool clear;
        /// keccak256 of the released key material: what the operator's receipt states.
        bytes32 keysHash;
        bytes32 packageHash;
        bytes32 requestHash;
        /// The finalized block the conditions were evaluated at.
        uint64 blockNumber;
        bytes32 blockHash;
    }
}

impl AbiPayload for KeyIdentityPayload {
    const NAME: &'static str = "KeyIdentity";
}
impl AbiPayload for PackagePayload {
    const NAME: &'static str = "KeyPackage";
}
impl AbiPayload for ReleasePayload {
    const NAME: &'static str = "KeyRelease";
}

#[derive(Debug, Deserialize)]
pub struct PackageRequest {
    /// The operator's staked identity. The enclave writes it into the package; the operator
    /// signs the package with that identity's key, and a client checks the two against each other.
    pub processor_id: Address,
    /// `c_rv || c_root || c_meta`.
    pub commitments: Bytes,
}

#[derive(Debug, Deserialize)]
pub struct OpeningsJson {
    pub rv_pre: B256,
    pub unseal_root: B256,
    pub metadata_root: B256,
}

#[derive(Debug, Deserialize)]
pub struct PathProofJson {
    pub elements: Vec<B256>,
    pub index: U256,
}

/// One action of a condition path, as `@nihilium-pq/core` names them.
#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum StepJson {
    PrepareNextProof { verifier: Address, must_be_true: bool, public_inputs: Vec<B256>, proof: Bytes },
    StaticInput { public_input_index: U256, value: B256 },
    PassSignal { public_input_indexes: [U256; 2], output_signal_indexes: [U256; 2] },
    ChainProofVerify { mask: U256 },
    ValidateDataRoot { datastream: Address, output_signal_index: U256 },
}

impl From<StepJson> for Step {
    fn from(s: StepJson) -> Self {
        match s {
            StepJson::PrepareNextProof { verifier, must_be_true, public_inputs, proof } => {
                Step::PrepareNextProof { verifier, must_be_true, public_inputs, proof }
            }
            StepJson::StaticInput { public_input_index, value } => Step::StaticInput { value, public_input_index },
            StepJson::PassSignal { public_input_indexes, output_signal_indexes } => {
                Step::PassSignal { public_input_indexes, output_indexes: output_signal_indexes }
            }
            StepJson::ChainProofVerify { mask } => Step::ChainProofVerify { mask },
            StepJson::ValidateDataRoot { datastream, output_signal_index } => {
                Step::ValidateDataRoot { datastream, output_signal_index }
            }
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ReleaseRequest {
    pub body: Bytes,
    pub wrapped: Bytes,
    pub openings: OpeningsJson,
    /// The requester's one-time hybrid public key.
    pub reply_key: Bytes,
    /// Identifies the request; bound into the reply so it cannot be moved to another request.
    pub request_hash: B256,
    pub steps: Vec<StepJson>,
    pub path_proof: PathProofJson,
}

/// The operating system's random generator.
struct OsRng;

impl rand_core::TryRng for OsRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        // No fallback exists: keys made without the system generator would be worthless.
        getrandom::fill(dst).expect("the system random generator is unavailable");
        Ok(())
    }
}

impl rand_core::TryCryptoRng for OsRng {}

struct Inner {
    keys: seal::ProcessorKeys,
    policy: Arc<PolicyConfig>,
    app: Arc<App>,
}

/// The key-release module. Holds the processor's key material for the life of the process.
pub struct KeyRelease {
    keys: std::sync::Mutex<Option<seal::ProcessorKeys>>,
    policy: Arc<PolicyConfig>,
}

impl KeyRelease {
    pub fn new(policy: Arc<PolicyConfig>, keys: seal::ProcessorKeys) -> Self {
        Self { keys: std::sync::Mutex::new(Some(keys)), policy }
    }

    /// Key material drawn at boot and kept only in memory. A restart loses it, and with it
    /// every package issued before: for development and tests, until the enclave recovers its
    /// keys through recovery seals.
    pub fn ephemeral(policy: Arc<PolicyConfig>) -> Self {
        let mut signing_seed = [0u8; 32];
        let mut storage_key = [0u8; 32];
        getrandom::fill(&mut signing_seed).expect("the system random generator is unavailable");
        getrandom::fill(&mut storage_key).expect("the system random generator is unavailable");
        Self::new(policy, seal::ProcessorKeys::from_seeds(&signing_seed, &storage_key))
    }
}

impl KeyReleaseModule for KeyRelease {
    fn routes(&self, app: Arc<App>) -> EnvelopeRouter {
        let keys = self
            .keys
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
            .expect("the key-release routes are built once");
        let inner = Arc::new(Inner { keys, policy: self.policy.clone(), app });
        EnvelopeRouter::new()
            .route("/key/identity", get(identity).with_state(inner.clone()))
            .route("/key/package", post(package).with_state(inner.clone()))
            .route("/key/release", post(release).with_state(inner))
    }
}

fn bad_request(message: impl Into<String>) -> Response {
    error(StatusCode::BAD_REQUEST, codes::BAD_REQUEST, message).into_response()
}

async fn identity(State(inner): State<Arc<Inner>>) -> Enveloped<KeyIdentityPayload> {
    let key = inner.keys.verifying_key();
    Enveloped::ok(KeyIdentityPayload {
        hybridVerifyingKey: key.to_bytes().to_vec().into(),
        hybridKeyId: B256::from(key.key_id()),
    })
}

async fn package(State(inner): State<Arc<Inner>>, body: String) -> Response {
    let req: PackageRequest = match serde_json::from_str(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(format!("package request: {e}")),
    };
    let Ok(c) = <[u8; 96]>::try_from(req.commitments.as_ref()) else {
        return bad_request("commitments: expected 96 bytes");
    };
    let commitments = seal::Commitments {
        c_rv: c[..32].try_into().expect("32 bytes"),
        c_root: c[32..64].try_into().expect("32 bytes"),
        c_meta: c[64..].try_into().expect("32 bytes"),
    };
    let p = inner.keys.create_package(inner.app.chain_id, req.processor_id.into_array(), commitments, &mut OsRng);
    Enveloped::ok(PackagePayload {
        body: p.body.to_bytes().to_vec().into(),
        wrapped: p.wrapped.to_vec().into(),
        hybridSignature: p.signature.to_vec().into(),
    })
    .into_response()
}

async fn release(State(inner): State<Arc<Inner>>, body: String) -> Response {
    let req: ReleaseRequest = match serde_json::from_str(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(format!("release request: {e}")),
    };
    let pins = Pins::of(&inner.policy);
    if !pins.complete() {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            key_codes::NOT_CONFIGURED,
            "the policy of this image does not pin the verifiers a release depends on",
        )
        .into_response();
    }

    // 1. The package is ours and the openings are its openings.
    let openings = seal::Openings {
        rv_pre: req.openings.rv_pre.0,
        unseal_root: req.openings.unseal_root.0,
        metadata_root: req.openings.metadata_root.0,
    };
    let opened = match inner.keys.open_request(&req.body, &req.wrapped, &openings) {
        Ok(o) => o,
        Err(e) => return error(StatusCode::FORBIDDEN, key_codes::NOT_OUR_PACKAGE, e.to_string()).into_response(),
    };
    let requester = match seal::Requester::from_reply_key(&req.reply_key) {
        Ok(r) => r,
        Err(e) => return bad_request(format!("reply key: {e}")),
    };
    // 2. For this chain.
    if opened.body.chain_id != inner.app.chain_id {
        return error(StatusCode::FORBIDDEN, key_codes::NOT_OUR_PACKAGE, "the package is for another chain")
            .into_response();
    }

    // 3. and 4. The shape of the path.
    let steps: Vec<Step> = req.steps.into_iter().map(Step::from).collect();
    if let Err(why) = check_opening_step(&steps, &opened, &openings, &requester, &pins) {
        return error(StatusCode::UNPROCESSABLE_ENTITY, key_codes::BAD_PATH, why).into_response();
    }
    match anchored_datastreams(&steps, &pins) {
        Ok(streams) if !streams.is_empty() => {}
        Ok(_) => {
            return error(
                StatusCode::UNPROCESSABLE_ENTITY,
                key_codes::BAD_PATH,
                "the condition path does not show the reveal value published in a data stream",
            )
            .into_response();
        }
        Err(why) => return error(StatusCode::UNPROCESSABLE_ENTITY, key_codes::BAD_PATH, why).into_response(),
    }

    // 5. The path holds at the finalized head and is under the package's unseal root.
    let spec = ConditionSpec {
        expected_unseal_root: B256::from(opened.unseal_root),
        path_proof: PathProof { elements: req.path_proof.elements, index: req.path_proof.index },
        initiator: Address::ZERO,
        required_outputs: vec![],
    };
    let app = inner.app.clone();
    let outcome =
        tokio::task::spawn_blocking(move || app.verifier.evaluate_condition(&spec, &steps, BlockSel::Finalized)).await;
    let (block_number, block_hash) = match outcome {
        Ok(Outcome::Holds { block_number, block_hash, .. }) => (block_number, block_hash),
        Ok(Outcome::DoesNotHold { step_index, reason }) => {
            let at = step_index.map_or_else(String::new, |i| format!(" (step {i})"));
            return error(StatusCode::CONFLICT, key_codes::DOES_NOT_HOLD, format!("{reason}{at}")).into_response();
        }
        Ok(Outcome::Unavailable(reason)) => {
            return error(StatusCode::SERVICE_UNAVAILABLE, key_codes::UNAVAILABLE, reason.to_string()).into_response();
        }
        Err(_) => {
            return error(StatusCode::INTERNAL_SERVER_ERROR, codes::INTERNAL, "evaluation task failed").into_response();
        }
    };

    let package_hash = B256::from(opened.package_hash);
    match opened.release(&requester, &req.request_hash.0, &mut OsRng) {
        Ok(r) => Enveloped::ok(ReleasePayload {
            clear: r.clear,
            reply: r.reply.into(),
            keysHash: B256::from(r.keys_hash),
            packageHash: package_hash,
            requestHash: req.request_hash,
            blockNumber: block_number,
            blockHash: block_hash,
        })
        .into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, codes::INTERNAL, e.to_string()).into_response(),
    }
}

/// The path must begin with the opening step on this package and this requester: prepared
/// with the pinned verifier, required to hold, with the inputs and the proof that follow from
/// the package, the request's openings and the requester, and verified before anything else
/// can touch its inputs.
fn check_opening_step(
    steps: &[Step],
    opened: &seal::OpenedRequest,
    openings: &seal::Openings,
    requester: &seal::Requester,
    pins: &Pins,
) -> Result<(), &'static str> {
    let expected_inputs: Vec<B256> = opened.opening_inputs(requester).into_iter().map(B256::from).collect();
    let expected_proof = [openings.rv_pre, openings.unseal_root, openings.metadata_root].concat();
    match steps {
        [Step::PrepareNextProof { verifier, must_be_true: true, public_inputs, proof }, Step::ChainProofVerify { .. }, ..] => {
            if *verifier != pins.opening_verifier {
                return Err("the condition path does not start with the opening step");
            }
            if proof.as_ref() != expected_proof.as_slice()
                || public_inputs.len() != expected_inputs.len()
                || public_inputs[..REQUESTER_INPUT] != expected_inputs[..REQUESTER_INPUT]
            {
                return Err("the opening step is not on the openings of this package");
            }
            if public_inputs[REQUESTER_INPUT..] != expected_inputs[REQUESTER_INPUT..] {
                return Err("the condition path was not proven for the reply key of this request");
            }
            Ok(())
        }
        _ => Err("the condition path does not start with the opening step"),
    }
}

/// The first opening input that depends on the requester (see `seal::opening_inputs`).
const REQUESTER_INPUT: usize = 7;

/// The verifier contracts the structural rules refer to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pins {
    pub opening_verifier: Address,
    pub keccak_tree_entry: Address,
    pub merkle_tree_proof: Address,
    pub top_level_merkle_proof: Address,
}

impl Pins {
    pub fn of(policy: &PolicyConfig) -> Self {
        Self {
            opening_verifier: policy.opening_verifier,
            keccak_tree_entry: policy.keccak_tree_entry,
            merkle_tree_proof: policy.merkle_tree_proof,
            top_level_merkle_proof: policy.top_level_merkle_proof,
        }
    }

    fn complete(&self) -> bool {
        ![self.opening_verifier, self.keccak_tree_entry, self.merkle_tree_proof, self.top_level_merkle_proof]
            .iter()
            .any(|a| a.is_zero())
    }
}

/// What a signal is known to be, given the steps that produced it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Label {
    Unknown,
    /// The reveal value of the package (output 0 of the opening step).
    RevealValue,
    /// Its leaf in a publication round's tree.
    Entry,
    /// The root of that round's tree.
    RoundRoot,
    /// A root of the data stream's value tree that contains the round.
    ValueRoot,
    /// A root of the data stream's accumulator that contains that value root.
    DualRoot,
}

// Public signal positions of the inclusion verifiers (see @nihilium-pq/core, proofs/lib).
const ENTRY_PLAIN: usize = 0;
const ENTRY_HASH: usize = 1;
const TREE_ROOT: usize = 0;
const TREE_LEAF: usize = 1;
const TOP_ROOT: usize = 0;
const TOP_SUBTREE_ROOT: usize = 2;

fn index(v: U256) -> Result<usize, &'static str> {
    // Far above any real path; keeps the arithmetic below trivially safe.
    if v > U256::from(4096u32) { Err("condition path: index out of range") } else { Ok(v.to::<usize>()) }
}

/// The data streams in which the path shows the package's reveal value to be published.
///
/// Follows the actions without evaluating them and tracks where each signal comes from. A data
/// stream counts only if the root checked against it is derived from the reveal value through
/// the pinned verifiers, each required to hold: entry hash, round tree, value tree, accumulator.
/// The same rule as `anchoredDataStreams` in `@nihilium-pq/core`.
pub fn anchored_datastreams(steps: &[Step], policy: &Pins) -> Result<Vec<Address>, &'static str> {
    let mut outputs: Vec<Label> = Vec::new();
    let mut prepared: Option<(Address, bool, Vec<Label>)> = None;
    let mut proof_index = 0usize;
    let mut streams = Vec::new();

    for step in steps {
        match step {
            Step::PrepareNextProof { verifier, must_be_true, public_inputs, .. } => {
                prepared = Some((*verifier, *must_be_true, vec![Label::Unknown; public_inputs.len()]));
                proof_index += 1;
            }
            Step::StaticInput { public_input_index, .. } => {
                let (_, _, inputs) = prepared.as_mut().ok_or("condition path: static_input without a prepared proof")?;
                let i = index(*public_input_index)?;
                *inputs.get_mut(i).ok_or("condition path: static_input index out of range")? = Label::Unknown;
            }
            Step::PassSignal { public_input_indexes, output_indexes } => {
                let (_, _, inputs) = prepared.as_mut().ok_or("condition path: pass_signal without a prepared proof")?;
                let (start, count, from) =
                    (index(public_input_indexes[0])?, index(public_input_indexes[1])?, index(output_indexes[0])?);
                for k in 0..count {
                    let label = *outputs.get(from + k).ok_or("condition path: pass_signal reads past the outputs")?;
                    *inputs.get_mut(start + k).ok_or("condition path: pass_signal writes past the inputs")? = label;
                }
            }
            Step::ChainProofVerify { mask } => {
                let (verifier, holds, inputs) =
                    prepared.take().ok_or("condition path: chain_proof_verify without a prepared proof")?;
                let mut produced = vec![Label::Unknown; inputs.len()];
                let at = |i: usize| inputs.get(i).copied().unwrap_or(Label::Unknown);
                // Which output of this step is known to be what, if any.
                let learned = if !holds {
                    None
                } else if proof_index == 1 && verifier == policy.opening_verifier {
                    Some((0, Label::RevealValue))
                } else if verifier == policy.keccak_tree_entry && at(ENTRY_PLAIN) == Label::RevealValue {
                    Some((ENTRY_HASH, Label::Entry))
                } else if verifier == policy.merkle_tree_proof {
                    match at(TREE_LEAF) {
                        Label::Entry => Some((TREE_ROOT, Label::RoundRoot)),
                        Label::ValueRoot => Some((TREE_ROOT, Label::DualRoot)),
                        _ => None,
                    }
                } else if verifier == policy.top_level_merkle_proof && at(TOP_SUBTREE_ROOT) == Label::RoundRoot {
                    Some((TOP_ROOT, Label::ValueRoot))
                } else {
                    None
                };
                if let Some((i, label)) = learned
                    && let Some(o) = produced.get_mut(i)
                {
                    *o = label;
                }
                outputs = outputs
                    .into_iter()
                    .chain(produced)
                    .enumerate()
                    .filter(|(i, _)| *i < 256 && mask.bit(*i))
                    .map(|(_, l)| l)
                    .collect();
            }
            Step::ValidateDataRoot { datastream, output_signal_index } => {
                if outputs.get(index(*output_signal_index)?) == Some(&Label::DualRoot) {
                    streams.push(*datastream);
                }
            }
        }
    }
    Ok(streams)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Pins {
        Pins {
            opening_verifier: Address::repeat_byte(0x01),
            keccak_tree_entry: Address::repeat_byte(0x02),
            merkle_tree_proof: Address::repeat_byte(0x03),
            top_level_merkle_proof: Address::repeat_byte(0x04),
        }
    }

    fn prepare(verifier: Address, inputs: usize, holds: bool) -> Step {
        Step::PrepareNextProof {
            verifier,
            must_be_true: holds,
            public_inputs: vec![B256::ZERO; inputs],
            proof: Bytes::new(),
        }
    }
    fn pass(input: u64, output: u64) -> Step {
        Step::PassSignal {
            public_input_indexes: [U256::from(input), U256::from(1)],
            output_indexes: [U256::from(output), U256::from(1)],
        }
    }
    fn verify(mask: u64) -> Step {
        Step::ChainProofVerify { mask: U256::from(mask) }
    }

    /// Opening, entry hash, round tree, value tree, accumulator, data root: each step keeps
    /// only the one output the next step reads.
    fn anchored(p: &Pins, stream: Address) -> Vec<Step> {
        vec![
            prepare(p.opening_verifier, seal::OPENING_INPUTS, true),
            verify(0b1),
            prepare(p.keccak_tree_entry, 2, true),
            pass(0, 0),
            verify(0b100),
            prepare(p.merkle_tree_proof, 3, true),
            pass(1, 0),
            verify(0b10),
            prepare(p.top_level_merkle_proof, 5, true),
            pass(2, 0),
            verify(0b10),
            prepare(p.merkle_tree_proof, 3, true),
            pass(1, 0),
            verify(0b10),
            Step::ValidateDataRoot { datastream: stream, output_signal_index: U256::ZERO },
        ]
    }

    #[test]
    fn the_full_inclusion_chain_counts() {
        let p = policy();
        let stream = Address::repeat_byte(0xd5);
        assert_eq!(anchored_datastreams(&anchored(&p, stream), &p).unwrap(), vec![stream]);
    }

    #[test]
    fn a_broken_link_does_not_count() {
        let p = policy();
        let stream = Address::repeat_byte(0xd5);
        let good = anchored(&p, stream);
        let none = |steps: &[Step]| anchored_datastreams(steps, &p).unwrap().is_empty();

        // the opening step alone, or a data root that is not derived from anything
        assert!(none(&good[..2]));
        assert!(none(&[good[0].clone(), good[1].clone(), good[14].clone()]));

        // the entry hash of another value: nothing passed into the entry step
        let mut s = good.clone();
        s.remove(3);
        assert!(none(&s));

        // the passed reveal value overwritten by a static input before the step is verified
        let mut s = good.clone();
        s.insert(4, Step::StaticInput { public_input_index: U256::ZERO, value: B256::repeat_byte(9) });
        assert!(none(&s));

        // a step that is allowed to fail proves nothing
        for i in [2usize, 5, 8, 11] {
            let mut s = good.clone();
            if let Step::PrepareNextProof { must_be_true, .. } = &mut s[i] {
                *must_be_true = false;
            }
            assert!(none(&s), "step {i} allowed to fail");
        }

        // another verifier in the place of a pinned one
        for i in [2usize, 5, 8, 11] {
            let mut s = good.clone();
            if let Step::PrepareNextProof { verifier, .. } = &mut s[i] {
                *verifier = Address::repeat_byte(0xee);
            }
            assert!(none(&s), "step {i} with another verifier");
        }

        // the round root passed into the leaf position of the value tree step
        let mut s = good.clone();
        s[9] = pass(0, 0);
        assert!(none(&s));

        // a later opening-verifier step is not this package's opening
        let mut s = vec![prepare(Address::repeat_byte(0xee), 1, true), verify(0)];
        s.extend(good.clone());
        assert!(none(&s));

        // a mask that drops the output the next step would read
        let mut s = good.clone();
        s[4] = verify(0b001);
        assert!(none(&s));
    }

    /// The request as `EnclaveKeyBackend` of `@nihilium-pq/core` writes it: checksummed addresses,
    /// 32-byte words as hex, numbers as canonical hex quantities.
    #[test]
    fn parses_the_request_the_operator_service_sends() {
        let word = format!("0x{}", "ab".repeat(32));
        let json = serde_json::json!({
            "body": "0x0001",
            "wrapped": "0x02",
            "openings": { "rv_pre": word, "unseal_root": word, "metadata_root": word },
            "reply_key": "0x03",
            "request_hash": word,
            "steps": [
                { "action": "prepare_next_proof", "verifier": "0x5FbDB2315678afecb367f032d93F642f64180aa3",
                  "must_be_true": true, "public_inputs": [word, word], "proof": "0x" },
                { "action": "static_input", "public_input_index": "0x0", "value": word },
                { "action": "pass_signal", "public_input_indexes": ["0x2", "0x1"], "output_signal_indexes": ["0x0", "0x1"] },
                { "action": "chain_proof_verify", "mask": "0x1f" },
                { "action": "validate_data_root", "datastream": "0x5FbDB2315678afecb367f032d93F642f64180aa3",
                  "output_signal_index": "0x0" },
            ],
            "path_proof": { "elements": [word], "index": "0x1" },
        });
        let req: ReleaseRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.path_proof.index, U256::from(1));
        let steps: Vec<Step> = req.steps.into_iter().map(Step::from).collect();
        assert!(matches!(&steps[0], Step::PrepareNextProof { must_be_true: true, public_inputs, .. } if public_inputs.len() == 2));
        assert_eq!(steps[1], Step::StaticInput { value: B256::repeat_byte(0xab), public_input_index: U256::ZERO });
        assert_eq!(
            steps[2],
            Step::PassSignal {
                public_input_indexes: [U256::from(2), U256::from(1)],
                output_indexes: [U256::ZERO, U256::from(1)],
            }
        );
        assert_eq!(steps[3], Step::ChainProofVerify { mask: U256::from(0x1f) });
        // an action the enclave does not know is an error, not something it skips
        let unknown = serde_json::json!({ "action": "chain_proof_fork" });
        assert!(serde_json::from_value::<StepJson>(unknown).is_err());
    }

    /// The opening step must carry the requester the keys are released to.
    #[test]
    fn the_opening_step_names_the_requester() {
        let p = policy();
        let keys = seal::ProcessorKeys::from_seeds(&[1; 32], &[2; 32]);
        let openings = seal::Openings { rv_pre: [3; 32], unseal_root: [4; 32], metadata_root: [5; 32] };
        let package = keys.create_package(1, [9; 20], openings.commitments(), &mut OsRng);
        let opened = keys.open_request(&package.body.to_bytes(), &package.wrapped, &openings).unwrap();
        let alice = seal::Requester::key(seal::reply_keygen(&mut OsRng).public());
        let mallory = seal::Requester::key(seal::reply_keygen(&mut OsRng).public());

        let path = |requester: &seal::Requester| {
            vec![
                Step::PrepareNextProof {
                    verifier: p.opening_verifier,
                    must_be_true: true,
                    public_inputs: opened.opening_inputs(requester).into_iter().map(B256::from).collect(),
                    proof: [openings.rv_pre, openings.unseal_root, openings.metadata_root].concat().into(),
                },
                verify(0b1),
            ]
        };
        let check =
            |steps: &[Step], requester: &seal::Requester| check_opening_step(steps, &opened, &openings, requester, &p);

        assert_eq!(check(&path(&alice), &alice), Ok(()));
        assert_eq!(check(&path(&seal::Requester::Public), &seal::Requester::Public), Ok(()));
        // the same proofs with another reply key, or turned into a release in the clear
        let not_for_this_key = Err("the condition path was not proven for the reply key of this request");
        assert_eq!(check(&path(&alice), &mallory), not_for_this_key);
        assert_eq!(check(&path(&alice), &seal::Requester::Public), not_for_this_key);
        assert_eq!(check(&path(&seal::Requester::Public), &alice), not_for_this_key);
        // the seven inputs of the old opening step alone
        let mut short = path(&alice);
        if let Step::PrepareNextProof { public_inputs, .. } = &mut short[0] {
            public_inputs.truncate(7);
        }
        assert_eq!(check(&short, &alice), Err("the opening step is not on the openings of this package"));
    }

    #[test]
    fn malformed_paths_are_errors() {
        let p = policy();
        assert!(anchored_datastreams(&[verify(0)], &p).is_err());
        assert!(anchored_datastreams(&[pass(0, 0)], &p).is_err());
        assert!(anchored_datastreams(&[prepare(p.opening_verifier, seal::OPENING_INPUTS, true), pass(0, 5)], &p).is_err());
        let huge = Step::ValidateDataRoot { datastream: Address::ZERO, output_signal_index: U256::MAX };
        assert!(anchored_datastreams(&[huge], &p).is_err());
    }
}
