//! Decides whether a `ChainedProofV2` condition chain holds at a finalized block
//! (spec §5.5, §5.6).
//!
//! The chain runs in revm against a [`ProofDb`] bound to the verified header's
//! `state_root`. Each step calls the matching `_dryrun_*` function of the pinned
//! `ChainedProofV2` contract, starting from the canonical initial state (everything
//! empty except `initiator`). Every contract the chain touches must be eligible at
//! that block (ConditionVerifierRegistry or DatastreamRegistry).

mod exec;
mod inspector;
mod types;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use alloy_primitives::{Address, B256, Bytes, keccak256};
use alloy_sol_types::{SolCall, SolValue};
use revm::precompile::{PrecompileSpecId, Precompiles};
use tee_abi::{
    IChainedProofV2, IConditionVerifierRegistry, IDatastreamRegistry, IImageRegistry, ProvingStateV2,
};
use tee_header::{BlockSel, HeaderError, HeaderSource, VerifiedExecHeader};
use tee_policy::PolicyConfig;
use tee_proofdb::{ExecRpc, ProofDb};

use exec::{CallResult, Env, spec_for, unavailable_from_db};
pub use inspector::TouchRecorder;
pub use types::{ConditionSpec, DoesNotHold, Outcome, PathProof, Step, UnavailableReason};

/// The image's own registry status, maintained by the service's self-check (spec §6).
/// Starts as `Unknown`, and evaluation refuses (`Unavailable(ImageRevoked)`) until a
/// check against the finalized head has found the image acceptable.
#[derive(Debug, Default)]
pub struct ImageGate(AtomicU8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageStatus {
    Unknown = 0,
    Acceptable = 1,
    NotAcceptable = 2,
}

impl ImageGate {
    pub fn new(status: ImageStatus) -> Self {
        Self(AtomicU8::new(status as u8))
    }
    pub fn set(&self, s: ImageStatus) {
        self.0.store(s as u8, Ordering::SeqCst);
    }
    pub fn get(&self) -> ImageStatus {
        match self.0.load(Ordering::SeqCst) {
            1 => ImageStatus::Acceptable,
            2 => ImageStatus::NotAcceptable,
            _ => ImageStatus::Unknown,
        }
    }
}

/// The root a path hash leads to along a Merkle proof: `keccak256(left || right)` at each
/// level, the side given by the bits of `proof.index`. With an empty proof, the path hash.
///
/// The caller must have checked that the proof has at most 256 levels.
pub fn unseal_root(current_hash: B256, proof: &PathProof) -> B256 {
    let mut node = current_hash;
    for (level, sibling) in proof.elements.iter().enumerate() {
        let mut buf = [0u8; 64];
        let (left, right) = if proof.index.bit(level) { (sibling, &node) } else { (&node, sibling) };
        buf[..32].copy_from_slice(left.as_slice());
        buf[32..].copy_from_slice(right.as_slice());
        node = keccak256(buf);
    }
    node
}

pub struct Evaluator<R> {
    policy: Arc<PolicyConfig>,
    headers: Arc<dyn HeaderSource>,
    rpc: R,
    gate: Arc<ImageGate>,
}

fn unavailable_from_header(e: HeaderError) -> UnavailableReason {
    match e {
        HeaderError::NotSynced => UnavailableReason::NotSynced,
        HeaderError::NotFinalized(n) => UnavailableReason::NotFinalized(n),
        HeaderError::TooOld(n) => UnavailableReason::TooOld(n),
        HeaderError::SourceDisagreement => UnavailableReason::SourceDisagreement,
        HeaderError::Rpc(s) => UnavailableReason::Rpc(s),
        other => UnavailableReason::Proof(other.to_string()),
    }
}

/// Early exit carrying a final [`Outcome`].
type Flow<T> = Result<T, Outcome>;

fn unavailable(r: UnavailableReason) -> Outcome {
    Outcome::Unavailable(r)
}

fn not_hold(step_index: Option<usize>, reason: DoesNotHold) -> Outcome {
    Outcome::DoesNotHold { step_index, reason }
}

impl<R: ExecRpc + Clone> Evaluator<R> {
    pub fn new(
        policy: Arc<PolicyConfig>,
        headers: Arc<dyn HeaderSource>,
        rpc: R,
        gate: Arc<ImageGate>,
    ) -> Self {
        Self { policy, headers, rpc, gate }
    }

    pub fn policy(&self) -> &PolicyConfig {
        &self.policy
    }

    pub fn headers(&self) -> &Arc<dyn HeaderSource> {
        &self.headers
    }

    pub fn rpc(&self) -> &R {
        &self.rpc
    }

    /// Spec §5.6. Blocking: call from a blocking thread.
    pub fn evaluate_condition(&self, spec: &ConditionSpec, steps: &[Step], block: BlockSel) -> Outcome {
        match self.evaluate_inner(spec, steps, block) {
            Ok(o) | Err(o) => o,
        }
    }

    /// The image self-check (spec §6): `ImageRegistry.isAcceptable(image_id)` at the
    /// selected verified block, executed through the same proofdb/revm path, after
    /// checking the registry's pinned code hash. Independent of the [`ImageGate`] (it is
    /// what sets it). Blocking.
    pub fn image_acceptable(
        &self,
        image_id: B256,
        sel: BlockSel,
    ) -> Result<(bool, VerifiedExecHeader), UnavailableReason> {
        let flow = || -> Flow<(bool, VerifiedExecHeader)> {
            let reg = self.policy.image_registry;
            if reg.is_zero() {
                return Err(unavailable(UnavailableReason::PolicyPinMismatch(reg)));
            }
            let header = self.headers.select(sel).map_err(|e| unavailable(unavailable_from_header(e)))?;
            let db = ProofDb::new(self.rpc.clone(), header.number, header.state_root);
            let run = BlockRun::new(&self.policy, &header, &db)?;
            let acct = db.account(reg).map_err(|e| unavailable(unavailable_from_db(e)))?;
            if acct.map(|a| a.code_hash) != Some(self.policy.image_registry_codehash) {
                return Err(unavailable(UnavailableReason::PolicyPinMismatch(reg)));
            }
            // A pinned registry that reverts on a view is broken, not "not acceptable".
            let out = run
                .view(reg, IImageRegistry::isAcceptableCall { imageId: image_id }.abi_encode())?
                .ok_or_else(|| unavailable(UnavailableReason::Internal("isAcceptable reverted".into())))?;
            let ok = bool::abi_decode(&out)
                .map_err(|_| unavailable(UnavailableReason::Internal("isAcceptable: bad return data".into())))?;
            Ok((ok, header))
        };
        flow().map_err(|o| match o {
            Outcome::Unavailable(r) => r,
            other => UnavailableReason::Internal(format!("{other:?}")),
        })
    }

    fn evaluate_inner(&self, spec: &ConditionSpec, steps: &[Step], sel: BlockSel) -> Flow<Outcome> {
        if self.gate.get() != ImageStatus::Acceptable {
            return Err(unavailable(UnavailableReason::ImageRevoked));
        }
        if steps.is_empty() {
            return Err(not_hold(None, DoesNotHold::EmptyChain));
        }
        if spec.path_proof.elements.len() > 256 {
            return Err(not_hold(None, DoesNotHold::BadPathProof));
        }
        if steps.len() as u64 > self.policy.max_steps {
            return Err(not_hold(
                None,
                DoesNotHold::TooManySteps { got: steps.len(), max: self.policy.max_steps },
            ));
        }

        let header = self.headers.select(sel).map_err(|e| unavailable(unavailable_from_header(e)))?;
        let db = ProofDb::new(self.rpc.clone(), header.number, header.state_root);
        let run = BlockRun::new(&self.policy, &header, &db)?;
        run.check_pins()?;

        let mut state = ProvingStateV2 { initiator: spec.initiator, ..Default::default() };
        let mut eligible: HashMap<Address, bool> = HashMap::new();
        for (i, step) in steps.iter().enumerate() {
            state = run.apply_step(i, step, state, &mut eligible)?;
        }

        if !state.prepared_proof.is_empty() || !state.prepared_public_inputs.is_empty() {
            return Err(not_hold(None, DoesNotHold::UnfinishedChain));
        }
        if unseal_root(state.current_hash, &spec.path_proof) != spec.expected_unseal_root {
            return Err(not_hold(None, DoesNotHold::RootMismatch));
        }
        for (index, value) in &spec.required_outputs {
            if state.outputs.get(*index as usize) != Some(value) {
                return Err(not_hold(None, DoesNotHold::RequiredOutputMismatch { index: *index }));
            }
        }
        let final_state_hash = run.hash_state(&state)?;
        Ok(Outcome::Holds {
            block_number: header.number,
            block_hash: header.hash,
            state_root: header.state_root,
            final_state_hash,
        })
    }
}

/// Evaluation context for one verified block.
struct BlockRun<'a, R> {
    policy: &'a PolicyConfig,
    env: Env<'a, R>,
    precompiles: &'static Precompiles,
}

impl<'a, R: ExecRpc> BlockRun<'a, R> {
    fn new(policy: &'a PolicyConfig, header: &VerifiedExecHeader, db: &'a ProofDb<R>) -> Flow<Self> {
        let fork = policy
            .exec_fork_at(header.timestamp)
            .ok_or_else(|| unavailable(UnavailableReason::UnsupportedFork(header.timestamp)))?;
        let spec = spec_for(fork);
        Ok(Self {
            policy,
            env: Env::new(db, header, policy, spec),
            precompiles: Precompiles::new(PrecompileSpecId::from_spec_id(spec)),
        })
    }

    /// Spec §5.5 item 2: every pinned contract has its pinned code hash at B.
    fn check_pins(&self) -> Flow<()> {
        let p = self.policy;
        let pins = [
            (p.chained_proof, p.chained_proof_codehash),
            (p.contract_registry, p.contract_registry_codehash),
            (p.datastream_registry, p.datastream_registry_codehash),
        ];
        for (addr, hash) in pins {
            if addr.is_zero() {
                continue; // not deployed: the dependent checks fail closed instead
            }
            let acct = self.env.db.account(addr).map_err(|e| unavailable(unavailable_from_db(e)))?;
            if acct.map(|a| a.code_hash) != Some(hash) {
                return Err(unavailable(UnavailableReason::PolicyPinMismatch(addr)));
            }
        }
        Ok(())
    }

    fn view(&self, to: Address, data: Vec<u8>) -> Flow<Option<Bytes>> {
        match self.env.call(to, data.into()).map_err(unavailable)? {
            CallResult::Success(b) => Ok(Some(b)),
            CallResult::Revert(_) | CallResult::Halt(_) => Ok(None),
        }
    }

    fn view_bool(&self, to: Address, data: Vec<u8>) -> Flow<bool> {
        Ok(self.view(to, data)?.and_then(|b| bool::abi_decode(&b).ok()).unwrap_or(false))
    }

    /// `PrepareNextProof` targets: a registered CONDITION whose code and dependencies
    /// are unchanged (`isRegistered && verifyIntegrity`, as `SlashingAuthority` does).
    fn condition_eligible(&self, verifier: Address) -> Flow<bool> {
        let cvr = self.policy.contract_registry;
        if cvr.is_zero() {
            return Ok(false);
        }
        Ok(self.view_bool(cvr, IConditionVerifierRegistry::isRegisteredCall { verifier }.abi_encode())?
            && self.view_bool(cvr, IConditionVerifierRegistry::verifyIntegrityCall { verifier }.abi_encode())?)
    }

    fn datastream_registered(&self, addr: Address) -> Flow<bool> {
        let dsr = self.policy.datastream_registry;
        if dsr.is_zero() {
            return Ok(false);
        }
        self.view_bool(dsr, IDatastreamRegistry::contractRegisteredCall(addr).abi_encode())
    }

    /// Any touched contract: an active CVR entry (any role) whose registered code hash
    /// equals its proven code hash at B, or a registered datastream.
    fn touched_eligible(&self, addr: Address) -> Flow<bool> {
        let cvr = self.policy.contract_registry;
        if !cvr.is_zero()
            && self.view_bool(cvr, IConditionVerifierRegistry::isActiveCall { addr }.abi_encode())?
        {
            let registered = self
                .view(cvr, IConditionVerifierRegistry::getCodeHashCall { addr }.abi_encode())?
                .and_then(|b| B256::abi_decode(&b).ok());
            let proven = self
                .env
                .db
                .account(addr)
                .map_err(|e| unavailable(unavailable_from_db(e)))?
                .map(|a| a.code_hash);
            if registered.is_some() && registered == proven {
                return Ok(true);
            }
        }
        self.datastream_registered(addr)
    }

    fn is_exempt(&self, addr: &Address) -> bool {
        let p = self.policy;
        *addr == p.chained_proof
            || *addr == p.contract_registry
            || *addr == p.datastream_registry
            || *addr == p.image_registry
            || self.precompiles.contains(addr)
    }

    fn apply_step(
        &self,
        i: usize,
        step: &Step,
        state: ProvingStateV2,
        eligible: &mut HashMap<Address, bool>,
    ) -> Flow<ProvingStateV2> {
        // Step-specific eligibility, before running anything.
        match step {
            Step::PrepareNextProof { verifier, .. } if !self.condition_eligible(*verifier)? => {
                return Err(not_hold(
                    Some(i),
                    DoesNotHold::NotEligible {
                        address: *verifier,
                        why: "verifier is not a registered condition with intact code",
                    },
                ));
            }
            Step::ValidateDataRoot { datastream, .. } if !self.datastream_registered(*datastream)? => {
                return Err(not_hold(
                    Some(i),
                    DoesNotHold::NotEligible {
                        address: *datastream,
                        why: "datastream is not in the DatastreamRegistry",
                    },
                ));
            }
            _ => {}
        }

        let data = encode_step(state, step);
        let mut rec = TouchRecorder::default();
        let result = self
            .env
            .call_recorded(self.policy.chained_proof, data, &mut rec)
            .map_err(unavailable)?;

        // Eligibility of everything touched, also on revert: a step that reaches an
        // ineligible contract does not hold, whatever it returned.
        for addr in &rec.touched {
            if self.is_exempt(addr) {
                continue;
            }
            let ok = match eligible.get(addr) {
                Some(ok) => *ok,
                None => {
                    let ok = self.touched_eligible(*addr)?;
                    eligible.insert(*addr, ok);
                    ok
                }
            };
            if !ok {
                return Err(not_hold(
                    Some(i),
                    DoesNotHold::NotEligible {
                        address: *addr,
                        why: "touched contract is neither an active registry entry with intact code nor a registered datastream",
                    },
                ));
            }
        }
        if let Some(op) = rec.unsupported_opcode {
            return Err(not_hold(Some(i), DoesNotHold::UnsupportedOpcode(op)));
        }

        match result {
            CallResult::Success(out) => decode_state(step, &out)
                .ok_or_else(|| not_hold(Some(i), DoesNotHold::BadReturnData)),
            CallResult::Revert(out) => Err(not_hold(Some(i), DoesNotHold::Reverted(out))),
            CallResult::Halt(why) => Err(not_hold(Some(i), DoesNotHold::Halted(why))),
        }
    }

    fn hash_state(&self, state: &ProvingStateV2) -> Flow<B256> {
        let data = IChainedProofV2::hashProvingStateCall { state: state.clone() }.abi_encode();
        match self.env.call(self.policy.chained_proof, data.into()).map_err(unavailable)? {
            CallResult::Success(b) => B256::abi_decode(&b)
                .map_err(|_| unavailable(UnavailableReason::Internal("hashProvingState output".into()))),
            _ => Err(unavailable(UnavailableReason::Internal("hashProvingState failed".into()))),
        }
    }
}

fn encode_step(state: ProvingStateV2, step: &Step) -> Bytes {
    use IChainedProofV2 as C;
    match step.clone() {
        Step::PrepareNextProof { verifier, must_be_true, public_inputs, proof } => {
            C::_dryrun_prepare_next_proofCall {
                state,
                _verifier: verifier,
                _verifierMustBeTrue: must_be_true,
                _publicInputs: public_inputs,
                _proof: proof,
            }
            .abi_encode()
        }
        Step::ValidateDataRoot { datastream, output_signal_index } => {
            C::_dryrun_validate_data_rootCall { state, datastream, output_signal_index }.abi_encode()
        }
        Step::StaticInput { value, public_input_index } => {
            C::_dryrun_chain_static_inputCall { state, value, public_input_index }.abi_encode()
        }
        Step::PassSignal { public_input_indexes, output_indexes } => {
            C::_dryrun_chain_pass_signalCall { state, public_input_indexes, output_indexes }
                .abi_encode()
        }
        // `ignore_proof` is always false; see `Step`.
        Step::ChainProofVerify { mask } => {
            C::_dryrun_chain_proof_verifyCall { state, mask, ignore_proof: false }.abi_encode()
        }
    }
    .into()
}

fn decode_state(step: &Step, out: &[u8]) -> Option<ProvingStateV2> {
    use IChainedProofV2 as C;
    match step {
        Step::PrepareNextProof { .. } => C::_dryrun_prepare_next_proofCall::abi_decode_returns(out),
        Step::ValidateDataRoot { .. } => C::_dryrun_validate_data_rootCall::abi_decode_returns(out),
        Step::StaticInput { .. } => C::_dryrun_chain_static_inputCall::abi_decode_returns(out),
        Step::PassSignal { .. } => C::_dryrun_chain_pass_signalCall::abi_decode_returns(out),
        Step::ChainProofVerify { .. } => C::_dryrun_chain_proof_verifyCall::abi_decode_returns(out),
    }
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::U256;

    fn node(left: B256, right: B256) -> B256 {
        keccak256([left.as_slice(), right.as_slice()].concat())
    }

    #[test]
    fn unseal_root_without_a_proof_is_the_path_hash() {
        let h = B256::repeat_byte(7);
        assert_eq!(unseal_root(h, &PathProof::default()), h);
    }

    #[test]
    fn unseal_root_follows_the_index_bits() {
        let (leaf, s0, s1) = (B256::repeat_byte(1), B256::repeat_byte(2), B256::repeat_byte(3));
        // index 0b01: right child at level 0, left child at level 1
        let proof = PathProof { elements: vec![s0, s1], index: U256::from(1) };
        assert_eq!(unseal_root(leaf, &proof), node(node(s0, leaf), s1));
        // index 0b10: left at level 0, right at level 1
        let proof = PathProof { elements: vec![s0, s1], index: U256::from(2) };
        assert_eq!(unseal_root(leaf, &proof), node(s1, node(leaf, s0)));
        // another position gives another root
        let other = PathProof { elements: vec![s0, s1], index: U256::ZERO };
        assert_ne!(unseal_root(leaf, &other), unseal_root(leaf, &proof));
    }

    #[test]
    fn verify_step_never_ignores_proof() {
        let data = encode_step(ProvingStateV2::default(), &Step::ChainProofVerify { mask: U256::from(3) });
        let call = IChainedProofV2::_dryrun_chain_proof_verifyCall::abi_decode(&data).unwrap();
        assert!(!call.ignore_proof);
        assert_eq!(call.mask, U256::from(3));
    }

    #[test]
    fn gate_defaults_closed() {
        assert_eq!(ImageGate::default().get(), ImageStatus::Unknown);
    }
}
