//! Evaluator against real contracts on anvil (spec §12 "Chain verification",
//! "Conditions", "Integration").

use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::{SolCall, SolValue};
use serde_json::json;
use tee_evaluator::{
    ConditionSpec, DoesNotHold, ImageGate, ImageStatus, Outcome, Step, UnavailableReason,
    unseal_root, PathProof,
};
use tee_header::{BlockSel, HeaderSource};
use tee_integration_tests::tamper::{Tamper, TamperingRpc};
use tee_integration_tests::*;
use tee_proofdb::ExecRpc;

const INITIATOR: Address = Address::repeat_byte(0xaa);

fn spec_for(w: &World, steps: &[Step]) -> ConditionSpec {
    let st = w.reference(INITIATOR, steps).expect("reference chain succeeds");
    ConditionSpec {
        expected_unseal_root: unseal_root(st.current_hash, &PathProof::default()),
        path_proof: PathProof::default(),
        initiator: INITIATOR,
        required_outputs: vec![],
    }
}

fn not_eligible(o: &Outcome) -> Option<Address> {
    match o {
        Outcome::DoesNotHold { reason: DoesNotHold::NotEligible { address, .. }, .. } => Some(*address),
        _ => None,
    }
}

#[test]
fn simple_chain_holds_and_matches_onchain_hash() {
    let w = World::new();
    let steps = prepare_verify(w.manual_choice, vec![word(1)], 0b1);
    let spec = spec_for(&w, &steps);
    let (ev, _) = w.evaluator();
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    let Outcome::Holds { block_number, final_state_hash, .. } = o else { panic!("{o:?}") };
    assert_eq!(block_number, w.block_number());

    // final_state_hash equals hashProvingState of the reference final state on-chain.
    let st = w.reference(INITIATOR, &steps).unwrap();
    let data = tee_abi::IChainedProofV2::hashProvingStateCall { state: st }.abi_encode();
    let h: Bytes = w
        .rpc
        .call("eth_call", json!([{ "to": w.chained_proof, "data": Bytes::from(data) }, "latest"]))
        .unwrap();
    assert_eq!(B256::abi_decode(&h).unwrap(), final_state_hash);
}

#[test]
fn wrong_root_does_not_hold() {
    let w = World::new();
    let steps = prepare_verify(w.manual_choice, vec![word(1)], 0b1);
    let mut spec = spec_for(&w, &steps);
    spec.expected_unseal_root.0[31] ^= 1;
    let (ev, _) = w.evaluator();
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    assert!(matches!(o, Outcome::DoesNotHold { reason: DoesNotHold::RootMismatch, .. }), "{o:?}");
}

#[test]
fn a_path_under_a_committed_tree_holds_only_with_its_own_proof() {
    // A package bound to two alternative paths commits to the root of a tree over their hashes.
    // Either path holds with its Merkle proof; a path does not hold with the other's proof, and
    // a path that is not in the tree does not hold at all.
    use alloy_primitives::keccak256;
    let w = World::new();
    let path_a = prepare_verify(w.manual_choice, vec![word(1)], 0b1);
    // the second path has one more step than the first
    let path_b = [path_a.clone(), prepare_verify(w.manual_choice, vec![word(1)], 0b11)].concat();
    let hash = |steps: &[Step]| w.reference(INITIATOR, steps).expect("reference chain succeeds").current_hash;
    let (leaf_a, leaf_b) = (hash(&path_a), hash(&path_b));
    assert_ne!(leaf_a, leaf_b);
    let filler = B256::repeat_byte(0x5a);
    let pair = keccak256([leaf_a.as_slice(), leaf_b.as_slice()].concat());
    let root = keccak256([pair.as_slice(), filler.as_slice()].concat());
    let spec = |sibling: B256, index: u64| ConditionSpec {
        expected_unseal_root: root,
        path_proof: PathProof { elements: vec![sibling, filler], index: U256::from(index) },
        initiator: INITIATOR,
        required_outputs: vec![],
    };
    let (ev, _) = w.evaluator();

    assert!(ev.evaluate_condition(&spec(leaf_b, 0), &path_a, BlockSel::Finalized).holds());
    assert!(ev.evaluate_condition(&spec(leaf_a, 1), &path_b, BlockSel::Finalized).holds());
    // the proof of the other position
    let o = ev.evaluate_condition(&spec(leaf_b, 1), &path_a, BlockSel::Finalized);
    assert!(matches!(o, Outcome::DoesNotHold { reason: DoesNotHold::RootMismatch, .. }), "{o:?}");
    // the root itself is not a path
    let o = ev.evaluate_condition(
        &ConditionSpec { path_proof: PathProof::default(), ..spec(leaf_b, 0) },
        &path_a,
        BlockSel::Finalized,
    );
    assert!(matches!(o, Outcome::DoesNotHold { reason: DoesNotHold::RootMismatch, .. }), "{o:?}");
    // a path that verifies but was never committed to
    let rogue = [path_b.clone(), prepare_verify(w.manual_choice, vec![word(1)], 0b111)].concat();
    assert!(w.reference(INITIATOR, &rogue).is_some(), "the rogue path verifies on its own");
    let o = ev.evaluate_condition(&spec(leaf_b, 0), &rogue, BlockSel::Finalized);
    assert!(matches!(o, Outcome::DoesNotHold { reason: DoesNotHold::RootMismatch, .. }), "{o:?}");
    // an over-long proof is refused before anything runs
    let long = ConditionSpec {
        expected_unseal_root: root,
        path_proof: PathProof { elements: vec![filler; 257], index: U256::ZERO },
        initiator: INITIATOR,
        required_outputs: vec![],
    };
    let o = ev.evaluate_condition(&long, &path_a, BlockSel::Finalized);
    assert!(matches!(o, Outcome::DoesNotHold { reason: DoesNotHold::BadPathProof, .. }), "{o:?}");
}

#[test]
fn initiator_does_not_bind_the_root() {
    // Documents a ChainedProofV2 property: `initiator` is never hashed into
    // `current_hash`, and no step reads it, so a spec for one initiator also holds
    // for another. (The caller still cannot supply any other part of the state.)
    let w = World::new();
    let steps = prepare_verify(w.manual_choice, vec![word(1)], 0b1);
    let mut spec = spec_for(&w, &steps);
    let (ev, _) = w.evaluator();
    spec.initiator = Address::repeat_byte(0xbb);
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    assert!(o.holds(), "{o:?}");
}

#[test]
fn unfinished_chain_does_not_hold() {
    let w = World::new();
    let steps = prepare_verify(w.manual_choice, vec![word(1)], 0b1)[..1].to_vec();
    let spec = spec_for(&w, &steps);
    let (ev, _) = w.evaluator();
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    assert!(matches!(o, Outcome::DoesNotHold { reason: DoesNotHold::UnfinishedChain, .. }), "{o:?}");
}

#[test]
fn empty_chain_does_not_hold() {
    let w = World::new();
    let (ev, _) = w.evaluator();
    let spec = ConditionSpec { expected_unseal_root: B256::ZERO, path_proof: PathProof::default(), initiator: INITIATOR, required_outputs: vec![] };
    let o = ev.evaluate_condition(&spec, &[], BlockSel::Finalized);
    assert!(matches!(o, Outcome::DoesNotHold { reason: DoesNotHold::EmptyChain, .. }), "{o:?}");
}

#[test]
fn failing_verifier_reverts() {
    let w = World::new();
    // ManualChoice returns false for 0, but must_be_true = true.
    let steps = prepare_verify(w.manual_choice, vec![word(0)], 0b1);
    let spec = ConditionSpec { expected_unseal_root: B256::with_last_byte(1), path_proof: PathProof::default(), initiator: INITIATOR, required_outputs: vec![] };
    let (ev, _) = w.evaluator();
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    assert!(
        matches!(o, Outcome::DoesNotHold { step_index: Some(1), reason: DoesNotHold::Reverted(_) }),
        "{o:?}"
    );
}

#[test]
fn required_outputs() {
    let w = World::new();
    let steps = prepare_verify(w.manual_choice, vec![word(1)], 0b1);
    let mut spec = spec_for(&w, &steps);
    let (ev, _) = w.evaluator();
    spec.required_outputs = vec![(0, word(1))];
    assert!(ev.evaluate_condition(&spec, &steps, BlockSel::Finalized).holds());
    spec.required_outputs = vec![(0, word(2))];
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    assert!(
        matches!(o, Outcome::DoesNotHold { reason: DoesNotHold::RequiredOutputMismatch { index: 0 }, .. }),
        "{o:?}"
    );
    spec.required_outputs = vec![(5, word(1))];
    assert!(!ev.evaluate_condition(&spec, &steps, BlockSel::Finalized).holds());
}

#[test]
fn unregistered_verifier_not_eligible() {
    let w = World::new();
    let rogue = w.deploy("ManualChoice.sol", "ManualChoice", vec![]);
    let steps = prepare_verify(rogue, vec![word(1)], 0b1);
    let spec = spec_for(&w, &steps);
    let (ev, _) = w.evaluator();
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    assert_eq!(not_eligible(&o), Some(rogue), "{o:?}");
    assert!(matches!(o, Outcome::DoesNotHold { step_index: Some(0), .. }));
}

#[test]
fn dependency_role_cannot_be_a_condition() {
    let w = World::new();
    let dep = w.deploy("ManualChoice.sol", "ManualChoice", vec![]);
    w.register(dep, ROLE_DEPENDENCY, "dep_only");
    let steps = prepare_verify(dep, vec![word(1)], 0b1);
    let spec = spec_for(&w, &steps);
    let (ev, _) = w.evaluator();
    assert_eq!(not_eligible(&ev.evaluate_condition(&spec, &steps, BlockSel::Finalized)), Some(dep));
}

#[test]
fn nested_call_target_must_be_eligible() {
    let w = World::new();
    let inner = w.deploy("ManualChoice.sol", "ManualChoice", vec![]);
    let nested = w.deploy_fixture("NestedVerifier", inner.abi_encode());
    w.register(nested, ROLE_CONDITION, "nested");
    let steps = prepare_verify(nested, vec![word(1)], 0b1);
    let spec = spec_for(&w, &steps);

    let (ev, _) = w.evaluator();
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    assert_eq!(not_eligible(&o), Some(inner), "{o:?}");

    // Registering the inner contract as a dependency makes the chain hold.
    w.register(inner, ROLE_DEPENDENCY, "inner");
    let (ev, _) = w.evaluator();
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    assert!(o.holds(), "{o:?}");
}

#[test]
fn delegatecall_code_address_must_be_eligible() {
    let w = World::new();
    let lib = w.deploy("ManualChoice.sol", "ManualChoice", vec![]);
    let deleg = w.deploy_fixture("DelegatingVerifier", lib.abi_encode());
    w.register(deleg, ROLE_CONDITION, "delegating");
    let steps = prepare_verify(deleg, vec![word(1)], 0b1);
    let spec = spec_for(&w, &steps);
    let (ev, _) = w.evaluator();
    assert_eq!(not_eligible(&ev.evaluate_condition(&spec, &steps, BlockSel::Finalized)), Some(lib));
}

#[test]
fn extcodehash_target_must_be_eligible() {
    let w = World::new();
    let probe = w.deploy_fixture("ExtCodeVerifier", vec![]);
    w.register(probe, ROLE_CONDITION, "extcode");
    let other = w.deploy("ManualChoice.sol", "ManualChoice", vec![]);
    let steps = prepare_verify(probe, vec![B256::left_padding_from(other.as_slice())], 0b1);
    let spec = spec_for(&w, &steps);
    let (ev, _) = w.evaluator();
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    assert_eq!(not_eligible(&o), Some(other), "{o:?}");
}

#[test]
fn code_changed_after_registration_not_eligible() {
    let w = World::new();
    let v = w.deploy("ManualChoice.sol", "ManualChoice", vec![]);
    w.register(v, ROLE_CONDITION, "mutable");
    let steps = prepare_verify(v, vec![word(1)], 0b1);
    let spec = spec_for(&w, &steps);
    // Swap in different code (an "upgrade"): verifyIntegrity now fails.
    let vi_code: Bytes = w.rpc.call("eth_getCode", json!([w.value_injection, "latest"])).unwrap();
    let _: serde_json::Value = w.rpc.call("anvil_setCode", json!([v, vi_code])).unwrap();
    w.mine();
    let (ev, _) = w.evaluator();
    assert_eq!(not_eligible(&ev.evaluate_condition(&spec, &steps, BlockSel::Finalized)), Some(v));
}

#[test]
fn validate_data_root() {
    let w = World::new();
    let root = B256::repeat_byte(0x77);
    let mut steps = prepare_verify(w.value_injection, vec![root], 0b1);
    steps.push(Step::ValidateDataRoot { datastream: w.datastream, output_signal_index: U256::ZERO });

    // Unknown root: the step reverts.
    let spec = ConditionSpec { expected_unseal_root: B256::ZERO, path_proof: PathProof::default(), initiator: INITIATOR, required_outputs: vec![] };
    let (ev, _) = w.evaluator();
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    assert!(matches!(o, Outcome::DoesNotHold { step_index: Some(2), reason: DoesNotHold::Reverted(_) }), "{o:?}");

    w.send(w.datastream, IFixtures::setKnownCall { root }.abi_encode());
    let spec = spec_for(&w, &steps);
    let (ev, _) = w.evaluator();
    assert!(ev.evaluate_condition(&spec, &steps, BlockSel::Finalized).holds());

    // A datastream that is not in the DatastreamRegistry is not eligible.
    let rogue = w.deploy_fixture("MockDatastream", vec![]);
    w.send(rogue, IFixtures::setKnownCall { root }.abi_encode());
    let mut rogue_steps = steps.clone();
    rogue_steps[2] = Step::ValidateDataRoot { datastream: rogue, output_signal_index: U256::ZERO };
    let spec = spec_for(&w, &rogue_steps);
    let (ev, _) = w.evaluator();
    assert_eq!(not_eligible(&ev.evaluate_condition(&spec, &rogue_steps, BlockSel::Finalized)), Some(rogue));
}

#[test]
fn datastreams_ineligible_without_registry() {
    let w = World::new();
    let root = B256::repeat_byte(0x77);
    w.send(w.datastream, IFixtures::setKnownCall { root }.abi_encode());
    let mut steps = prepare_verify(w.value_injection, vec![root], 0b1);
    steps.push(Step::ValidateDataRoot { datastream: w.datastream, output_signal_index: U256::ZERO });
    let spec = spec_for(&w, &steps);
    let mut policy = w.policy();
    policy.datastream_registry = Address::ZERO;
    policy.datastream_registry_codehash = B256::ZERO;
    let (ev, _) = w.evaluator_with(policy, w.rpc.clone());
    assert_eq!(not_eligible(&ev.evaluate_condition(&spec, &steps, BlockSel::Finalized)), Some(w.datastream));
}

#[test]
fn env_comes_from_verified_header() {
    let w = World::new();
    let tv = w.deploy_fixture("TimestampVerifier", vec![]);
    w.register(tv, ROLE_CONDITION, "timestamp");
    let head = w.latest_header();
    let steps = prepare_verify(tv, vec![word(head.timestamp)], 0b1);
    let spec = spec_for(&w, &steps);
    let (ev, headers) = w.evaluator();
    assert!(ev.evaluate_condition(&spec, &steps, BlockSel::Finalized).holds());

    // Same state root, different (verified-by-assumption) timestamp: the EVM sees the
    // header's timestamp, nothing else.
    let mut h2 = head.clone();
    h2.timestamp += 1;
    headers.set_finalized(h2);
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    assert!(matches!(o, Outcome::DoesNotHold { reason: DoesNotHold::Reverted(_), .. }), "{o:?}");
}

#[test]
fn blockhash_via_eip2935() {
    let w = World::new();
    let pv = w.deploy_fixture("ParentHashVerifier", vec![]);
    w.register(pv, ROLE_CONDITION, "parent_hash");
    w.emulate_eip2935();
    let head = w.latest_header();
    let parent = w.rpc.get_header_by_number(head.number - 1).unwrap().unwrap().hash_slow();
    let steps = prepare_verify(pv, vec![parent], 0b1);
    let spec = spec_for(&w, &steps);
    let (ev, _) = w.evaluator();
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    assert!(o.holds(), "{o:?}");
}

#[test]
fn historical_block_via_ancestry() {
    let w = World::new();
    let late = w.deploy("ManualChoice.sol", "ManualChoice", vec![]);
    let before = w.block_number();
    w.register(late, ROLE_CONDITION, "late");
    w.mine();
    w.emulate_eip2935();
    let steps = prepare_verify(late, vec![word(1)], 0b1);
    let spec = spec_for(&w, &steps);
    let (ev, headers) = w.evaluator();
    // At the block before registration the verifier is not eligible ...
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Number(before));
    assert_eq!(not_eligible(&o), Some(late), "{o:?}");
    // ... and it holds at the head.
    assert!(ev.evaluate_condition(&spec, &steps, BlockSel::Number(w.block_number())).holds());
    // The historical header is the real one.
    let h = headers.by_number(before).unwrap();
    assert_eq!(h.hash, w.rpc.get_header_by_number(before).unwrap().unwrap().hash_slow());
    // Not finalized yet.
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Number(w.block_number() + 5));
    assert!(matches!(o, Outcome::Unavailable(UnavailableReason::NotFinalized(_))), "{o:?}");
}

#[test]
fn blob_opcode_refused() {
    let w = World::new();
    let bv = w.deploy_fixture("BlobFeeVerifier", vec![]);
    w.register(bv, ROLE_CONDITION, "blobfee");
    let steps = prepare_verify(bv, vec![word(0)], 0b1);
    let spec = ConditionSpec { expected_unseal_root: B256::ZERO, path_proof: PathProof::default(), initiator: INITIATOR, required_outputs: vec![] };
    let (ev, _) = w.evaluator();
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    assert!(matches!(o, Outcome::DoesNotHold { reason: DoesNotHold::UnsupportedOpcode(0x4a), .. }), "{o:?}");
}

#[test]
fn out_of_gas_does_not_hold() {
    let w = World::new();
    let gb = w.deploy_fixture("GasBurner", vec![]);
    w.register(gb, ROLE_CONDITION, "burner");
    let steps = prepare_verify(gb, vec![word(0)], 0b1);
    let spec = ConditionSpec { expected_unseal_root: B256::ZERO, path_proof: PathProof::default(), initiator: INITIATOR, required_outputs: vec![] };
    let (ev, _) = w.evaluator();
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    // The STATICCALL runs out of gas inside ChainedProofV2, which then reverts.
    assert!(
        matches!(o, Outcome::DoesNotHold { step_index: Some(1), reason: DoesNotHold::Reverted(_) | DoesNotHold::Halted(_) }),
        "{o:?}"
    );
}

#[test]
fn pinned_codehash_mismatch_is_unavailable() {
    let w = World::new();
    let steps = prepare_verify(w.manual_choice, vec![word(1)], 0b1);
    let spec = spec_for(&w, &steps);
    let mut policy = w.policy();
    policy.chained_proof_codehash = B256::repeat_byte(1);
    let (ev, _) = w.evaluator_with(policy, w.rpc.clone());
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    assert_eq!(o, Outcome::Unavailable(UnavailableReason::PolicyPinMismatch(w.chained_proof)));
}

#[test]
fn image_gate_closed_is_unavailable() {
    let w = World::new();
    let steps = prepare_verify(w.manual_choice, vec![word(1)], 0b1);
    let spec = spec_for(&w, &steps);
    let headers = tee_header::MockHeaderSource::new(w.rpc.clone());
    headers.set_finalized(w.latest_header());
    for status in [ImageStatus::Unknown, ImageStatus::NotAcceptable] {
        let ev = tee_evaluator::Evaluator::new(
            std::sync::Arc::new(w.policy()),
            headers.clone(),
            w.rpc.clone(),
            std::sync::Arc::new(ImageGate::new(status)),
        );
        assert_eq!(
            ev.evaluate_condition(&spec, &steps, BlockSel::Finalized),
            Outcome::Unavailable(UnavailableReason::ImageRevoked)
        );
    }
}

#[test]
fn malicious_rpc_never_holds() {
    let w = World::new();
    let root = B256::repeat_byte(0x77);
    w.send(w.datastream, IFixtures::setKnownCall { root }.abi_encode());
    let mut steps = prepare_verify(w.value_injection, vec![root], 0b1);
    steps.push(Step::ValidateDataRoot { datastream: w.datastream, output_signal_index: U256::ZERO });
    let spec = spec_for(&w, &steps);
    for mode in [
        Tamper::StorageValue,
        Tamper::StorageZero,
        Tamper::AccountNonce,
        Tamper::StorageRoot,
        Tamper::AccountProofNode,
        Tamper::Code,
        Tamper::DropAccount,
        Tamper::Down,
    ] {
        let rpc = TamperingRpc::new(w.rpc.clone(), mode);
        let (ev, _) = w.evaluator_with(w.policy(), rpc.clone());
        rpc.arm();
        let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
        assert!(matches!(o, Outcome::Unavailable(_)), "{mode:?}: {o:?}");
    }
    // Sanity: the honest RPC holds.
    let (ev, _) = w.evaluator();
    assert!(ev.evaluate_condition(&spec, &steps, BlockSel::Finalized).holds());
}

#[test]
fn too_many_steps() {
    let w = World::new();
    let mut policy = w.policy();
    policy.max_steps = 1;
    let (ev, _) = w.evaluator_with(policy, w.rpc.clone());
    let steps = prepare_verify(w.manual_choice, vec![word(1)], 0b1);
    let spec = spec_for(&w, &steps);
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
    assert!(matches!(o, Outcome::DoesNotHold { reason: DoesNotHold::TooManySteps { .. }, .. }), "{o:?}");
}
