//! Live end-to-end on Sepolia: light client from the pinned checkpoint, then
//! `evaluate_condition` against the deployed ChainedProofV2 and
//! ConditionVerifierRegistry. Network access required:
//! `cargo test -p tee-integration-tests --test sepolia_live -- --ignored --nocapture`

use std::sync::Arc;

use alloy_primitives::{Address, Bytes, address};
use alloy_sol_types::{SolCall, SolValue};
use serde_json::json;
use tee_abi::{IChainedProofV2, ProvingStateV2};
use tee_evaluator::{
    ConditionSpec, DoesNotHold, Evaluator, ImageGate, ImageStatus, Outcome, Step, unseal_root, PathProof,
};
use tee_header::{BlockSel, HeaderSource, LightClient};
use tee_integration_tests::{prepare_verify, word};
use tee_proofdb::HttpRpc;

const MANUAL_CHOICE: Address = address!("6807746A99ac243A8F5eC34A74FDFAE80ce120bB");
const DATASTREAM: Address = address!("8907D2a9Cf2F199c7684951bB5B0eca3e6C413cf");

/// Reference root via plain eth_call on Sepolia at `block`.
fn reference(rpc: &HttpRpc, cp: Address, block: u64, steps: &[Step]) -> ProvingStateV2 {
    let mut state = ProvingStateV2 { initiator: Address::ZERO, ..Default::default() };
    for s in steps {
        let data = match s.clone() {
            Step::PrepareNextProof { verifier, must_be_true, public_inputs, proof } => {
                IChainedProofV2::_dryrun_prepare_next_proofCall {
                    state,
                    _verifier: verifier,
                    _verifierMustBeTrue: must_be_true,
                    _publicInputs: public_inputs,
                    _proof: proof,
                }
                .abi_encode()
            }
            Step::ChainProofVerify { mask } => {
                IChainedProofV2::_dryrun_chain_proof_verifyCall { state, mask, ignore_proof: false }
                    .abi_encode()
            }
            _ => unreachable!(),
        };
        let out: Bytes = rpc
            .call("eth_call", json!([{ "to": cp, "data": Bytes::from(data) }, format!("0x{block:x}")]))
            .unwrap();
        state = ProvingStateV2::abi_decode(&out).unwrap();
    }
    state
}

#[test]
#[ignore = "needs network"]
fn evaluate_on_sepolia() {
    let policy = Arc::new(tee_policy::sepolia::policy());
    let url = std::env::var("SEPOLIA_RPC")
        .unwrap_or_else(|_| "https://ethereum-sepolia-rpc.publicnode.com".into());
    let rpc = Arc::new(HttpRpc::new(url));
    let lc = Arc::new(LightClient::start(policy.clone(), rpc.clone()).expect("light client"));
    let head = lc.finalized().unwrap();
    println!("finalized execution block {}", head.number);

    let ev = Evaluator::new(policy.clone(), lc, rpc.clone(), Arc::new(ImageGate::new(ImageStatus::Acceptable)));
    let steps = prepare_verify(MANUAL_CHOICE, vec![word(1)], 0b1);
    let st = reference(&rpc, policy.chained_proof, head.number, &steps);
    let spec = ConditionSpec {
        expected_unseal_root: unseal_root(st.current_hash, &PathProof::default()),
        path_proof: PathProof::default(),
        initiator: Address::ZERO,
        required_outputs: vec![],
    };
    let t = std::time::Instant::now();
    let o = ev.evaluate_condition(&spec, &steps, BlockSel::Number(head.number));
    println!("{o:?} in {:?}", t.elapsed());
    assert!(o.holds(), "{o:?}");

    // The real datastream is registered in the pinned DatastreamRegistry, so it passes the
    // eligibility check; the chain then fails on the datastream step itself (output 1 is not
    // a known dual root), not with NotEligible.
    let mut ds_steps = prepare_verify(MANUAL_CHOICE, vec![word(1)], 0b1);
    ds_steps.push(Step::ValidateDataRoot { datastream: DATASTREAM, output_signal_index: Default::default() });
    let o = ev.evaluate_condition(&spec, &ds_steps, BlockSel::Number(head.number));
    println!("{o:?}");
    assert!(matches!(o, Outcome::DoesNotHold { reason: DoesNotHold::Reverted(_), .. }), "{o:?}");

    // An unregistered contract in the same position is still refused for eligibility.
    let mut bad = prepare_verify(MANUAL_CHOICE, vec![word(1)], 0b1);
    bad.push(Step::ValidateDataRoot { datastream: MANUAL_CHOICE, output_signal_index: Default::default() });
    let o = ev.evaluate_condition(&spec, &bad, BlockSel::Number(head.number));
    println!("{o:?}");
    assert!(matches!(o, Outcome::DoesNotHold { reason: DoesNotHold::NotEligible { .. }, .. }), "{o:?}");
}
