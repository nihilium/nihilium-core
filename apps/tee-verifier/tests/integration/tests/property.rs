//! Property (spec §12): for random step sequences, the evaluator says `Holds` if and
//! only if the reference evaluation (plain `eth_call`s of the `_dryrun_*` functions on
//! anvil) reaches the expected root and ends with nothing prepared. It never says
//! `Unavailable` against an honest node.

use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::SolCall;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use tee_evaluator::{ConditionSpec, Outcome, Step, unseal_root, PathProof};
use tee_header::BlockSel;
use tee_integration_tests::*;

const ROOT: B256 = B256::repeat_byte(0x77);

fn value() -> impl Strategy<Value = B256> {
    prop_oneof![Just(word(0)), Just(word(1)), Just(word(2)), Just(ROOT)]
}

fn idx() -> impl Strategy<Value = U256> {
    (0u64..3).prop_map(U256::from)
}

fn step(verifiers: [Address; 2], datastream: Address) -> impl Strategy<Value = Step> {
    prop_oneof![
        3 => (prop::sample::select(verifiers.to_vec()), any::<bool>(), prop::collection::vec(value(), 0..3), any::<bool>())
            .prop_map(|(verifier, must_be_true, public_inputs, with_proof)| Step::PrepareNextProof {
                verifier,
                must_be_true,
                public_inputs,
                proof: if with_proof { Bytes::from_static(&[1]) } else { Bytes::new() },
            }),
        1 => (value(), idx()).prop_map(|(value, public_input_index)| Step::StaticInput { value, public_input_index }),
        1 => (idx(), idx(), 0u64..3, 0u64..3).prop_map(|(pi, oi, n1, n2)| Step::PassSignal {
            public_input_indexes: [pi, U256::from(n1)],
            output_indexes: [oi, U256::from(n2)],
        }),
        3 => (0u64..8).prop_map(|m| Step::ChainProofVerify { mask: U256::from(m) }),
        1 => idx().prop_map(move |output_signal_index| Step::ValidateDataRoot { datastream, output_signal_index }),
    ]
}

#[test]
fn holds_iff_reference_reaches_root() {
    let w = World::new();
    w.send(w.datastream, IFixtures::setKnownCall { root: ROOT }.abi_encode());
    let (ev, _) = w.evaluator();
    let verifiers = [w.manual_choice, w.value_injection];
    let initiator = Address::repeat_byte(0xaa);

    // Half the cases: fully random chains (mostly not holding). The other half: a short
    // random prefix followed by a known-good prepare+verify suffix, so that holding
    // chains (and near misses through the prefix) are exercised too.
    let mc = w.manual_choice;
    let chains = prop_oneof![
        1 => prop::collection::vec(step(verifiers, w.datastream), 1..7),
        1 => prop::collection::vec(step(verifiers, w.datastream), 0..2).prop_map(move |mut pre| {
            pre.extend(prepare_verify(mc, vec![word(1)], 0b1));
            pre
        }),
    ];
    let strategy = (
        chains,
        any::<bool>(),
        any::<[u8; 32]>(),
    );
    let mut runner = TestRunner::new(Config { cases: 96, failure_persistence: None, ..Config::default() });
    let holds = std::cell::Cell::new(0usize);
    runner
        .run(&strategy, |(steps, use_reference_root, random_root)| {
            let reference = w.reference(initiator, &steps);
            let expected = match (&reference, use_reference_root) {
                (Some(st), true) => unseal_root(st.current_hash, &PathProof::default()),
                _ => B256::from(random_root),
            };
            let should_hold = reference.as_ref().is_some_and(|st| {
                st.prepared_proof.is_empty()
                    && st.prepared_public_inputs.is_empty()
                    && unseal_root(st.current_hash, &PathProof::default()) == expected
            });
            let spec = ConditionSpec { expected_unseal_root: expected, path_proof: PathProof::default(), initiator, required_outputs: vec![] };
            let o = ev.evaluate_condition(&spec, &steps, BlockSel::Finalized);
            prop_assert!(!matches!(o, Outcome::Unavailable(_)), "unavailable: {o:?} for {steps:?}");
            prop_assert_eq!(o.holds(), should_hold, "{:?} for {:?}", o, steps);
            holds.set(holds.get() + o.holds() as usize);
            Ok(())
        })
        .unwrap();
    // Make sure the generator actually produces holding chains, not only failures.
    assert!(holds.get() > 0, "no generated chain held");
}
