
import { UnsealConditionProof } from "../types";


/**
 * Knowledge of a preimage: publicSignals = [input0, input1?, input2?, expectedHash], where expectedHash is the
 * suite's Poseidon2 sponge (domain USER_PREIMAGE) over the present inputs (zero = absent).
 * Wraps contracts/proofs/Poseidon2.sol (Poseidon2Verifier).
 */
export const Poseidon2Verifier = new UnsealConditionProof({
    name: "Poseidon2Verifier",
    addressMapKey: "Poseidon2Verifier",
    description: "Poseidon2Verifier",
    version: "1.0.0",
    public_signals: {
        input0: [0, 1],
        input1: [1, 1],
        input2: [2, 1],
        expectedHash: [3, 1],
    },  
    complexity_score: 250_000,
});
