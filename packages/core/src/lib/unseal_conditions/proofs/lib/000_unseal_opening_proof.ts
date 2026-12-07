
import {  UnsealConditionProof } from "../types";


/**
 * The very first proof in every chain: wraps the opening_proof circuit (NihiliumCore(31, 8)).
 * Public signals, in circuit order (see crypto-rs `circuit_inputs::opening_proof`).
 */
export const UnsealOpeningProof = new UnsealConditionProof({
    name: "UnsealOpeningProof",
    addressMapKey: "opening_proof",
    description: "The base opening proof for everything Nihilium.",
    version: "1.0.0",
    public_signals: {
        reveal_value: [0, 1],
        unseal_condition_root: [1, 1],
        metadata_root_hash: [2, 1],
        hashed_ephemeral_keys_he: [3, 1],
        hashed_points_he: [4, 1],
        publicKey_validated: [5, 2],
        publicKeyHe_validated: [7, 2],
        newCombinedPublicKey: [9, 2],
    },
    complexity_score: 250_000,
});
