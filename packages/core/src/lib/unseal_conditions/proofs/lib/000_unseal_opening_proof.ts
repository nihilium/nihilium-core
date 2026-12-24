import {  UnsealConditionProof } from "../types";


/**
 * The very first proof in every chain: OpeningVerifier.sol. Its proof bytes are the openings of a
 * package's three commitments; it checks them and outputs the reveal value, the unseal root and
 * the hash of the metadata root. Public signals in contract order (see `openingPublicSignals`).
 */
export const UnsealOpeningProof = new UnsealConditionProof({
    name: "UnsealOpeningProof",
    addressMapKey: "OpeningVerifier",
    description: "Opens the commitments of a seal package.",
    version: "2.0.0",
    public_signals: {
        reveal_value: [0, 1],
        unseal_condition_root: [1, 1],
        metadata_root_hash: [2, 1],
        reveal_value_commitment: [3, 1],
        unseal_root_commitment: [4, 1],
        metadata_root_commitment: [5, 1],
        nonce: [6, 1],
    },
    complexity_score: 30_000,
});
