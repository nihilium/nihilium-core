import { UnsealProofAction } from "../unseal_conditions/types";

/** A 0x-prefixed hex string. */
export type Hex = string;

/** What the client reveals at unsealing: the three values a package committed to. */
export type Openings = {
    rv_pre: Hex,
    unseal_root: Hex,
    metadata_root: Hex,
}

/** POST /request_seal. `commitments` is `c_rv || c_root || c_meta` (96 bytes). */
export type SealRequest = {
    version: 1,
    commitments: Hex,
}

/**
 * A processor's package for one seal.
 *
 * `hybrid_signature` (ECDSA P-521 + ML-DSA-87, by the key service) says the one-time keys in `body`
 * come from this processor. `commitment_signature` (EIP-712, by the staked Ethereum identity) is what
 * a slashing contract checks. A client requires both.
 */
export type SealResponse = {
    body: Hex,
    wrapped: Hex,
    hybrid_signature: Hex,
    commitment_signature: Hex,
}

/** The Merkle proof that the condition path used is one of the paths the package is bound to. */
export type UnsealPathProof = {
    path_elements: Hex[],
    path_indices: number[],
}

/** POST /request_unseal. Carries no payment and no authorisation: the conditions are the only gate. */
export type UnsealRequest = {
    body: Hex,
    wrapped: Hex,
    openings: Openings,
    /** The requester's one-time hybrid public key; released keys are encrypted to it. */
    reply_key: Hex,
    /** One condition path: its actions, and the proof bytes and public signals of each proof in it. */
    unseal_proof_actions: UnsealProofAction[],
    proofs: Hex[],
    public_signals: Hex[][],
    unseal_root_proof: UnsealPathProof,
}

/**
 * `reply` holds the one-time private keys, encrypted to `reply_key`. `receipt_signature` is the
 * staked identity's EIP-712 signature over (package hash, `keys_hash`, request hash): with released
 * keys that do not match the package it is evidence of a wrong release.
 */
export type UnsealResponse = {
    reply: Hex,
    keys_hash: Hex,
    receipt_signature: Hex,
}
