import * as seal from "@nihilium-pq/seal-crypto";
import { AbiCoder, concat, getBytes, hexlify, keccak256, toUtf8Bytes, TypedDataDomain, TypedDataField } from "ethers";

import { keccakTreeHasher, toPaddedHex } from "../utils";
import { Hex, Openings, UnsealPathProof, UnsealRequest } from "./types";

/** EIP-712 domain of the statements a staked identity signs. No verifying contract (see the Rust crate). */
export function sealDomain(chainId: bigint): TypedDataDomain {
    return { name: "Nihilium", version: "0.6", chainId };
}

export const SEAL_PACKAGE_TYPES: Record<string, TypedDataField[]> = {
    SealPackage: [{ name: "packageHash", type: "bytes32" }],
};

export const RELEASE_RECEIPT_TYPES: Record<string, TypedDataField[]> = {
    ReleaseReceipt: [
        { name: "packageHash", type: "bytes32" },
        { name: "keysHash", type: "bytes32" },
        { name: "requestHash", type: "bytes32" },
    ],
};

/** The proof bytes of the opening step: `rv_pre || unseal_root || metadata_root`. */
export function openingProof(openings: Openings): Hex {
    return concat([openings.rv_pre, openings.unseal_root, openings.metadata_root]);
}

/** The reply key of a request that asks for its keys in the clear (a forced execution). */
export const PUBLIC_REPLY_KEY: Hex = "0x";

/** Position of the requester key hash among the public signals of the opening step. */
export const OPENING_REQUESTER_SIGNAL = 7;

/** True for a request that asks for a release in the clear: it carries no reply key. */
export function isPublicRequest(request: { reply_key: Hex }): boolean {
    return getBytes(request.reply_key).length === 0;
}

/**
 * What the opening step carries for a reply key (248 bits): the value later steps bind to. For
 * `PUBLIC_REPLY_KEY` this is the reserved value `requesterPublic()`.
 */
export function requesterKeyHash(reply_key: Hex): Hex {
    return hexlify(seal.requesterKeyHash(getBytes(reply_key)));
}

/** The reserved requester key hash of a request for a release in the clear. */
export function requesterPublic(): Hex {
    return hexlify(seal.requesterPublic());
}

/**
 * The ten public signals of the opening step for a package, the openings a request claims for it
 * and the request's reply key, in the order OpeningVerifier.sol defines: reveal value, unseal
 * root, metadata root hash, c_rv, c_root, c_meta, nonce, requester key hash, bound reveal value,
 * bound metadata root hash.
 *
 * The commitments and the nonce are read from the package body; the first three are derived from
 * the openings, the last three from the reply key. The verifier accepts them together only if the
 * openings are those the package committed to. A processor releases only to the reply key these
 * were computed for.
 */
export function openingPublicSignals(openings: Openings, body: Hex, reply_key: Hex): Hex[] {
    const inputs = seal.openingInputs(getBytes(body), getBytes(openings.rv_pre), getBytes(openings.unseal_root),
        getBytes(openings.metadata_root), getBytes(reply_key));
    return Array.from({ length: inputs.length / 32 }, (_, i) => hexlify(inputs.slice(32 * i, 32 * i + 32)));
}

/**
 * Identifies one unseal request. The processor binds it into the encrypted reply and the release
 * receipt, so a reply or a receipt cannot be moved to another request.
 */
export function unsealRequestHash(request: UnsealRequest): Hex {
    const actions = keccak256(toUtf8Bytes(JSON.stringify(
        request.unseal_proof_actions.map((a) => [a.action, canonical(a.params)]))));
    return keccak256(AbiCoder.defaultAbiCoder().encode(
        ["bytes", "bytes", "bytes32", "bytes32", "bytes32", "bytes", "bytes32", "bytes[]", "bytes32[][]", "bytes32[]", "uint256[]"],
        [
            request.body, request.wrapped,
            request.openings.rv_pre, request.openings.unseal_root, request.openings.metadata_root,
            request.reply_key, actions,
            request.proofs, request.public_signals.map((s) => s.map((v) => toPaddedHex(BigInt(v)))),
            request.unseal_root_proof.path_elements.map((v) => toPaddedHex(BigInt(v))),
            request.unseal_root_proof.path_indices,
        ]));
}

/** Object keys in sorted order, bigints as strings, so both ends serialise action parameters alike. */
function canonical(value: any): any {
    if (typeof value === "bigint") return value.toString();
    if (Array.isArray(value)) return value.map(canonical);
    if (value && typeof value === "object") {
        return Object.keys(value).sort().map((k) => [k, canonical(value[k])]);
    }
    return value;
}

/** The root a leaf hashes up to along a Merkle proof of the unseal-path tree. */
export function pathProofRoot(leaf: Hex, proof: UnsealPathProof): Hex {
    if (proof.path_elements.length !== proof.path_indices.length) {
        throw new Error("Unseal path proof: elements and indices differ in length");
    }
    let node = toPaddedHex(BigInt(leaf));
    proof.path_elements.forEach((sibling, level) => {
        const index = proof.path_indices[level];
        if (index !== 0 && index !== 1) throw new Error("Unseal path proof: an index is not 0 or 1");
        node = index === 1 ? keccakTreeHasher(BigInt(sibling), BigInt(node)) : keccakTreeHasher(BigInt(node), BigInt(sibling));
    });
    return node;
}
