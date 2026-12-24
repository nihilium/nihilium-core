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

/**
 * The seven public signals of the opening step for a package and the openings a request claims for
 * it, in the order OpeningVerifier.sol defines: reveal value, unseal root, metadata root hash,
 * c_rv, c_root, c_meta, nonce.
 *
 * The commitments and the nonce are read from the package body; the first three are derived from
 * the openings. The verifier accepts them together only if the openings are those the package
 * committed to.
 */
export function openingPublicSignals(openings: Openings, body: Hex): Hex[] {
    const fields = new seal.PackageFields(getBytes(body));
    const c = hexlify(fields.commitments);
    return [
        hexlify(seal.revealValue(getBytes(openings.rv_pre), fields.nonce)),
        openings.unseal_root,
        hexlify(seal.metadataRootHash(getBytes(openings.metadata_root))),
        "0x" + c.slice(2, 66),
        "0x" + c.slice(66, 130),
        "0x" + c.slice(130, 194),
        hexlify(fields.nonce),
    ];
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
