import * as seal from "@nihilium-pq/seal-crypto";
import axios from "axios";
import { getAddress, getBytes, hexlify, toBeHex, toQuantity, zeroPadValue } from "ethers";

import { Hex, UnsealRequest } from "../seal/types";

/**
 * Where a processor's key material lives. The operator service (`SealProcessor`) holds no keys
 * that decrypt anything: it asks a key backend to create packages and to release one-time keys.
 *
 * Two implementations: `LocalKeyBackend` keeps the keys in this process (a non-TEE guardian, and
 * tests). An enclave backend forwards to the key service inside a TEE, which verifies the request
 * again on chain state it has checked itself and does not rely on the caller.
 */
export interface KeyBackend {
    /** The hybrid verifying key (P-521 point then ML-DSA-87 key) clients check packages against. */
    verifyingKey(): Promise<Hex>;

    /** Sealing: fresh one-time keys for `commitments` (c_rv || c_root || c_meta), wrapped and signed. */
    createPackage(chainId: bigint, processorId: Hex, commitments: Hex): Promise<{ body: Hex, wrapped: Hex, hybrid_signature: Hex }>;

    /**
     * Unsealing: releases the one-time keys of the request's package, encrypted to its reply key.
     * Fails if the package is not this backend's or the openings do not match it.
     *
     * A request with an empty reply key asks for a release in the clear: `reply` then holds the
     * 130 key bytes and `clear` is true. Such a request carries the reserved requester value in its
     * opening step; the caller has checked that, like every other request's key hash.
     *
     * The caller must have verified the chained proof. A local backend relies on that; an enclave
     * backend takes the whole request so that it can verify it itself.
     */
    release(request: UnsealRequest, requestHash: Hex): Promise<{ reply: Hex, keys_hash: Hex, clear: boolean }>;
}

/** Keys held in this process, inside wasm memory. For non-TEE guardians and tests. */
export class LocalKeyBackend implements KeyBackend {
    private keys: seal.ProcessorKeys;

    /**
     * @param signingSeed 32 bytes; the hybrid signing key is derived from it
     * @param storageKey 32 bytes; wraps the one-time private keys that travel in sealed packages.
     *        Losing it makes every package of this processor unrecoverable.
     */
    constructor(signingSeed: Hex, storageKey: Hex) {
        this.keys = new seal.ProcessorKeys(getBytes(signingSeed), getBytes(storageKey));
    }

    async verifyingKey(): Promise<Hex> {
        return hexlify(this.keys.verifyingKey());
    }

    async createPackage(chainId: bigint, processorId: Hex, commitments: Hex) {
        const pkg = this.keys.createPackage(chainId, getBytes(processorId), getBytes(commitments));
        return { body: hexlify(pkg.body), wrapped: hexlify(pkg.wrapped), hybrid_signature: hexlify(pkg.signature) };
    }

    async release(request: UnsealRequest, requestHash: Hex) {
        const o = request.openings;
        const opened = this.keys.openRequest(getBytes(request.body), getBytes(request.wrapped),
            getBytes(o.rv_pre), getBytes(o.unseal_root), getBytes(o.metadata_root));
        const released = opened.release(getBytes(request.reply_key), getBytes(requestHash));
        return { reply: hexlify(released.reply), keys_hash: hexlify(released.keysHash), clear: released.clear };
    }
}

const word = (v: bigint | number | string) => zeroPadValue(toBeHex(BigInt(v)), 32);
// Numbers travel as canonical hex quantities ("0x0", "0x1f"), as the enclave's parser expects.
const quantity = (v: bigint | number | string) => toQuantity(BigInt(v));

/**
 * The condition path of an unseal request in the form the enclave's key service takes it
 * (`POST /key/release` of apps/tee-verifier): one entry per action, with the proof and the
 * public signals of each proof placed in its prepare action.
 */
export function enclaveSteps(request: UnsealRequest): any[] {
    let proofIndex = -1;
    return request.unseal_proof_actions.map(({ action, params }) => {
        switch (action) {
            case "prepare_next_proof":
                proofIndex += 1;
                if (request.proofs[proofIndex] === undefined || request.public_signals[proofIndex] === undefined) {
                    throw new Error("The condition path has more proofs than the request carries");
                }
                return {
                    action,
                    verifier: getAddress(params.verifier_address),
                    must_be_true: params.verifier_must_be_true === true,
                    public_inputs: request.public_signals[proofIndex].map(word),
                    proof: request.proofs[proofIndex],
                };
            case "static_input":
                return { action, public_input_index: quantity(params.public_input_index), value: word(params.value) };
            case "pass_signal":
                return {
                    action,
                    public_input_indexes: params.public_input_indexes.map(quantity),
                    output_signal_indexes: params.output_signal_indexes.map(quantity),
                };
            case "chain_proof_verify":
                return { action, mask: quantity(params.mask) };
            case "validate_data_root":
                return { action, datastream: getAddress(params.address), output_signal_index: quantity(params.output_signal_index) };
            default:
                throw new Error(`The enclave does not know the condition path action "${action}"`);
        }
    });
}

/** An enclave answered with an error. `code` is the stable code of its error payload. */
export class EnclaveError extends Error {
    constructor(public status: number, public code: string, message: string) {
        super(`Enclave key service: ${message} (${code})`);
        this.name = "EnclaveError";
    }
}

/**
 * Keys held by the key service inside a TEE (apps/tee-verifier, `/key/*`). This process holds no
 * key that decrypts anything; it forwards.
 *
 * The enclave does not rely on the caller. For a release it checks the package, the opening step
 * (including that it names the reply key of the request: the enclave releases to that key only)
 * and the publication of the reveal value itself, and evaluates the condition path at the
 * **finalized** head against proven chain state. A request that this operator service found
 * valid at the latest block can therefore be refused for a few minutes with
 * `condition_does_not_hold`, until the block that made it valid is final.
 *
 * The answers are envelopes signed by the enclave's attested key. They are not verified here:
 * an operator is not the party that needs convincing. A client that wants to know that a hybrid
 * key lives in an enclave verifies the envelope and quote of `/key/identity` itself.
 */
export class EnclaveKeyBackend implements KeyBackend {
    private url: string;

    /** @param url base URL of the enclave service, as the operator reaches it */
    constructor(url: string) {
        this.url = url.replace(/\/+$/, "");
    }

    private async call(method: "get" | "post", path: string, body?: any): Promise<any> {
        const response = method === "get"
            ? await axios.get(this.url + path, { validateStatus: () => true })
            : await axios.post(this.url + path, body, { validateStatus: () => true });
        const payload = response.data?.payload;
        if (response.status !== 200) {
            throw new EnclaveError(response.status, payload?.code ?? "unknown", payload?.message ?? `HTTP ${response.status}`);
        }
        if (!payload) throw new EnclaveError(response.status, "unenveloped_response", "the answer carries no payload");
        return payload;
    }

    async verifyingKey(): Promise<Hex> {
        return (await this.call("get", "/key/identity")).hybridVerifyingKey;
    }

    async createPackage(chainId: bigint, processorId: Hex, commitments: Hex) {
        const p = await this.call("post", "/key/package", { processor_id: getAddress(processorId), commitments });
        // The enclave writes the chain of its own policy into the package.
        const fields = new seal.PackageFields(getBytes(p.body));
        if (fields.chainId !== chainId) {
            throw new Error(`The enclave makes packages for chain ${fields.chainId}; this service runs on chain ${chainId}`);
        }
        return { body: p.body as Hex, wrapped: p.wrapped as Hex, hybrid_signature: p.hybridSignature as Hex };
    }

    async release(request: UnsealRequest, requestHash: Hex) {
        const index = request.unseal_root_proof.path_indices
            .reduce((acc, bit, level) => acc | (BigInt(bit) << BigInt(level)), 0n);
        const p = await this.call("post", "/key/release", {
            body: request.body,
            wrapped: request.wrapped,
            openings: request.openings,
            reply_key: request.reply_key,
            request_hash: requestHash,
            steps: enclaveSteps(request),
            path_proof: { elements: request.unseal_root_proof.path_elements.map(word), index: quantity(index) },
        });
        return { reply: p.reply as Hex, keys_hash: p.keysHash as Hex, clear: p.clear === true };
    }
}
