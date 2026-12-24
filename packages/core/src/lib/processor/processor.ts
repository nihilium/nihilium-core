import * as seal from "@nihilium-pq/seal-crypto";
import { hexToBytes } from "@noble/hashes/utils";
import { getAddress, getBytes, hexlify, Signer } from "ethers";

import { ACTION_CHAIN_PROOF_VERIFY, ACTION_PREPARE_NEXT_PROOF } from "../unseal_conditions/ChainedProofV2";
import { GenericVerifyCollection } from "../unseal_conditions/generic_verify_collection";
import {
    openingProof, openingPublicSignals, pathProofRoot, RELEASE_RECEIPT_TYPES, SEAL_PACKAGE_TYPES, sealDomain, unsealRequestHash,
} from "../seal/codec";
import { AnchorVerifiers, anchoredDataStreams } from "../seal/anchor";
import { SealRequest, SealResponse, UnsealRequest, UnsealResponse } from "../seal/types";
import { toPaddedHex } from "../utils";
import { KeyBackend } from "./key_backend";

const sameWord = (a: string, b: string) => BigInt(a) === BigInt(b);

/** The contracts a processor pins, and what it requires of every condition path. */
export type ProcessorConfig = {
    /** ChainedProofV2: replays a condition path. */
    chained_proof: string,
    /** OpeningVerifier: the mandatory first step of every path. */
    opening_verifier: string,
    /**
     * The verifiers of the steps that prove a value published in a data stream. When set, a request
     * is refused unless its path proves the package's reveal value published (whitepaper §5.3: the
     * publication is what makes an unseal attempt visible). Leave unset only in tests of other rules.
     */
    anchor?: Omit<AnchorVerifiers, "opening_verifier">,
    /**
     * Data streams this processor accepts a publication in. Unset: any data stream the path names.
     * Only read when `anchor` is set.
     */
    data_streams?: string[],
};

/**
 * The operator service of a processor (whitepaper §3.2). It holds the commitment key, the Ethereum
 * key of the staked identity, and no key that decrypts anything.
 *
 * Seal: asks the key backend for a package and adds the commitment signature, which makes the stake
 * liable for it. Unseal: checks that the request is bound to the package, replays the chained proof,
 * and only then asks the key backend to release. It also signs the release receipt.
 */
export class Processor {
    constructor(
        private backend: KeyBackend,
        /** The commitment key. Its address is the processor id in every package. */
        private signer: Signer,
        public readonly config: ProcessorConfig,
    ) {}

    async get_chain_id(): Promise<bigint> {
        return (await this.signer.provider!.getNetwork()).chainId;
    }

    /**
     * The staked identity, the hybrid verifying key of the key service, and that key's id
     * (keccak256 of the encoded key, which is what a registry stores).
     */
    async identity(): Promise<{ processor_id: string, hybrid_verifying_key: string, hybrid_key_id: string }> {
        const hybrid_verifying_key = await this.backend.verifyingKey();
        return {
            processor_id: await this.signer.getAddress(),
            hybrid_verifying_key,
            hybrid_key_id: hexlify(seal.verifyingKeyId(getBytes(hybrid_verifying_key))),
        };
    }

    async process_seal_request(request: SealRequest): Promise<SealResponse> {
        if (request.version !== 1) throw new Error(`Unsupported seal request version ${request.version}`);
        const chainId = await this.get_chain_id();
        const pkg = await this.backend.createPackage(chainId, await this.signer.getAddress(), request.commitments);
        const packageHash = hexlify(new seal.PackageFields(getBytes(pkg.body)).hash);
        const commitment_signature = await this.signer.signTypedData(sealDomain(chainId), SEAL_PACKAGE_TYPES, { packageHash });
        return { ...pkg, commitment_signature };
    }

    /**
     * Everything that must hold before a key is released, except the release itself. Throws with
     * the reason if the request is not valid. Returns the request hash.
     *
     * A caller that stores unsealing records should store the request after this succeeds and
     * before calling `release`.
     */
    async verify_unseal_request(request: UnsealRequest): Promise<string> {
        const fields = new seal.PackageFields(getBytes(request.body));
        if (fields.chainId !== await this.get_chain_id()) throw new Error("Package is for another chain");
        if (getAddress(hexlify(fields.processorId)) !== await this.signer.getAddress()) {
            throw new Error("Package is not from this processor");
        }

        // The chain must start with the opening step, on the openings of this package. That step
        // checks the openings against the commitments; here its inputs are tied to the package.
        const [first, second] = request.unseal_proof_actions;
        if (!first || first.action !== ACTION_PREPARE_NEXT_PROOF
            || getAddress(first.params.verifier_address) !== getAddress(this.config.opening_verifier)
            || first.params.verifier_must_be_true !== true
            || !second || second.action !== ACTION_CHAIN_PROOF_VERIFY) {
            throw new Error("The condition path does not start with the opening step");
        }
        const expected = openingPublicSignals(request.openings, request.body);
        const given = request.public_signals[0] ?? [];
        if (given.length !== expected.length || !expected.every((v, i) => sameWord(v, given[i]))) {
            throw new Error("The opening step is not on the openings of this package");
        }
        if ((request.proofs[0] ?? "").toLowerCase() !== openingProof(request.openings).toLowerCase()) {
            throw new Error("The opening step does not carry the openings of this request");
        }

        if (request.proofs.length !== request.public_signals.length) {
            throw new Error("One list of public signals per proof is required");
        }

        // The path must prove the reveal value published, in a data stream this processor accepts.
        if (this.config.anchor) {
            const streams = anchoredDataStreams(request.unseal_proof_actions, request.public_signals.map((s) => s.length),
                { opening_verifier: this.config.opening_verifier, ...this.config.anchor });
            const accepted = this.config.data_streams?.map((a) => getAddress(a));
            if (!streams.some((s) => !accepted || accepted.includes(s))) {
                throw new Error(streams.length === 0
                    ? "The condition path does not prove the reveal value published in a data stream"
                    : `The reveal value is published in a data stream this processor does not accept: ${streams.join(", ")}`);
            }
        }

        // Replay the path. `pathHash` is what the actions commit to; the replay must reach it.
        const collection = new GenericVerifyCollection([], this.config.chained_proof, this.config.chained_proof,
            request.unseal_proof_actions, this.signer.provider!, this.signer);
        await collection.initialize();
        const proofBytes = request.proofs.map((p) => hexToBytes(p.slice(2)));
        const pathHash = await collection.getUnsealRoot(true, proofBytes, request.public_signals);
        const replayed = await collection.verifySolidity(false, "", proofBytes, request.public_signals);
        if (!sameWord(pathHash, replayed)) {
            throw new Error(`Invalid chained proof: expected ${pathHash} but got ${replayed}`);
        }

        // The path must be one of the paths the package is bound to.
        const root = pathProofRoot(pathHash, request.unseal_root_proof);
        if (!sameWord(root, request.openings.unseal_root)) {
            throw new Error(`The condition path is not under the committed unseal root: ${toPaddedHex(BigInt(root))}`);
        }
        return unsealRequestHash(request);
    }

    /** Releases the one-time keys and signs the receipt. Call only after `verify_unseal_request`. */
    async release(request: UnsealRequest, requestHash: string): Promise<UnsealResponse> {
        const released = await this.backend.release(request, requestHash);
        const packageHash = hexlify(new seal.PackageFields(getBytes(request.body)).hash);
        const receipt_signature = await this.signer.signTypedData(sealDomain(await this.get_chain_id()), RELEASE_RECEIPT_TYPES,
            { packageHash, keysHash: released.keys_hash, requestHash });
        return { ...released, receipt_signature };
    }

    async process_unseal_request(request: UnsealRequest): Promise<UnsealResponse> {
        return this.release(request, await this.verify_unseal_request(request));
    }

    /**
     * The one-time private keys of a request's package in the clear (130 bytes, hex), for posting
     * on-chain in a forced execution (`SlashingAuthority.postCurveKey` / `postLatticeKey`).
     *
     * The request is verified like any other. The key backend only ever releases to a reply key,
     * so this draws its own, lets the backend release to it, and opens the reply. Posting the
     * result publishes the keys: do it only when a forced execution demands them.
     */
    async release_for_chain(request: UnsealRequest): Promise<string> {
        const reply = seal.replyKeygen();
        const own: UnsealRequest = { ...request, reply_key: hexlify(reply.slice(130)) };
        const requestHash = await this.verify_unseal_request(own);
        const released = await this.backend.release(own, requestHash);
        return hexlify(seal.openReply(reply.slice(0, 130), getBytes(own.body), getBytes(requestHash), getBytes(released.reply)));
    }
}
