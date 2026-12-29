import * as seal from "@nihilium-pq/seal-crypto";
import axios from "axios";
import { getAddress, getBytes, hexlify, verifyTypedData } from "ethers";

import {
    ProcessorEndpoint, PROTOCOL_PROCESSOR_PATHS, SingleSealStoragePackage, UnsealingStatus, UnsealRequest, UnsealResponse,
} from "../../types/protocol/common";
import { IDualDataStream } from "../data_stream/types";
import { RELEASE_RECEIPT_TYPES, sealDomain, unsealRequestHash } from "../seal/codec";
import { UnsealConditionCollection } from "../unseal_conditions/collections/UnsealConditionCollection";
import { UnsealConditionTemplate } from "../unseal_conditions/collections/UnsealConditionTemplate";
import { toPaddedHex } from "../utils";

/**
 * What survives a restart of one processor's unseal. Everything in it is either public or already
 * in the seal, except `reply_secret`, which only decrypts this one reply.
 */
export type UnsealingState = {
    phase: UnsealingStatus
    seal: SingleSealStoragePackage,
    /** The request that was sent; the reply and the receipt are bound to its hash. */
    unseal_request?: UnsealRequest,
    /** The private half of the reply key the request was made for (130 bytes, hex). */
    reply_secret?: string,
    unseal_response?: UnsealResponse
    data_stream_id?: string
    data_stream_local_index?: number
    data_stream_global_index?: number
}

/**
 * A processor answered an unseal request with keys that are not the keys of its package, and
 * signed a receipt for them. `evidence` is what a slashing contract needs: the package with its
 * commitment signature, the receipt, and the released values that fail the key check.
 */
export class WrongReleaseError extends Error {
    constructor(public evidence: {
        processor_id: string,
        package_body: string,
        commitment_signature: string,
        request_hash: string,
        keys_hash: string,
        receipt_signature: string,
        /** The 130 released bytes: P-521 scalar (66) then the ML-KEM seed d (32) and z (32). */
        released_keys: string,
        /** Which half fails: bit 0 set means the P-521 key matches, bit 1 the ML-KEM seed. */
        key_check: number,
    }) {
        super(`Processor ${evidence.processor_id} released keys that do not match its package (key check ${evidence.key_check})`);
        this.name = "WrongReleaseError";
    }
}

// Proof production lives in UnsealPathProducer; this class is transport-only. The resolver and
// event types are re-exported from their home so existing importers keep working unchanged.
export type { UnsealResolver, UnsealResolvers, UnsealModuleEvent } from "../unseal_conditions/UnsealPathProducer";
export { UnsealModulePhase, UnsealModuleError } from "../unseal_conditions/UnsealPathProducer";

/**
 * One processor's part of an unseal (whitepaper §7): publish the reveal value, send the request
 * with the session's reply key, and check what comes back. The result is the processor's one-time
 * private keys for this seal; the unsealing client combines those of a qualifying subset.
 */
export class ClientSingleShareUnsealingProcess {

    public processor: ProcessorEndpoint;
    public phase: UnsealingStatus;
    private seal: SingleSealStoragePackage;
    public dataStreams: IDualDataStream[] = [];
    public unsealingState: UnsealingState;
    // Retained for callers that supply it; the unseal flow itself does not use it, so it is optional.
    public unsealConditionCollection?: UnsealConditionCollection;
    public unsealConditionTemplate: UnsealConditionTemplate;
    private awaiting_reveal_value_to_be_provable: boolean;
    private chain_id: bigint;

    constructor(
        processor: ProcessorEndpoint,
        unsealConditionCollection: UnsealConditionCollection | undefined,
        unsealConditionTemplate: UnsealConditionTemplate,
        data_stream_mapping: { [address: string]: IDualDataStream },
        seal_package: SingleSealStoragePackage
    ) {
        this.processor = processor;
        this.seal = seal_package;
        this.unsealConditionCollection = unsealConditionCollection;
        this.phase = UnsealingStatus.NOT_STARTED;
        this.unsealConditionTemplate = unsealConditionTemplate;
        if (!unsealConditionTemplate.isCompiled()) {
            throw new Error("Unseal condition template not compiled");
        }
        for (var data_stream_address of this.unsealConditionTemplate.getAllDataStreams()) {
            if (data_stream_mapping[data_stream_address] === undefined) {
                throw new Error("Data stream " + data_stream_address + " is not mapped");
            }
            this.dataStreams.push(data_stream_mapping[data_stream_address]);
        }
        const fields = new seal.PackageFields(getBytes(seal_package.private_package.package.body));
        this.chain_id = fields.chainId;
        if (getAddress(hexlify(fields.processorId)) !== getAddress(processor.server_address)) {
            throw new Error("This package was made by another processor than the endpoint given");
        }

        this.awaiting_reveal_value_to_be_provable = false;
        this.unsealingState = {
            phase: UnsealingStatus.NOT_STARTED,
            seal: seal_package,
        }
    }

    /**
     * Options-object factory. Builds the {[address]: dataStream} map from the dataStreams
     * array and runs initialize().
     */
    static async create(opts: {
        processor: ProcessorEndpoint;
        collection?: UnsealConditionCollection;
        template: UnsealConditionTemplate;
        dataStreams: IDualDataStream[];
        seal: SingleSealStoragePackage;
    }): Promise<ClientSingleShareUnsealingProcess> {
        const mapping: { [address: string]: IDualDataStream } = {};
        for (const dataStream of opts.dataStreams) {
            mapping[dataStream.getAddress()] = dataStream;
        }
        const process = new ClientSingleShareUnsealingProcess(
            opts.processor, opts.collection, opts.template, mapping, opts.seal,
        );
        await process.initialize();
        return process;
    }

    private isLocalStorageAvailable(): boolean {
        try {
            return typeof window !== 'undefined' && window.localStorage !== undefined;
        } catch {
            return false;
        }
    }

    /** Unique per package: the hash the processor committed to. */
    public get_storage_key(): string {
        return `unsealing_state_${this.seal.public_package.package_hash}`;
    }

    private saveStateToLocalStorage(): void {
        if (!this.isLocalStorageAvailable()) {
            return;
        }
        try {
            window.localStorage.setItem(this.get_storage_key(), JSON.stringify({ ...this.unsealingState, phase: this.phase }));
        } catch (error) {
            console.warn('Failed to save unsealing state to localStorage:', error);
        }
    }

    private loadStateFromLocalStorage(): UnsealingState | null {
        if (!this.isLocalStorageAvailable()) {
            return null;
        }
        try {
            const savedState = window.localStorage.getItem(this.get_storage_key());
            if (savedState) {
                return JSON.parse(savedState);
            }
        } catch (error) {
            console.warn('Failed to load unsealing state from localStorage:', error);
        }
        return null;
    }

    private clearStateFromLocalStorage(): void {
        if (!this.isLocalStorageAvailable()) {
            return;
        }
        try {
            window.localStorage.removeItem(this.get_storage_key());
        } catch (error) {
            console.warn('Failed to clear unsealing state from localStorage:', error);
        }
    }

    async stop_awaiting_reveal_value_to_be_provable(): Promise<void> {
        this.awaiting_reveal_value_to_be_provable = false;
    }

    /**
     * `from` restricts the wait to a publication anchored at or after that timestamp. Without it a
     * re-published reveal value reports provable off its ORIGINAL round, and the proof produced right
     * after, which asks for the newer round, would find nothing.
     */
    async await_reveal_value_to_be_provable(callback?: () => void, from: number = 0): Promise<void> {
        this.awaiting_reveal_value_to_be_provable = true;
        while (this.awaiting_reveal_value_to_be_provable) {
            await new Promise(resolve => setTimeout(resolve, 500));
            var isProvable = await this.reveal_value_published(from);
            if (isProvable) {
                if (callback) {
                    callback();
                }
                break;
            }
        }
    }

    async reveal_value_published(from: number = 0): Promise<boolean> {
        var isProvable = await this.dataStreams[0].isProvable(BigInt(this.seal.public_package.reveal_value).toString(), from)
        if (isProvable && this.phase < UnsealingStatus.REVEAL_VALUE_EXPOSED) {
            this.update_state(UnsealingStatus.REVEAL_VALUE_EXPOSED)
        }
        return isProvable
    }

    async get_unsealing_status(): Promise<UnsealingStatus> {
        return this.phase
    }

    async publish_reveal_value(data_stream_id: string = ""): Promise<void> {
        if (data_stream_id == "") {
            data_stream_id = this.dataStreams[0].getAddress()
        }
        var isProvable = await this.reveal_value_published();
        if (isProvable) {
            return
        }
        if (this.phase != UnsealingStatus.NOT_STARTED) {
            throw new Error("Reveal value can only be published in the not started phase")
        }
        const dataStream = this.dataStreams.find((ds) => ds.getAddress() === data_stream_id);
        if (!dataStream) {
            throw new Error(`Data stream ${data_stream_id} is not one of this seal's data streams`);
        }
        this.update_state(UnsealingStatus.REVEALING_INITIAL_CONDITION);
        var index = await dataStream.postData([BigInt(this.seal.public_package.reveal_value).toString()])
        this.unsealingState.data_stream_id = data_stream_id
        this.unsealingState.data_stream_local_index = index[1]
        this.unsealingState.data_stream_global_index = index[0]
        this.update_state(UnsealingStatus.REVEAL_VALUE_SENT)
    }

    update_state(new_state: UnsealingStatus) {
        this.phase = new_state;
        this.unsealingState.phase = new_state;
        this.saveStateToLocalStorage();
    }

    /**
     * Builds the unseal request for one condition path. Producing the proofs is not this function's
     * job (see UnsealPathProducer).
     *
     * The reply key is given, not drawn here: the proofs were produced for it (the opening step
     * carries its hash, and later steps bind to that), and a processor releases only to the key a
     * path was proven for. The unsealing client uses one reply key for a whole unseal session.
     *
     * @param proof_index the index of the condition path to use
     * @param proofs the proof bytes of every step of that path
     * @param public_inputs the public signals of every step
     * @param reply the reply key the proofs were produced for (`ProofProductionContext.reply_key`)
     *        and its private half. `reply_key: "0x"` with no secret asks for a release in the clear.
     */
    async get_unseal_request(proof_index: number, proofs: any[], public_inputs: any[][],
        reply: { reply_key: string, reply_secret?: string }): Promise<UnsealRequest> {
        if (this.phase < UnsealingStatus.REVEAL_VALUE_EXPOSED) {
            throw new Error("Unseal request can only be produced once the reveal value is provable in the data stream")
        }
        const pp = this.seal.private_package;
        const path = await this.unsealConditionTemplate.getUnsealRootForProof(proof_index);
        const request: UnsealRequest = {
            body: pp.package.body,
            wrapped: pp.package.wrapped,
            openings: pp.openings,
            reply_key: reply.reply_key,
            unseal_proof_actions: this.unsealConditionTemplate.unsealProofActions[proof_index],
            proofs: proofs.map((p) => typeof p === "string" ? p : hexlify(p)),
            public_signals: public_inputs.map((signals) => signals.map((v) => toPaddedHex(BigInt(v)))),
            unseal_root_proof: {
                path_elements: path.pathElements.map((e) => toPaddedHex(BigInt(e))),
                path_indices: path.pathIndices.map(Number),
            },
        };
        this.unsealingState.unseal_request = request;
        this.unsealingState.reply_secret = reply.reply_secret;
        this.unsealingState.unseal_response = undefined;
        this.saveStateToLocalStorage();
        return request;
    }

    async unseal_request_to_processor(proof_index: number, proofs: any[], public_inputs: any[][],
        reply: { reply_key: string, reply_secret: string }): Promise<UnsealResponse> {
        // Always built live: the datastream's Merkle roots roll over, so an old request stops verifying.
        var unseal_request = await this.get_unseal_request(proof_index, proofs, public_inputs, reply);
        const request_url = this.processor.url + PROTOCOL_PROCESSOR_PATHS.REQUEST_UNSEAL;
        const response = await axios.post<UnsealResponse>(request_url, unseal_request)
        if (response.status != 200) {
            throw new Error("Failed to request unseal");
        }
        this.unsealingState.unseal_response = response.data;
        this.update_state(UnsealingStatus.UNSEAL_POSSIBLE);
        return response.data;
    }


    /**
     * Checks a processor's answer and returns the one-time private keys it released (130 bytes,
     * hex). Does not change the phase.
     *
     * The reply only opens with this process's reply key and only for the request it was made for.
     * The receipt must be signed by the processor's staked identity over these exact keys. If the
     * keys then do not match the package, the processor has signed a false release: that throws a
     * `WrongReleaseError` carrying the evidence.
     */
    recover_released_keys(response?: UnsealResponse): string {
        response = response ?? this.unsealingState.unseal_response;
        if (!response) {
            throw new Error("No unseal response found");
        }
        const request = this.unsealingState.unseal_request;
        const reply_secret = this.unsealingState.reply_secret;
        if (!request || !reply_secret) {
            throw new Error("No unseal request was made by this process, so a response cannot be opened");
        }
        const pp = this.seal.private_package;
        const body = getBytes(pp.package.body);
        const requestHash = unsealRequestHash(request);
        const processorId = getAddress(this.processor.server_address);

        let released: Uint8Array;
        try {
            released = seal.openReply(getBytes(reply_secret), body, getBytes(requestHash), getBytes(response.reply));
        } catch {
            throw new Error("The processor's reply does not open: it is not an answer to this request");
        }
        const keysHash = hexlify(seal.keysHash(released));
        if (keysHash !== response.keys_hash.toLowerCase()) {
            throw new Error("The processor's reply does not contain the keys its receipt names");
        }
        let signer: string;
        try {
            signer = verifyTypedData(sealDomain(this.chain_id), RELEASE_RECEIPT_TYPES,
                { packageHash: this.seal.public_package.package_hash, keysHash, requestHash }, response.receipt_signature);
        } catch {
            throw new Error("Invalid release receipt signature");
        }
        if (signer !== processorId) {
            throw new Error("The release receipt is not signed by this processor");
        }
        const check = seal.checkReleased(released, body);
        if (check !== 3) {
            throw new WrongReleaseError({
                processor_id: processorId,
                package_body: pp.package.body,
                commitment_signature: pp.package.commitment_signature,
                request_hash: requestHash,
                keys_hash: keysHash,
                receipt_signature: response.receipt_signature,
                released_keys: hexlify(released),
                key_check: check,
            });
        }
        return hexlify(released);
    }

    /** `recover_released_keys`, and marks this processor's unseal as done. */
    async process_unseal_response(processor_response?: UnsealResponse): Promise<string> {
        const released = this.recover_released_keys(processor_response);
        if (processor_response) {
            this.unsealingState.unseal_response = processor_response;
        }
        this.update_state(UnsealingStatus.DONE);
        return released;
    }

    async initialize(): Promise<void> {
        const savedState = this.loadStateFromLocalStorage();
        if (savedState) {
            this.unsealingState = savedState;
            this.phase = savedState.phase;
        } else {
            this.update_state(UnsealingStatus.NOT_STARTED);
        }
    }

    // Method to clear saved state (useful for testing or resetting)
    clearSavedState(): void {
        this.clearStateFromLocalStorage();
    }
}
