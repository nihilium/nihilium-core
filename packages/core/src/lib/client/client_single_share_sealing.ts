import * as seal from "@nihilium-pq/seal-crypto";
import axios from "axios";
import { getAddress, getBytes, hexlify, randomBytes, verifyTypedData } from "ethers";

import {
    ClientProcessorSealingPhase, Openings, ProcessorEndpoint, PROTOCOL_PROCESSOR_PATHS, SealRequest, SealResponse,
    SingleSealStoragePackage,
} from "../../types/protocol/common";
import { IDualDataStream } from "../data_stream/types";
import { openingProof, openingPublicSignals, SEAL_PACKAGE_TYPES, sealDomain } from "../seal/codec";
import { UnsealConditionTemplate } from "../unseal_conditions/collections/UnsealConditionTemplate";
import { toPaddedHex } from "../utils";
import { PaymentProvider, hashRequestBody } from "./payments";

/**
 * One processor's part of a seal (whitepaper §6): commit to the reveal-value preimage, the
 * condition root and the metadata root, send the commitments, and check the package the processor
 * returns. Nothing in the request identifies the seal or its conditions.
 *
 * The secret is not involved here. The sealing client combines the one-time public keys of all
 * packages afterwards (`sealEncrypt`).
 */
export class ClientSingleShareSealingProcess {
    private processor: ProcessorEndpoint;
    private phase: ClientProcessorSealingPhase;
    private unsealConditionTemplate: UnsealConditionTemplate;
    private data_streams: IDualDataStream[];
    private proving_hints: any;
    private paymentProvider: PaymentProvider | null;
    private chain_id: bigint;

    private rv_pre: string = "";
    private unseal_root: string = "";
    private metadata_root: string = "";

    constructor(
        processor: ProcessorEndpoint,
        dataStreams: IDualDataStream[],
        unsealConditionTemplate: UnsealConditionTemplate,
        /** The chain the conditions live on. A package for another chain is refused. */
        chainId: bigint | number,
        proving_hints: any = {},
        paymentProvider: PaymentProvider | null = null,
    ) {
        this.data_streams = dataStreams;
        this.processor = processor;
        this.chain_id = BigInt(chainId);
        this.phase = ClientProcessorSealingPhase.NOT_STARTED;
        this.proving_hints = proving_hints;
        this.unsealConditionTemplate = unsealConditionTemplate;
        this.paymentProvider = paymentProvider;
    }

    /**
     * Options-object factory. Payment is a pluggable per-operation strategy; omit it for
     * unauthorized processors. initialize() is called separately because its inputs (metadata
     * root, template inputs, stream mapping) are seal-specific.
     */
    static create(opts: {
        processor: ProcessorEndpoint;
        dataStreams: IDualDataStream[];
        template: UnsealConditionTemplate;
        chainId: bigint | number;
        provingHints?: any;
        payment?: PaymentProvider | null;
    }): ClientSingleShareSealingProcess {
        return new ClientSingleShareSealingProcess(
            opts.processor,
            opts.dataStreams,
            opts.template,
            opts.chainId,
            opts.provingHints ?? {},
            opts.payment ?? null,
        );
    }

    /**
     * Compiles the condition template and draws the reveal-value preimage.
     *
     * @param metadata_root a 32-byte value bound into the package; a module can tie a condition to its hash
     */
    async initialize(metadata_root: bigint, template_inputs: { [key: string]: any } = {}, data_stream_mapping: { [key: string]: string } = {}): Promise<void> {
        if (this.phase != ClientProcessorSealingPhase.NOT_STARTED) {
            throw new Error("Sealing process already started");
        }
        if (metadata_root < 0n || metadata_root >= 1n << 256n) {
            throw new Error("The metadata root must fit in 32 bytes");
        }
        this.rv_pre = hexlify(randomBytes(32));
        this.metadata_root = toPaddedHex(metadata_root);
        this.unsealConditionTemplate.compile(Object.assign({}, template_inputs), data_stream_mapping);
        this.unseal_root = toPaddedHex(BigInt(await this.unsealConditionTemplate.getUnsealRoot()));
        this.phase = ClientProcessorSealingPhase.GENERATING_SECRETS;
    }

    private openings(): Openings {
        return { rv_pre: this.rv_pre, unseal_root: this.unseal_root, metadata_root: this.metadata_root };
    }

    /** `c_rv || c_root || c_meta`: what the processor signs, recomputed identically when its response is processed. */
    private commitments(): string {
        return hexlify(seal.commitments(getBytes(this.rv_pre), getBytes(this.unseal_root), getBytes(this.metadata_root)));
    }

    /**
     * Payment + POST only: charges the processor and returns its raw response without checking it.
     * Split out so an orchestrator can persist the (paid) response before processing it; a crash in
     * between then resumes locally and never re-charges the processor.
     */
    async post_commitment_request(): Promise<SealResponse> {
        const commitment_request = await this.request_commitment();
        const request_url = this.processor.url + PROTOCOL_PROCESSOR_PATHS.REQUEST_SEAL;

        const headers: Record<string, string> = {};
        if (this.paymentProvider) {
            const requestId = hashRequestBody(commitment_request);
            const token = await this.paymentProvider.getProcessorToken(this.processor.server_address, requestId);
            headers['Authorization'] = `Bearer ${token.token}`;
        }

        const response = await axios.post<SealResponse>(request_url, commitment_request, { headers, validateStatus: () => true });
        if (response.status === 401) {
            throw new Error("Unauthorized: payment token rejected by processor");
        }
        if (response.status != 200) {
            throw new Error("Failed to request commitment");
        }
        return response.data;
    }

    async request_commitment_to_processor(): Promise<SingleSealStoragePackage> {
        const response = await this.post_commitment_request();
        return await this.process_seal_response(response);
    }

    async request_commitment(): Promise<SealRequest> {
        if (this.phase != ClientProcessorSealingPhase.GENERATING_SECRETS) {
            throw new Error("Sealing process not in generating secrets phase");
        }
        this.phase = ClientProcessorSealingPhase.PROCESSING_COMMITMENT;
        return { version: 1, commitments: this.commitments() };
    }

    private fail(message: string): never {
        this.phase = ClientProcessorSealingPhase.ERROR;
        throw new Error(message);
    }

    /**
     * Checks a processor's package and returns what the client stores for it. The package must
     * carry our commitments, name this processor and chain, hold well-formed one-time keys, and be
     * signed twice: by the key service (hybrid) and by the staked identity (commitment signature).
     */
    async process_seal_response(response: SealResponse): Promise<SingleSealStoragePackage> {
        if (this.phase != ClientProcessorSealingPhase.PROCESSING_COMMITMENT) {
            throw new Error("Sealing process not in processing commitment phase");
        }
        let fields: seal.PackageFields;
        let body: Uint8Array;
        try {
            body = getBytes(response.body);
            // parsing validates the one-time keys: the point is on the curve, the ML-KEM key is well formed
            fields = new seal.PackageFields(body);
            if (getBytes(response.wrapped).length !== 146) throw new Error("wrapped keys have the wrong length");
        } catch (e: any) {
            this.fail(`Malformed seal package: ${e?.message ?? e}`);
        }
        if (hexlify(fields.commitments) !== this.commitments()) {
            this.fail("Processor response does not echo the requested commitments");
        }
        if (fields.chainId !== this.chain_id) {
            this.fail(`Seal package is for chain ${fields.chainId}, expected ${this.chain_id}`);
        }
        const processorId = getAddress(hexlify(fields.processorId));
        if (processorId !== getAddress(this.processor.server_address)) {
            this.fail("Seal package names another processor");
        }
        try {
            seal.verifyPackage(getBytes(this.processor.hybrid_verifying_key), body, getBytes(response.hybrid_signature));
        } catch {
            this.fail("Invalid processor signature on the seal package");
        }
        const packageHash = hexlify(fields.hash);
        let committer: string;
        try {
            committer = verifyTypedData(sealDomain(this.chain_id), SEAL_PACKAGE_TYPES, { packageHash }, response.commitment_signature);
        } catch {
            this.fail("Invalid commitment signature on the seal package");
        }
        if (committer !== processorId) {
            this.fail("Invalid commitment signature on the seal package");
        }

        const openings = this.openings();
        const public_signals = openingPublicSignals(openings, response.body);
        const reveal_value = BigInt(public_signals[0]).toString();
        this.phase = ClientProcessorSealingPhase.DONE;

        return {
            private_package: {
                package: {
                    body: response.body,
                    wrapped: response.wrapped,
                    hybrid_signature: response.hybrid_signature,
                    commitment_signature: response.commitment_signature,
                },
                openings,
                proof: openingProof(openings),
                public_signals,
                reveal_value,
                unseal_template: this.unsealConditionTemplate.export_compiled_to_json(),
                unseal_condition_root: this.unseal_root,
                metadata_root: this.metadata_root,
                unseal_collection_id: this.unsealConditionTemplate.collection_id,
                proving_hints: this.proving_hints,
            },
            public_package: {
                reveal_value,
                processor_id: processorId,
                package_hash: packageHash,
                data_stream_ids: this.data_streams.map(ds => ds.getAddress()),
                data_stream_urls: this.data_streams.map(ds => ds.getUrl()),
                processor_url: this.processor.url,
            },
            hidden_package: {},
        };
    }

    get_phase(): ClientProcessorSealingPhase {
        return this.phase;
    }

    /** The random reveal-value preimage drawn in initialize() (32 bytes, hex); persist it to resume later. */
    get_reveal_value_preimage(): string {
        return this.rv_pre;
    }

    /**
     * Rehydrate a process that was serialized mid-flight so it can resume against persisted data
     * after a crash, without drawing a fresh, mismatched reveal-value preimage. initialize() must be
     * called first (it recomputes the condition root); this restores the preimage bound to the
     * earlier request and sets the phase.
     *
     * - phase PROCESSING_COMMITMENT (default): process a persisted paid response.
     * - phase GENERATING_SECRETS: repeat the paid POST with the identical request, for the narrow
     *   crash-during-POST window.
     */
    load_state(state: { reveal_value_preimage: string; phase?: ClientProcessorSealingPhase }): void {
        if (getBytes(state.reveal_value_preimage).length !== 32) {
            throw new Error("The reveal-value preimage must be 32 bytes");
        }
        this.rv_pre = state.reveal_value_preimage;
        this.phase = state.phase ?? ClientProcessorSealingPhase.PROCESSING_COMMITMENT;
    }
}
