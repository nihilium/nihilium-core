import { ProcessorEndpoint, ClientProcessorSealingPhase, SecretThrowawayPackage, PROTOCOL_PROCESSOR_PATHS, RevealConditions, SingleSealRequestResponse, SingleSealRequest, RevealConditionRequest, SingleSealStoragePackage, RevealCondition, SingleUnsealRequest } from "../../types/protocol/common";
import { IClientSingleShareSealingProcess } from "../../types/protocol/common";
import { circomOpeningProof, cryptoTools } from "@nihilium/zkp-circuits";
import axios from "axios";
import { IDualDataStream } from "../data_stream/types";
import { UnsealConditionTemplate } from "../unseal_conditions/collections/UnsealConditionTemplate";
import { PaymentProvider, hashRequestBody } from "./payments";

const { hashTools } = cryptoTools;

/** The metadata root as the opening proof takes it: reduced to VALUE_BITS so share + input_add + metadata_root cannot overflow. */
const shrinkMetadataRoot = (metadata_root: bigint) => cryptoTools.shrinkToBits(metadata_root, cryptoTools.VALUE_BITS);

export class ClientSingleShareSealingProcess implements IClientSingleShareSealingProcess {
    //Library fields to be loaded once
    // private poseidon: any;
    //private eddsa: any;   
    private processor: ProcessorEndpoint;
    private phase: ClientProcessorSealingPhase;
    
    private commitment_response?: SingleSealRequestResponse;
    private unseal_condition_root: bigint = 0n;
    private unsealConditionTemplate: UnsealConditionTemplate;
    // private unsealConditionCollection: UnsealConditionCollection;
    private secret: bigint;
    private data_streams: IDualDataStream[];
    private proving_hints: any;
    private reveal_value_preimage: bigint;
    private data_stream_group_preimage: bigint;
    private metadata_root: bigint;
    private paymentProvider: PaymentProvider | null;
    //private severed_commitment_preimage: bigint;
    //private secretThrowawayPackages: SecretThrowawayPackage[] = [];
    //private revealConditions: RevealConditionRequestPackage[] = [];

    constructor(
        processor: ProcessorEndpoint,
        dataStreams: IDualDataStream[],
        unsealConditionTemplate: UnsealConditionTemplate,
        proving_hints: any = {},
        paymentProvider: PaymentProvider | null = null,
        // unsealConditionCollection: UnsealConditionCollection
    ) {
        this.data_streams = dataStreams;
        this.processor = processor;
        this.secret = 0n;
        this.phase = ClientProcessorSealingPhase.NOT_STARTED;
        this.reveal_value_preimage = 0n;
        this.data_stream_group_preimage = 0n;
        this.metadata_root = 0n;
        //this.severed_commitment_preimage = 0n;
        this.proving_hints = proving_hints;
        this.unsealConditionTemplate = unsealConditionTemplate;
        this.paymentProvider = paymentProvider;
        //this.unsealConditionCollection = unsealConditionCollection;
                // this.env_settings = {
                //     sc_addresses: new Map(),
                //     sc_circuits: new Map()
                // }
    }

    /**
     * Options-object factory. Payment is a pluggable per-operation strategy; omit it for
     * unauthorized processors. initialize() is called separately because its inputs (secret,
     * metadata root, template inputs, stream mapping) are seal-specific.
     */
    static create(opts: {
        processor: ProcessorEndpoint;
        dataStreams: IDualDataStream[];
        template: UnsealConditionTemplate;
        provingHints?: any;
        payment?: PaymentProvider | null;
    }): ClientSingleShareSealingProcess {
        return new ClientSingleShareSealingProcess(
            opts.processor,
            opts.dataStreams,
            opts.template,
            opts.provingHints ?? {},
            opts.payment ?? null,
        );
    }

    async initialize(secret: bigint, metadata_root: bigint, template_inputs: {[key:string]:any} = {}, data_stream_mapping: {[key:string]:string} = {}): Promise<void> {
        if(this.phase != ClientProcessorSealingPhase.NOT_STARTED) {
            throw new Error("Sealing process already started");
        }
        this.reveal_value_preimage = cryptoTools.generateRandom248BitNumber();
        this.metadata_root = metadata_root;
        //this.poseidon = await buildPoseidon();
        //this.env_settings = await get_env_settings();
        var enhanced_template_inputs = Object.assign({}, template_inputs)
        enhanced_template_inputs["UnsealOpeningModule_0:metadata_root_hash"] = hashTools.metadataRootHash(shrinkMetadataRoot(this.metadata_root));
        console.log("Metadata root: " + this.metadata_root.toString(16));
        console.log("Metadata root hash: " , enhanced_template_inputs );
        //TODO: this should be caluclated from the reveal conditions
        this.unsealConditionTemplate.compile(enhanced_template_inputs, data_stream_mapping);
        var r = await this.unsealConditionTemplate.getUnsealRoot();
        this.unseal_condition_root = BigInt(r);
        //this.severed_commitment_preimage = generateRandom248BitNumber();
        //this.eddsa = await buildEddsa();
        
        // this.data_stream_group_preimage = generateRandom248BitNumber();
        this.secret = secret;
        this.phase = ClientProcessorSealingPhase.GENERATING_SECRETS;
        //await encryptProofCircuit.init()
        // Implementation will be added later
    }

/**
 * Payment + POST only: charges the processor and returns its raw seal response WITHOUT running
 * the local ZK proof. Split out of request_commitment_to_processor so an orchestrator can persist
 * the (paid) response before the heavy, crash-prone process_seal_response — a crash during proving
 * then resumes locally and never re-charges the processor.
 */
async post_commitment_request(): Promise<SingleSealRequestResponse> {
    const commitment_request = await this.request_commitment();
    const request_url = this.processor.url + PROTOCOL_PROCESSOR_PATHS.REQUEST_SEAL;

    const headers: Record<string, string> = {};
    if (this.paymentProvider) {
        const requestId = hashRequestBody(commitment_request);
        const token = await this.paymentProvider.getProcessorToken(this.processor.server_address, requestId);
        headers['Authorization'] = `Bearer ${token.token}`;
    }

    const response = await axios.post<SingleSealRequestResponse>(request_url, commitment_request, { headers, validateStatus: () => true });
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

    /** The commitments the processor signs; recomputed identically when its response is processed. */
    private seal_commitments(): cryptoTools.SealCommitments {
        return hashTools.sealCommitments(this.reveal_value_preimage, shrinkMetadataRoot(this.metadata_root), this.field_unseal_root());
    }

    /**
     * The unseal root as a field element. The root is a keccak value; the circuit and the processor (which
     * reduces the unseal path root the same way) work with it mod the field modulus.
     */
    private field_unseal_root(): bigint {
        return this.unseal_condition_root % cryptoTools.FIELD_MODULUS;
    }

    async request_commitment(): Promise<SingleSealRequest> {
        if(this.phase != ClientProcessorSealingPhase.GENERATING_SECRETS) {
            throw new Error("Sealing process not in generating secrets phase");
        }
        const c = this.seal_commitments();
        const top_level_request: SingleSealRequest = {
            "address": "", //TODO chainedproofaddress
            "circuit_id": "", //TODO chainedproofcircuit
            "hashed_reveal_value_preimage": c.severed.toString(),
            "hashed_metadata_root": c.metadataCommit.toString(),
            "hashed_unseal_condition_root": c.unsealRootCommit.toString(),
        }
        this.phase = ClientProcessorSealingPhase.PROCESSING_COMMITMENT;
        return top_level_request;
    }

    private fail(message: string): never {
        this.phase = ClientProcessorSealingPhase.ERROR;
        throw new Error(message);
    }

    async process_seal_response(processor_response: SingleSealRequestResponse): Promise<SingleSealStoragePackage> {
        if(this.phase != ClientProcessorSealingPhase.PROCESSING_COMMITMENT) {
            throw new Error("Sealing process not in processing commitment phase");
        }
        const signingKey: cryptoTools.Point = [BigInt(this.processor.public_verification_key[0]), BigInt(this.processor.public_verification_key[1])];
        const heKey: cryptoTools.Point = [BigInt(this.processor.public_he_encryption_key[0]), BigInt(this.processor.public_he_encryption_key[1])];
        const original = cryptoTools.ciphertextFromFlat(processor_response.cyphertexts, processor_response.empheral_keys);
        const cpk: cryptoTools.Point = [BigInt(processor_response.new_public_key[0]), BigInt(processor_response.new_public_key[1])];
        const random = BigInt(processor_response.severed_commitment_random_value);
        const signature: cryptoTools.SchnorrSignature = {
            R: [BigInt(processor_response.signature_Rx), BigInt(processor_response.signature_Ry)],
            s: BigInt(processor_response.signature_s),
        };
        // The processor must have signed exactly our commitments; the opening proof checks the same signature.
        const commitments = this.seal_commitments();
        if (BigInt(processor_response.hashed_metadata_root) !== commitments.metadataCommit
            || BigInt(processor_response.hashed_unseal_condition_root) !== commitments.unsealRootCommit) {
            this.fail("Processor response does not echo the requested commitments");
        }
        for (const p of [cpk, signature.R, ...original.encrypted_messages, ...original.ephemeral_keys]) {
            if (!cryptoTools.isValidPoint(p)) this.fail("Processor response contains a point outside the prime-order subgroup");
        }
        const message = hashTools.sealMessage(original, cpk, commitments, random);
        if (!cryptoTools.schnorrVerify(signingKey, message, signature)) {
            this.fail("Invalid processor signature on the seal response");
        }

        //Note the random number is very import to be random and not signed as part of the request.
        //This is important as the processor knows the other part of the combined private key.
        //It could then figure out a relation between the seal and unseal request.
        //This does mean we can have infinite possible combinations of private keys generated
        //However only one set of unseal conditions for them, so this should not be an issue.
        const inputs = cryptoTools.openingProofInputs({
            signingKey, signature, heKey, original, cpk, random,
            preimage: this.reveal_value_preimage,
            unsealRoot: this.field_unseal_root(),
            metadataRoot: shrinkMetadataRoot(this.metadata_root),
            inputAdd: cryptoTools.shrinkToBits(cryptoTools.generateRandom248BitNumber(), cryptoTools.VALUE_BITS),
        });

        console.time("circomOpeningProof.proof");
        await circomOpeningProof.init();
        const proof = await circomOpeningProof.generateProof({ input: inputs.input });
        console.timeEnd("circomOpeningProof.proof");
        if (!proof) {
            this.fail("Failed to generate proof");
        }
        // The proof must commit to the ciphertext we store and the key we encrypt to.
        const signals = proof.publicSignals.map(s => BigInt(s));
        if (signals.length !== inputs.publicSignals.length || signals.some((v, i) => v !== inputs.publicSignals[i])) {
            this.fail("Opening proof public signals differ from the locally computed ones");
        }
        const hashes = hashTools.hashCiphertext(inputs.ciphertext);
        if (hashes.points !== signals[4] || hashes.ephemeral !== signals[3]) {
            this.fail("Opening proof does not commit to the combined ciphertext");
        }
        const combinedKey = inputs.combinedKey;

        //OLD should be deprecated and replaced with the NihiliumClient
        const encrypted_shamir_key = cryptoTools.eciesEncryptBigInt(combinedKey, this.secret) as SingleSealStoragePackage["private_package"]["encrypted_secret"];
        const flat = cryptoTools.ciphertextToFlat(inputs.ciphertext);
        this.phase = ClientProcessorSealingPhase.PROCESSING_INDIVIDUAL_REVEAL_CONDITIONS;

        return {
            private_package: {
                constructed_public_key: [combinedKey[0].toString(), combinedKey[1].toString()],
                cyphertexts: flat.cyphertexts,
                empheral_keys: flat.empheral_keys,
                public_key_he: [heKey[0].toString(), heKey[1].toString()],
                public_verification_key: [signingKey[0].toString(), signingKey[1].toString()],
                proof: "0x" + cryptoTools.uint8ArrayToHex(proof.proof),
                public_signals: proof.publicSignals,
                encrypted_secret: encrypted_shamir_key,
                unseal_template: this.unsealConditionTemplate.export_compiled_to_json(),
                unseal_condition_root: this.unseal_condition_root.toString(),
                metadata_root: this.metadata_root.toString(), //This metadata root can be hashed or even encrypted to create password protection
                reveal_value: signals[0].toString(),
                unseal_collection_id: this.unsealConditionTemplate.collection_id,
                //TODO should be moved up
                proving_hints: this.proving_hints,
            },
            public_package: { //TODO should be different proof of the severed commitment
                reveal_value: signals[0].toString(),
                proof: "",
                public_signals: "",
                address: "", //TODO chainedproofaddress
                circuit_id: "", //TODO chainedproofcircuit
                data_stream_ids: this.data_streams.map(ds => ds.getAddress()),
                data_stream_urls: this.data_streams.map(ds => ds.getUrl()),
                processor_url: this.processor.url
            },
            hidden_package: {},
        }
    }

    get_phase(): ClientProcessorSealingPhase {
        return this.phase;
    }

    /** The random reveal-value preimage generated in initialize(); persist it to resume later. */
    get_reveal_value_preimage(): bigint {
        return this.reveal_value_preimage;
    }

    /**
     * Rehydrate a process that was serialized mid-flight so it can resume against persisted data
     * after a crash — without generating a fresh, mismatched reveal-value preimage. initialize() must
     * be called first (it deterministically recomputes unseal_condition_root);
     * this restores the random preimage bound to the earlier request and sets the phase.
     *
     * - phase PROCESSING_COMMITMENT (default): resume the local ZK proof against a persisted paid
     *   response (process_seal_response).
     * - phase GENERATING_SECRETS: resume the paid POST with the identical request (post_commitment_request),
     *   for the narrow crash-during-POST window.
     */
    load_state(state: { reveal_value_preimage: bigint; phase?: ClientProcessorSealingPhase }): void {
        this.reveal_value_preimage = state.reveal_value_preimage;
        this.phase = state.phase ?? ClientProcessorSealingPhase.PROCESSING_COMMITMENT;
    }

    get_secret_throwaway_packages(): SecretThrowawayPackage[] {
        return [];
    }

    get_shamir_secret(): bigint {
        return this.secret;
    }

    get_reveal_conditions(): RevealConditionRequest[] {
        return [];
    }
}