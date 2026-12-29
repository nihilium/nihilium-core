import { NihiliumSeal, ProcessorEndpoint, UnsealRequest, VaultEncryptedBlob } from "../../types/protocol/common";
import { decryptFromVault, decryptFromVaultToString } from "../vault/vault_crypto";
import { IDualDataStream } from "../data_stream/types";
import { ClientSingleShareUnsealingProcess, WrongReleaseError } from "./client_single_share_unsealing";
import { recoverVaultSeed, sealSubsets } from "../seal/access";
import { PUBLIC_REPLY_KEY, requesterKeyHash } from "../seal/codec";
import { vaultPublicKeyFor } from "../vault/vault_crypto";
import * as sealCrypto from "@nihilium-pq/seal-crypto";
import { getBytes, hexlify } from "ethers";
import { UnsealConditionCollection } from "../unseal_conditions/collections/UnsealConditionCollection";
import { AddressMap } from "../unseal_conditions/collections/types";
import { toAddressMap } from "../../static_contracts";
import { from_json, UnsealConditionTemplate } from "../unseal_conditions/collections/UnsealConditionTemplate";
import { UnsealPathProducer, UnsealResolvers, UnsealModuleEvent } from "../unseal_conditions/UnsealPathProducer";
import { StandardProofLibrary, ProofLibraryType } from "../unseal_conditions/proofs";
import { StandardModuleLibrary, ModuleLibraryType, ModuleProof } from "../unseal_conditions/modules";
import { hashRequestBody } from "./payments";
import {
    NihiliumUnsealingStatus,
    ProcessorUnsealPhase,
    ProcessorUnsealRecord,
    SerializedUnsealingState,
    UnsealingStateStore,
    defaultUnsealingStateStore,
} from "./types";
export { NihiliumUnsealingStatus } from "./types";
export { WrongReleaseError } from "./client_single_share_unsealing";

const UNSEALING_STATE_VERSION = 3;

function sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

export type NihiliumUnsealingClientOptions = {
    /** The collection used at seal time; functionally unused by the unseal flow, so optional. */
    collection?: UnsealConditionCollection;
    proofLibrary?: ProofLibraryType;
    moduleLibrary?: ModuleLibraryType;
    store?: UnsealingStateStore;
    /**
     * Contract addresses modules may need while producing proofs — e.g. ZKEmail names the RSA
     * verifier it used in a public signal. Defaults to the deployed + known contracts of `network`.
     */
    address_map?: AddressMap;
    /** Network to resolve `address_map` from when one is not passed explicitly. */
    network?: number;
};

export type StartUnsealingOptions = {
    dataStreamId?: string;
    proofIndex?: number;
    resolvers?: UnsealResolvers;
    /**
     * Re-publish all reveal values as one fresh batch before proving, and build every condition path
     * from that round. Use when the values were anchored in different rounds (so the paths disagree
     * on "now"); waitForProvingTimestamp() does this by itself when it detects the split.
     */
    republish?: boolean;
    /**
     * Preselected, already-produced module proofs keyed by module_id, used in place of producing them
     * (e.g. a shared ZKEmail proof the caller made ahead of time). Merged into the shared proof cache;
     * per-processor modules should not be supplied here.
     */
    providedProofs?: { [module_id: string]: ModuleProof };
};

/**
 * Recovers the vault seed from a NihiliumSeal: the counterpart to NihiliumSealingClient. The caller
 * names the processors to unseal through; they must cover a qualifying subset of the seal's access
 * structure. Each releases its one-time private keys for this seal, and those of one qualifying
 * subset open the seal ciphertext.
 *
 * Same production shape as the sealing client (resumable, state-persisting, injectable store).
 * /request_unseal is never paid, so resumability is about surviving crashes and not re-publishing
 * reveal values or re-running local proofs. Reveal values are posted directly to the data stream
 * and batched into one publication.
 */
export class NihiliumUnsealingClient {

    // Protected so scenario subclasses (DefaultUnsealingClient, ZKEmailUnsealingClient, ...) can read the
    // seal/endpoints and the persisted state when supplying scenario-specific proof inputs.
    protected seal: NihiliumSeal;
    protected processors: ProcessorEndpoint[];
    protected dataStreams: IDualDataStream[];
    protected collection?: UnsealConditionCollection;
    protected proofLibrary: ProofLibraryType;
    protected moduleLibrary: ModuleLibraryType;
    protected store: UnsealingStateStore;
    protected address_map?: AddressMap;
    protected status: NihiliumUnsealingStatus;
    protected state?: SerializedUnsealingState;
    protected storage_key?: string;
    private moduleListeners: ((event: UnsealModuleEvent) => void)[] = [];

    constructor(
        seal: NihiliumSeal,
        processors: ProcessorEndpoint[],
        dataStreams: IDualDataStream[],
        opts: NihiliumUnsealingClientOptions = {},
    ) {
        this.seal = seal;
        this.processors = processors;
        this.dataStreams = dataStreams;
        this.collection = opts.collection;
        this.proofLibrary = opts.proofLibrary ?? new StandardProofLibrary();
        this.moduleLibrary = opts.moduleLibrary ?? new StandardModuleLibrary();
        this.store = opts.store ?? defaultUnsealingStateStore();
        this.address_map = opts.address_map ?? (opts.network !== undefined ? toAddressMap(opts.network) : undefined);
        this.status = NihiliumUnsealingStatus.Ready_to_unseal;
    }

    set_state_store(store: UnsealingStateStore): void {
        this.store = store;
    }

    load_unsealing_state(state: SerializedUnsealingState): void {
        this.state = state;
        this.status = state.status;
    }

    save_unsealing_state(): SerializedUnsealingState {
        if (!this.state) {
            throw new Error("No unsealing state to save");
        }
        return this.state;
    }

    get_status(): NihiliumUnsealingStatus {
        return this.status;
    }

    is_done(): boolean {
        return this.status === NihiliumUnsealingStatus.Unsealed;
    }

    /** The recovered secret: the vault seed (32 bytes, hex). Throws until unsealing is complete. */
    get_secret(): string {
        if (this.status !== NihiliumUnsealingStatus.Unsealed || !this.state?.secret) {
            throw new Error("Secret is not recovered yet");
        }
        return this.state.secret;
    }

    /** Same value as get_secret(), named for what it is: the seed every key of this vault derives from. */
    get_vault_seed(): string {
        return this.get_secret();
    }

    /** The qualifying subsets of this seal: which groups of processor indices can open it. */
    get_access_structure(): number[][] {
        // Read from the ciphertext, not from `seal.access`: the ciphertext is what recovery follows.
        return sealSubsets(this.seal.ciphertext);
    }

    /** Decrypt a blob that was encrypted to this seal's vault public key. Requires a finished unseal. */
    async decrypt_vault_blob(blob: VaultEncryptedBlob): Promise<Uint8Array> {
        return decryptFromVault(this.get_vault_seed(), blob);
    }

    /** decrypt_vault_blob for data that was encrypted from a string. */
    async decrypt_vault_blob_to_string(blob: VaultEncryptedBlob): Promise<string> {
        return decryptFromVaultToString(this.get_vault_seed(), blob);
    }

    /**
     * Recover the vault seed through the given processors, which must cover at least one qualifying
     * subset of the seal. Omit the indices to use the seal's first qualifying subset.
     * Idempotent and resumable: if state for this seal + choice is already persisted (or loaded via
     * load_unsealing_state), it is picked up and driven to completion. Returns the vault seed (hex).
     */
    async start_unsealing(processorIndices?: number[], opts: StartUnsealingOptions = {}): Promise<string> {
        const subsets = this.get_access_structure();
        processorIndices = processorIndices ?? subsets[0];
        if (new Set(processorIndices).size !== processorIndices.length) {
            throw new Error("A processor index is listed twice");
        }
        for (const i of processorIndices) {
            if (!Number.isInteger(i) || i < 0 || i >= this.seal.packages.length) {
                throw new Error(`Processor index ${i} out of range [0, ${this.seal.packages.length})`);
            }
        }
        if (!subsets.some((subset) => subset.every((i) => processorIndices!.includes(i)))) {
            throw new Error(
                `Processors {${processorIndices.join(",")}} do not cover a qualifying subset of this seal; ` +
                `qualifying subsets: ${subsets.map((s) => `{${s.join(",")}}`).join(" ")}`,
            );
        }
        const dataStreamId = opts.dataStreamId ?? this.dataStreams[0].getAddress();
        const proofIndex = opts.proofIndex ?? 0;

        this.storage_key = this.compute_storage_key(processorIndices);
        if (!this.state) {
            const persisted = await this.store.load(this.storage_key);
            if (persisted) {
                this.state = persisted;
                this.status = persisted.status;
            }
        }
        if (this.state && this.state.version !== UNSEALING_STATE_VERSION) {
            throw new Error(`Persisted unsealing state has version ${this.state.version}; this client reads version ${UNSEALING_STATE_VERSION}`);
        }
        if (!this.state) {
            this.state = {
                version: UNSEALING_STATE_VERSION,
                status: NihiliumUnsealingStatus.Ready_to_unseal,
                processor_indices: [...processorIndices],
                reveal_published: false,
                data_stream_id: dataStreamId,
                per_processor: processorIndices.map((i) => ({ processor_index: i, phase: ProcessorUnsealPhase.Pending })),
            };
            await this.persist();
        }
        await this.session_reply();

        if (this.state.status === NihiliumUnsealingStatus.Unsealed && this.state.secret) {
            this.status = NihiliumUnsealingStatus.Unsealed;
            return this.state.secret;
        }

        try {
            // Phase 1: publish the reveal values directly to the data stream, batched into one round.
            if (opts.republish && !this.state.republished) {
                await this.republish_reveal_values(dataStreamId);
            } else {
                await this.publish_reveal_values(dataStreamId);
            }

            // Scenario hook: any setup a subclass needs before producing proofs (e.g. the ZKEmail client
            // generates its hash-tie preimage and drives the recovery-email exchange here). No-op by default.
            await this.prepareProofProduction(processorIndices);

            // Phase 2: have each chosen processor release its one-time keys. Packages with the same
            // condition template share one producer and one cache of shared proofs, seeded from the
            // persisted shared_proofs (resume) and any caller-preselected proofs. Resolvers and
            // providedProofs come from the scenario (buildResolvers/buildProvidedProofs), with per-call
            // opts taking precedence.
            this.set_status(NihiliumUnsealingStatus.Collecting_keys);
            const resolvers: UnsealResolvers = { ...this.buildResolvers(), ...(opts.resolvers ?? {}) };
            const provided = { ...this.buildProvidedProofs(), ...(opts.providedProofs ?? {}) };
            const groups = new Map<string, TemplateGroup>();
            for (const rec of this.state.per_processor) {
                const group = this.template_group(groups, rec.processor_index, proofIndex, provided);
                await this.unseal_one_processor(rec, proofIndex, group, resolvers);
            }

            // Phase 3: open the seal ciphertext with the released keys of a qualifying subset.
            this.set_status(NihiliumUnsealingStatus.Recovering_secret);
            const secret = recoverVaultSeed(
                this.seal.ciphertext,
                this.seal.packages.map((p) => p.private_package.package.body),
                this.state.per_processor.map((r) => r.processor_index),
                this.state.per_processor.map((r) => r.released_keys!),
            );
            if (this.seal.vault_public_key !== undefined
                && vaultPublicKeyFor(secret) !== this.seal.vault_public_key.toLowerCase()) {
                throw new Error("The recovered vault seed does not belong to the vault public key on the seal");
            }
            this.state.secret = secret;
            for (const r of this.state.per_processor) {
                r.released_keys = undefined; // clear sensitive material now the secret exists
            }
            this.set_status(NihiliumUnsealingStatus.Unsealed);
            await this.persist();
            return secret;
        } catch (err) {
            this.set_status(NihiliumUnsealingStatus.Failed);
            await this.persist();
            throw err;
        }
    }

    /** Same-instance convenience: continue the unseal held in memory using its persisted inputs. */
    async resume(): Promise<string> {
        if (!this.state) {
            throw new Error("No in-memory state to resume; call start_unsealing with the original inputs");
        }
        if (this.state.status === NihiliumUnsealingStatus.Unsealed && this.state.secret) {
            return this.state.secret;
        }
        return this.start_unsealing(this.state.processor_indices, { dataStreamId: this.state.data_stream_id });
    }

    /**
     * Subscribe to per-module proof-production lifecycle events (Producing / Produced / Failed). Attached
     * to the producer built in start_unsealing, so a scenario or caller can surface progress.
     */
    on(listener: (event: UnsealModuleEvent) => void): void {
        this.moduleListeners.push(listener);
    }

    // ---- Scenario extension surface --------------------------------------------------------------
    // Override these in a subclass to build a specific unseal scenario / proving system. The base is the
    // "no external proofs" case (reveal-only), so all three default to empty.

    /**
     * One-time setup before proofs are produced, run after the reveal values are published. A scenario
     * puts any interactive / out-of-band work here (e.g. requesting a ZKEmail recovery proof) and may
     * persist inputs via getScenarioState/setScenarioState so a resume reuses them. No-op by default.
     */
    protected async prepareProofProduction(_processorIndices: number[]): Promise<void> {
        // no-op
    }

    /** The scenario's resolvers (module external inputs), keyed by module_id or module_name. */
    protected buildResolvers(): UnsealResolvers {
        return {};
    }

    /** Scenario-supplied, already-produced module proofs to reuse in place of producing them. */
    protected buildProvidedProofs(): { [module_id: string]: ModuleProof } {
        return {};
    }

    /** Read the scenario's persisted, JSON-serializable state (empty object if none yet). */
    protected getScenarioState<T extends { [key: string]: any } = { [key: string]: any }>(): T {
        return (this.state?.scenario_state ?? {}) as T;
    }

    /** Merge a patch into the scenario's persisted state and save it, so a resume reuses it. */
    protected async setScenarioState(patch: { [key: string]: any }): Promise<void> {
        if (!this.state) return;
        this.state.scenario_state = { ...(this.state.scenario_state ?? {}), ...patch };
        await this.persist();
    }

    // ---------------------------------------------------------------------------------------------

    /**
     * Batch-publish the chosen processors' reveal values straight to the data stream (not via the
     * processors). Values already provable are skipped; the rest go out in a single postData: one
     * merkle round for all of them, so they all become provable together (only the first
     * await_reveal_value_to_be_provable pays the publishing-interval wait).
     */
    protected async publish_reveal_values(dataStreamId: string): Promise<void> {
        if (this.state!.reveal_published) {
            return;
        }
        this.set_status(NihiliumUnsealingStatus.Publishing_reveal_values);
        const dataStream = this.resolve_data_stream(dataStreamId);

        const toPost: string[] = [];
        for (const rec of this.state!.per_processor) {
            const revealValue = this.reveal_value_of(rec);
            if (!(await dataStream.isProvable(revealValue))) {
                toPost.push(revealValue);
            }
        }
        if (toPost.length > 0) {
            await dataStream.postData(toPost);
        }
        this.state!.reveal_published = true;
        await this.persist();
    }

    /**
     * Post all k reveal values again as one batch and pin every subsequent proof to that round.
     *
     * Publishing a value twice is harmless — the data stream keeps returning the earliest publication
     * to anyone who does not ask for a later one — so this only affects THIS unseal, via the
     * `from_timestamp` watermark it records. The watermark comes from the stream's last anchored round
     * rather than the local clock, because it is compared against block timestamps.
     *
     * Note the k opening proofs will now anchor at the re-batched time, which is later than the
     * original publication: a time-delay condition in the same path measures from the newer round.
     */
    protected async republish_reveal_values(dataStreamId?: string): Promise<number> {
        this.set_status(NihiliumUnsealingStatus.Publishing_reveal_values);
        const dataStream = this.resolve_data_stream(dataStreamId ?? this.state!.data_stream_id);

        let watermark = 0;
        try {
            watermark = parseInt((await dataStream.getLatestGlobalLeafProof()).timestamp) || 0;
        } catch {
            // A stream with no anchored round yet has nothing to exclude; 0 keeps every round eligible.
        }
        const from = watermark + 1;

        const values = this.state!.per_processor.map((rec) => this.reveal_value_of(rec));
        await dataStream.postData(values);
        this.state!.from_timestamp = from;
        this.state!.republished = true;
        this.state!.reveal_published = true;
        // Whatever "now" was before belonged to the old round.
        this.state!.proving_timestamp = undefined;
        await this.persist();

        for (const value of values) {
            while (!(await dataStream.isProvable(value, from))) {
                await sleep(1000);
            }
        }
        return from;
    }

    /**
     * The single timestamp all k processors prove against — "now" from a proving perspective. Every
     * timestamp a module writes into a public signal must be this value, because the chain substitutes
     * the opening module's timestamp output into those signals at verify time.
     *
     * Waits for the reveal values to be provable, then reads the anchoring timestamp of each. If they
     * disagree (the values were anchored in different rounds) the batch is re-published once so they
     * share a round; a second disagreement throws rather than silently picking one.
     *
     * Resolved once and persisted, so a resume proves against the same instant.
     */
    async waitForProvingTimestamp(): Promise<number> {
        if (!this.state) {
            throw new Error("No unsealing state; call start_unsealing first");
        }
        if (this.state.proving_timestamp !== undefined) {
            return this.state.proving_timestamp;
        }

        let timestamps = await this.collect_reveal_timestamps();
        if (new Set(timestamps).size > 1 && !this.state.republished) {
            await this.republish_reveal_values(this.state.data_stream_id);
            timestamps = await this.collect_reveal_timestamps();
        }
        if (new Set(timestamps).size > 1) {
            throw new Error(
                `The reveal values are anchored at different timestamps (${timestamps.join(", ")}) even after ` +
                `re-publishing them as one batch, so there is no single proving timestamp`,
            );
        }
        if (timestamps.length === 0) {
            throw new Error("No processors selected for this unseal, so there is no proving timestamp");
        }

        this.state.proving_timestamp = timestamps[0];
        await this.persist();
        return timestamps[0];
    }

    /** Anchoring timestamp of each chosen processor's reveal value, waiting for each to be provable. */
    private async collect_reveal_timestamps(): Promise<number[]> {
        const dataStream = this.resolve_data_stream(this.state!.data_stream_id);
        const from = this.state!.from_timestamp ?? 0;
        const timestamps: number[] = [];
        for (const rec of this.state!.per_processor) {
            const value = this.reveal_value_of(rec);
            while (!(await dataStream.isProvable(value, from))) {
                await sleep(1000);
            }
            timestamps.push(parseInt((await dataStream.getProof(value, from)).timestamp));
        }
        return timestamps;
    }

    private resolve_data_stream(dataStreamId?: string): IDualDataStream {
        return this.dataStreams.find((ds) => ds.getAddress() === dataStreamId) ?? this.dataStreams[0];
    }

    private reveal_value_of(rec: ProcessorUnsealRecord): string {
        return BigInt(this.seal.packages[rec.processor_index].public_package.reveal_value).toString();
    }

    /**
     * The producer and shared-proof cache for one processor's condition template. Packages whose
     * templates are identical share a group, so a shared module is produced once for all of them.
     */
    private template_group(
        groups: Map<string, TemplateGroup>,
        processor_index: number,
        proofIndex: number,
        provided: { [module_id: string]: ModuleProof },
    ): TemplateGroup {
        const exported = this.seal.packages[processor_index].private_package.unseal_template;
        if (!exported) {
            throw new Error(`The package of processor ${processor_index} carries no unseal template`);
        }
        const id = hashRequestBody(exported);
        let group = groups.get(id);
        if (!group) {
            const producer = new UnsealPathProducer(from_json(exported, this.proofLibrary, this.moduleLibrary));
            for (const listener of this.moduleListeners) producer.on(listener);
            group = {
                id,
                producer,
                perProcessorIds: producer.perProcessorModuleIds(proofIndex),
                sharedMemo: { ...(this.state!.shared_proofs?.[id] ?? {}), ...provided },
            };
            groups.set(id, group);
        }
        return group;
    }

    /**
     * Unseal through one processor and record the keys it releases. Its reveal value is already in
     * the batch, so this waits for provability, produces the condition path, sends the (unpaid)
     * unseal request, and checks the answer. Skipped on resume once already Unsealed.
     */
    private async unseal_one_processor(
        rec: ProcessorUnsealRecord,
        proofIndex: number,
        group: TemplateGroup,
        resolvers?: UnsealResolvers,
    ): Promise<void> {
        if (rec.phase === ProcessorUnsealPhase.Unsealed && rec.released_keys) {
            return; // already released and checked: no re-prove, no re-request
        }
        const pkg = this.seal.packages[rec.processor_index];
        const template = from_json(pkg.private_package.unseal_template!, this.proofLibrary, this.moduleLibrary);
        // Transport only: builds and sends the unseal request and checks the reply. Proof production is
        // the producer's job (shared modules once, per-processor modules per processor).
        const transport = await ClientSingleShareUnsealingProcess.create({
            processor: this.processors[rec.processor_index],
            collection: this.collection,
            template,
            dataStreams: this.dataStreams,
            seal: pkg,
        });
        // Reveal value already batch-published; poll until provable. Pinned to the same publication the
        // proofs are built from, so a re-batched value is not reported provable off its older round.
        await transport.await_reveal_value_to_be_provable(undefined, this.state?.from_timestamp ?? 0);

        // Every path of this session is proven for the session's reply key.
        const reply = await this.session_reply();

        // Produce this processor's path: shared modules hit the memo (produced once, on the first
        // processor), per-processor modules produce fresh. Newly-produced shared modules are harvested
        // into the cross-processor cache and persisted so a resume never re-runs them.
        const callMemo: { [module_id: string]: ModuleProof } = { ...group.sharedMemo };
        const { proofs, public_inputs } = await group.producer.produce(
            proofIndex,
            {
                dataStreams: this.dataStreams,
                processor: this.processors[rec.processor_index],
                seal: pkg,
                upstream: {},
                timestamp: this.state?.proving_timestamp,
                from_timestamp: this.state?.from_timestamp,
                address_map: this.address_map,
                reply_key: reply.reply_key,
                requester_key_hash: requesterKeyHash(reply.reply_key),
            },
            resolvers ?? {},
            callMemo,
        );
        let sharedChanged = false;
        for (const [module_id, moduleProof] of Object.entries(callMemo)) {
            if (!group.perProcessorIds.has(module_id) && !group.sharedMemo[module_id]) {
                group.sharedMemo[module_id] = moduleProof;
                sharedChanged = true;
            }
        }
        if (sharedChanged && this.state) {
            this.state.shared_proofs = { ...(this.state.shared_proofs ?? {}), [group.id]: { ...group.sharedMemo } };
        }

        await transport.unseal_request_to_processor(proofIndex, proofs, public_inputs, reply); // unpaid POST /request_unseal
        try {
            rec.released_keys = transport.recover_released_keys();
        } catch (err) {
            if (err instanceof WrongReleaseError) {
                // Keep the evidence: it is what a wrong-release claim against this processor needs.
                rec.wrong_release = err.evidence;
            }
            rec.phase = ProcessorUnsealPhase.Failed;
            rec.error = err instanceof Error ? err.message : String(err);
            await this.persist();
            throw err;
        }
        rec.phase = ProcessorUnsealPhase.Unsealed;
        rec.error = undefined;
        await this.persist();
    }

    /**
     * The reply key of this unseal session: drawn once, persisted, and used with every processor.
     * Every condition path of the session is proven for it and processors release only to it.
     */
    protected async session_reply(): Promise<{ reply_key: string, reply_secret: string }> {
        if (!this.state) {
            throw new Error("No unsealing state; call start_unsealing first");
        }
        if (!this.state.reply_key || !this.state.reply_secret) {
            const reply = sealCrypto.replyKeygen();
            this.state.reply_secret = hexlify(reply.slice(0, 130));
            this.state.reply_key = hexlify(reply.slice(130));
            await this.persist();
        }
        return { reply_key: this.state.reply_key, reply_secret: this.state.reply_secret };
    }

    /**
     * The hash of this session's reply key as the opening step carries it: the value every condition
     * path of the session is bound to. For scenarios that show it or hand it to an outside prover.
     */
    async requester_key_hash(): Promise<string> {
        return requesterKeyHash((await this.session_reply()).reply_key);
    }

    /**
     * The unseal request for one processor of this seal, built but not sent: the condition path
     * with its proofs, as a processor would receive it.
     *
     * With `public: true` the request asks for a release in the clear: it has no reply key and its
     * path is proven for the reserved requester value that stands for that. This is what a forced
     * execution replays on-chain when a processor does not answer; the processor then has to post
     * the keys, where everyone can read them. A request made for this session's reply key cannot
     * be used for that, by anyone. Every proof of a public request is produced anew, because the
     * session's proofs are bound to the session's key: a step that needs an outside party (an
     * email, a passport scan) needs it again.
     *
     * Without it, the request is the one `start_unsealing` would send, for this session's reply key.
     *
     * The processor's reveal value must already be published in the data stream (`start_unsealing`
     * does that before it asks any processor); this waits until it is provable.
     */
    async build_unseal_request(
        processor_index: number,
        opts: {
            proofIndex?: number; resolvers?: UnsealResolvers; providedProofs?: { [module_id: string]: ModuleProof };
            public?: boolean;
        } = {},
    ): Promise<UnsealRequest> {
        const pkg = this.seal.packages[processor_index];
        if (!pkg) {
            throw new Error(`Processor index ${processor_index} out of range [0, ${this.seal.packages.length})`);
        }
        const proofIndex = opts.proofIndex ?? 0;
        const template = from_json(pkg.private_package.unseal_template!, this.proofLibrary, this.moduleLibrary);
        const transport = await ClientSingleShareUnsealingProcess.create({
            processor: this.processors[processor_index],
            collection: this.collection,
            template,
            dataStreams: this.dataStreams,
            seal: pkg,
        });
        await transport.await_reveal_value_to_be_provable(undefined, this.state?.from_timestamp ?? 0);
        const reply: { reply_key: string, reply_secret?: string } = opts.public
            ? { reply_key: PUBLIC_REPLY_KEY }
            : await this.session_reply();
        const producer = new UnsealPathProducer(template);
        for (const listener of this.moduleListeners) producer.on(listener);
        const { proofs, public_inputs } = await producer.produce(
            proofIndex,
            {
                dataStreams: this.dataStreams,
                processor: this.processors[processor_index],
                seal: pkg,
                upstream: {},
                timestamp: this.state?.proving_timestamp,
                from_timestamp: this.state?.from_timestamp,
                address_map: this.address_map,
                reply_key: reply.reply_key,
                requester_key_hash: requesterKeyHash(reply.reply_key),
            },
            { ...this.buildResolvers(), ...(opts.resolvers ?? {}) },
            // Proofs made ahead for this session are bound to the session's key.
            { ...(opts.public ? {} : this.buildProvidedProofs()), ...(opts.providedProofs ?? {}) },
        );
        return transport.get_unseal_request(proofIndex, proofs, public_inputs, reply);
    }

    /**
     * Hand this unseal the one-time keys of a processor that were obtained another way: posted
     * on-chain in a forced execution, for instance. They are checked against the processor's
     * package before they are accepted. Call `resume()` afterwards to continue the unseal.
     *
     * @param released the 130 bytes of a release: P-521 scalar, then the ML-KEM seed halves d and z.
     *        Keys read from a forced execution carry zeros for z, which is enough to open a seal.
     */
    async provide_released_keys(processor_index: number, released: string): Promise<void> {
        const rec = this.state?.per_processor.find((r) => r.processor_index === processor_index);
        if (!rec) {
            throw new Error(`Processor ${processor_index} is not part of an unseal in progress; call start_unsealing with it first`);
        }
        const body = getBytes(this.seal.packages[processor_index].private_package.package.body);
        if (sealCrypto.checkReleased(getBytes(released), body) !== 3) {
            throw new Error(`These are not the one-time keys of processor ${processor_index}'s package`);
        }
        rec.released_keys = hexlify(getBytes(released));
        rec.phase = ProcessorUnsealPhase.Unsealed;
        rec.error = undefined;
        await this.persist();
    }

    /** Evidence of wrong releases met during this unseal, by processor index. Empty if there were none. */
    get_wrong_releases(): { processor_index: number, evidence: { [key: string]: any } }[] {
        return (this.state?.per_processor ?? [])
            .filter((r) => r.wrong_release)
            .map((r) => ({ processor_index: r.processor_index, evidence: r.wrong_release! }));
    }

    private set_status(status: NihiliumUnsealingStatus): void {
        this.status = status;
        if (this.state) {
            this.state.status = status;
        }
    }

    private async persist(): Promise<void> {
        if (this.state && this.storage_key) {
            await this.store.save(this.storage_key, this.state);
        }
    }

    /** Deterministic, stable-across-resumes storage key from the seal identity and the chosen processors. */
    private compute_storage_key(processorIndices: number[]): string {
        const descriptor = {
            seal_id: hexlify(sealCrypto.sealId(getBytes(this.seal.ciphertext))),
            processor_indices: processorIndices,
        };
        return `nihilium_unsealing_${hashRequestBody(descriptor)}`;
    }
}

type TemplateGroup = {
    id: string;
    producer: UnsealPathProducer;
    perProcessorIds: Set<string>;
    sharedMemo: { [module_id: string]: ModuleProof };
};
