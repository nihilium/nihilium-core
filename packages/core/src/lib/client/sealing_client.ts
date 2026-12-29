import {
    AccessStructure,
    ClientProcessorSealingPhase,
    NihiliumSeal,
    ProcessorEndpoint,
    VaultPublicKey,
} from "../../types/protocol/common";
import { generateVaultSeed, vaultPublicKeyFor } from "../vault/vault_crypto";
import { IDualDataStream } from "../data_stream/types";
import { DEFAULT_MAX_SUBSETS, normalizeSubsets, sealEncrypt, thresholdSubsets } from "../seal/access";
import { UnsealConditionTemplate } from "../unseal_conditions/collections/UnsealConditionTemplate";
import { ClientSingleShareSealingProcess } from "./client_single_share_sealing";
import { PaymentProvider, NihiliumPaymentProviderUnauthenticated, hashRequestBody } from "./payments";
import {
    NihiliumSealingStatus,
    ProcessorSealPhase,
    SealProgressEvent,
    SealProgressStage,
    SealWarning,
    SealingStateStore,
    SerializedSealingState,
    defaultSealingStateStore,
} from "./types";

export { NihiliumSealingStatus } from "./types";

const SEALING_STATE_VERSION = 2;

export type NihiliumSealingClientOptions = {
    /** The chain the unseal conditions are evaluated on. Packages for another chain are refused. */
    chainId: bigint | number;
    /** How each processor is paid for its seal call. Default: no payment (unauthenticated processors). */
    paymentProvider?: PaymentProvider;
    /** Refuse an access structure with more qualifying subsets than this. */
    maxSubsets?: number;
    /**
     * Conditions that differ per processor: entry i replaces the shared template for processor i.
     * A processor never learns what any package is bound to, its own included, until it is unsealed.
     */
    perProcessorTemplates?: (UnsealConditionTemplate | undefined)[];
    /**
     * Refuse to seal unless every condition path of every template is protected against replay:
     * a second party that has seen an unseal request must not be able to resend its proofs with a
     * reply key of its own (see `UnsealConditionTemplate.replayProtection`). Checked when the client
     * is constructed, before any processor is paid. Default false: such paths only give a warning
     * (`onWarning`, `get_replay_warnings`).
     */
    require_replay_protection?: boolean;
};

/**
 * Template inputs are field elements (usually bigints), but the persisted seal state and its storage-key
 * hash must be JSON-serializable. Normalize to decimal strings for storage, and back to bigints for the
 * template compile. Accepts bigint / number / decimal- or hex-string values.
 */
function normalize_template_inputs(inputs: { [key: string]: any }): { [key: string]: string } {
    const out: { [key: string]: string } = {};
    for (const [key, value] of Object.entries(inputs)) {
        out[key] = typeof value === "bigint" ? value.toString() : String(value);
    }
    return out;
}

function to_bigint_template_inputs(inputs: { [key: string]: any }): { [key: string]: bigint } {
    const out: { [key: string]: bigint } = {};
    for (const [key, value] of Object.entries(inputs)) {
        out[key] = BigInt(value);
    }
    return out;
}

/**
 * Primary entry point for Nihilium sealing.
 *
 * Asks every processor for a package of one-time public keys (one paid call each), checks each
 * package, and encrypts a fresh vault seed to those keys so that exactly the qualifying subsets of
 * the access structure can recover it. The assembled result is a NihiliumSeal.
 *
 * Every state transition is persisted, so a crash can be resumed. The paid processor call and the
 * local check of its answer are separate checkpoints: a resume never re-charges a processor.
 */
export class NihiliumSealingClient {

    // Protected so scenario subclasses (e.g. ZKEmailSealingClient) can read the endpoints/template and
    // the persisted state when they contribute proving hints or scenario state.
    protected processors: ProcessorEndpoint[];
    protected dataStreams: IDualDataStream[];
    protected unsealConditionTemplate: UnsealConditionTemplate;
    protected perProcessorTemplates: (UnsealConditionTemplate | undefined)[];
    protected subsets: number[][];
    protected chainId: bigint;
    protected status: NihiliumSealingStatus;
    protected paymentProvider: PaymentProvider;
    protected state?: SerializedSealingState;
    protected store: SealingStateStore = defaultSealingStateStore();
    protected storage_key?: string;
    private progressListeners: ((event: SealProgressEvent) => void)[] = [];
    private warningListeners: ((warning: SealWarning) => void)[] = [];

    /**
     * @param access who can open the seal. A number k means any k of the processors. Otherwise the
     *        explicit list of qualifying subsets of processor indices (see `AccessStructure`).
     */
    constructor(
        processors: ProcessorEndpoint[],
        dataStreams: IDualDataStream[],
        unsealConditionTemplate: UnsealConditionTemplate,
        access: number | AccessStructure,
        options: NihiliumSealingClientOptions) {
        if (processors.length === 0) {
            throw new Error("At least one processor is required");
        }
        if (options?.chainId === undefined) {
            throw new Error("The chain id of the unseal conditions is required");
        }
        const maxSubsets = options.maxSubsets ?? DEFAULT_MAX_SUBSETS;
        if (typeof access === "number") {
            if (access > processors.length) {
                throw new Error("Threshold is greater than the number of processors");
            }
            if (access < 1) {
                throw new Error("Threshold is less than 1");
            }
            this.subsets = thresholdSubsets(processors.length, access, maxSubsets);
        } else {
            this.subsets = normalizeSubsets(access.subsets, processors.length, maxSubsets);
        }
        const perProcessor = options.perProcessorTemplates ?? [];
        if (perProcessor.length > processors.length) {
            throw new Error("More per-processor templates than processors");
        }
        this.processors = processors;
        this.dataStreams = dataStreams;
        this.unsealConditionTemplate = unsealConditionTemplate;
        this.perProcessorTemplates = perProcessor;
        this.chainId = BigInt(options.chainId);
        this.paymentProvider = options.paymentProvider ?? new NihiliumPaymentProviderUnauthenticated();
        this.status = NihiliumSealingStatus.Ready_to_seal;

        if (options.require_replay_protection) {
            const warnings = this.get_replay_warnings();
            if (warnings.length > 0) {
                const lines = warnings.flatMap((w) => w.paths.map((p) =>
                    `path ${p.path_name ?? p.path_index} (processors ${w.processor_indices.join(", ")}): ${p.reason}`));
                throw new Error("Replay protection is required, but not every condition path has it. " + lines.join(" "));
            }
        }
    }

    /**
     * The condition paths of this seal that are not protected against replay, grouped by template.
     * Empty when every path is protected. A user interface shows these before sealing.
     *
     * A path is unprotected when everything on it can be redone by someone who has seen an unseal
     * request: a relay, or the operator in front of a processor's enclave, can then obtain the
     * processor's keys with a reply key of its own. A template with no recorded report counts as
     * unprotected.
     */
    get_replay_warnings(): SealWarning[] {
        const warnings: SealWarning[] = [];
        const add = (template: UnsealConditionTemplate, processor_indices: number[]) => {
            if (processor_indices.length === 0 || template.allPathsReplayProtected()) return;
            const reported = template.replayProtection();
            const paths = reported.length > 0
                ? reported.filter((p) => !p.protected)
                : template.compiled_collection.compiled_modules.map((_, path_index) => ({
                    path_index, protected: false, by: [],
                    reason: "Not known to be protected against replay: this template carries no report.",
                }));
            warnings.push({ kind: "replay_unprotected", processor_indices, paths });
        };
        const all = this.processors.map((_, i) => i);
        add(this.unsealConditionTemplate, all.filter((i) => this.perProcessorTemplates[i] === undefined));
        this.perProcessorTemplates.forEach((template, i) => { if (template) add(template, [i]); });
        return warnings;
    }

    /** Subscribe to warnings. They are emitted once, when `start_sealing` is called. */
    onWarning(listener: (warning: SealWarning) => void): void {
        this.warningListeners.push(listener);
    }

    private emitWarnings(): void {
        if (this.warningListeners.length === 0) return;
        for (const warning of this.get_replay_warnings()) {
            for (const listener of this.warningListeners) {
                try { listener(warning); } catch { /* a listener must not fail a seal */ }
            }
        }
    }

    /** The access structure this client seals under, in canonical form. */
    get_access_structure(): AccessStructure {
        return { subsets: this.subsets.map((s) => [...s]) };
    }

    /** Override the persistence backend (e.g. a file/DB store for Node/tests). */
    set_state_store(store: SealingStateStore): void {
        this.store = store;
    }

    /** Subscribe to sealing progress. The counterpart of the unsealing client's module events. */
    on(listener: (event: SealProgressEvent) => void): void {
        this.progressListeners.push(listener);
    }

    /**
     * `completed` is derived from the persisted records rather than a counter, so a resumed seal reports
     * the work already done instead of restarting the count at zero.
     */
    private emitProgress(stage: SealProgressStage, extra: Partial<SealProgressEvent> = {}): void {
        if (this.progressListeners.length === 0) {
            return;
        }
        const records = this.state?.per_processor ?? [];
        let completed = 0;
        for (const rec of records) {
            if (rec.phase === ProcessorSealPhase.Sealed) completed += 2;         // paid POST + check
            else if (rec.phase === ProcessorSealPhase.Responded) completed += 1; // paid POST only
        }
        if (this.state?.ciphertext) completed += 1;
        if (this.state?.seal) completed += 1;

        const event: SealProgressEvent = {
            stage,
            processor_count: this.processors.length,
            completed,
            total: this.processors.length * 2 + 2,
            ...extra,
        };
        for (const listener of this.progressListeners) {
            // A listener that throws must not fail a seal the caller has already paid for.
            try { listener(event); } catch { /* ignore */ }
        }
    }

    load_sealing_state(state: SerializedSealingState): void {
        this.state = state;
        this.status = state.status;
    }

    save_sealing_state(): SerializedSealingState {
        if (!this.state) {
            throw new Error("No sealing state to save");
        }
        return this.state;
    }

    get_status(): NihiliumSealingStatus {
        return this.status;
    }

    is_done(): boolean {
        return this.status === NihiliumSealingStatus.Sealed;
    }

    /** The finished seal. Throws until sealing is complete. */
    get_seal(): NihiliumSeal {
        if (this.status !== NihiliumSealingStatus.Sealed || !this.state?.seal) {
            throw new Error("Seal is not complete");
        }
        return this.state.seal;
    }

    /**
     * Seal a freshly generated vault seed under the access structure across the processors. The seed
     * is what the seal protects; the caller never sees it and it is dropped once the seal exists.
     * Only its public deposit key survives, on the seal, so data can be encrypted into the vault
     * afterwards without unsealing (see encryptForVault).
     *
     * Idempotent and resumable: if state for the same inputs is already persisted (or loaded via
     * load_sealing_state), it is picked up and driven to completion. Already-paid processors are not
     * re-charged, and the resume seals the SAME vault seed rather than generating a new one. Returns
     * the finished NihiliumSeal.
     */
    async start_sealing(
        metadata_root: bigint,
        template_inputs: { [key: string]: any } = {},
        data_stream_mapping: { [key: string]: string } = {},

    ): Promise<NihiliumSeal> {
        // If the caller gives no explicit mapping, map every datastream input the template declares to
        // the client's first datastream (the common single-datastream case, e.g. reveal-only). This
        // lets callers seal with just (metadata_root); pass an explicit mapping for multi-stream
        // templates.
        if (Object.keys(data_stream_mapping).length === 0) {
            data_stream_mapping = this.derive_data_stream_mapping();
        }
        this.emitWarnings();
        // Template inputs are typically bigints. The persisted state and its storage-key hash must be
        // JSON-serializable, so keep them as decimal strings here; they are converted back to bigints
        // when the template is compiled (see seal_one_processor).
        const normalized_inputs = normalize_template_inputs(template_inputs);
        this.storage_key = this.compute_storage_key(metadata_root, normalized_inputs, data_stream_mapping);

        // Pick up persisted state (resume) unless we already hold in-memory state for this seal.
        if (!this.state) {
            const persisted = await this.store.load(this.storage_key);
            if (persisted) {
                this.state = persisted;
                this.status = persisted.status;
            }
        }
        if (this.state && this.state.version !== SEALING_STATE_VERSION) {
            throw new Error(`Persisted sealing state has version ${this.state.version}; this client reads version ${SEALING_STATE_VERSION}`);
        }
        if (!this.state) {
            // The vault seed is generated exactly once per seal and persisted immediately: an unseal
            // recovers this seed, so a resume that generated a new one would produce a seal whose
            // published public key no longer matches what it protects.
            const vault = generateVaultSeed();
            this.state = {
                version: SEALING_STATE_VERSION,
                status: NihiliumSealingStatus.Ready_to_seal,
                secret: vault.seed,
                vault_public_key: vault.publicKey,
                metadata_root: metadata_root.toString(),
                template_inputs: normalized_inputs,
                data_stream_mapping,
                subsets: this.subsets,
                per_processor: this.processors.map((_, i) => ({ processor_index: i, phase: ProcessorSealPhase.Pending })),
            };
            await this.persist();
        }

        // Already finished on a previous run.
        if (this.state.status === NihiliumSealingStatus.Sealed && this.state.seal) {
            this.status = NihiliumSealingStatus.Sealed;
            return this.state.seal;
        }

        if (!this.state.secret) {
            throw new Error(
                "Persisted sealing state has no vault seed but is not Sealed; it cannot be completed " +
                "(the seed an unseal would recover is gone). Start a new seal.",
            );
        }
        const vault_seed = this.state.secret;
        if (this.state.vault_public_key !== vaultPublicKeyFor(vault_seed)) {
            throw new Error("Persisted sealing state is inconsistent: its vault public key does not belong to its vault seed");
        }

        try {
            // ---- Phase 1: one package per processor (paid POST + local check) ----
            this.set_status(NihiliumSealingStatus.Requesting_commitments);
            for (let i = 0; i < this.processors.length; i++) {
                await this.seal_one_processor(i);
            }

            // ---- Phase 2: encrypt the vault seed to the one-time keys, per qualifying subset ----
            await this.encrypt_vault_seed(vault_seed);

            // Scenario hook: last chance to use the vault key before the seal is assembled (the ZKEmail
            // client encrypts the caller's value to it here). Runs after the packages exist, so anything
            // it persists is picked up by the hint builders below.
            await this.prepareSeal();

            // ---- Phase 3: assemble + finalize ----
            this.emitProgress(SealProgressStage.Assembling);
            const seal = this.assemble_seal();
            this.state.seal = seal;
            this.state.secret = undefined; // clear sensitive material now the seal exists
            this.set_status(NihiliumSealingStatus.Sealed);
            await this.persist();
            this.emitProgress(SealProgressStage.Sealed);
            return seal;
        } catch (err) {
            this.set_status(NihiliumSealingStatus.Failed);
            await this.persist();
            throw err;
        }
    }

    /** Same-instance convenience: continue the seal held in memory using its persisted inputs. */
    async resume(): Promise<NihiliumSeal> {
        if (!this.state) {
            throw new Error("No in-memory state to resume; call start_sealing with the original inputs");
        }
        if (!this.state.secret) {
            if (this.state.status === NihiliumSealingStatus.Sealed && this.state.seal) {
                return this.state.seal;
            }
            throw new Error("Persisted state has no vault seed to resume with");
        }
        return this.start_sealing(
            BigInt(this.state.metadata_root),
            this.state.template_inputs,
            this.state.data_stream_mapping,
        );
    }

    /**
     * The vault's public key: available as soon as sealing starts, and the only part that outlives it.
     * Anyone holding it can encrypt data into the vault (encryptForVault) with no unseal and no network.
     */
    get_vault_public_key(): VaultPublicKey {
        if (!this.state?.vault_public_key) {
            throw new Error("No vault key yet; call start_sealing first");
        }
        return this.state.vault_public_key;
    }

    // ---- Scenario extension surface --------------------------------------------------------------
    // Override these in a subclass to build a specific sealing scenario. The base seals nothing beyond
    // the vault key itself, so both hints default to empty.

    /**
     * Runs after every share is sealed and before the seal is assembled, with the vault public key
     * available via get_vault_public_key(). Anything persisted here (see setScenarioState) is visible
     * to buildProvingHints/buildSharedProvingHints. No-op by default.
     */
    protected async prepareSeal(): Promise<void> {
        // no-op
    }

    /**
     * Per-processor proving hints, stored on each package's private_package. Use for data an unseal
     * scenario needs before it can prove (the ZKEmail scenario puts the recovery email here).
     */
    protected buildProvingHints(): any {
        return {};
    }

    /**
     * Seal-level proving hints, stored once on the seal. Use for data that is not per-processor — e.g.
     * a blob encrypted to the vault public key that should travel with the seal.
     */
    protected buildSharedProvingHints(): any {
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
     * Obtain and check one processor's package. Resumable at each sub-phase so a crash never
     * re-charges the processor: the paid POST and the local check are separate persisted checkpoints.
     */
    private async seal_one_processor(i: number): Promise<void> {
        const rec = this.state!.per_processor[i];
        if (rec.phase === ProcessorSealPhase.Sealed) {
            // Still report it: a resume that skips finished packages must paint them, not start at zero.
            this.emitProgress(SealProgressStage.ShareSealed, { processor_index: i });
            return; // already done, no re-pay
        }

        const proc = ClientSingleShareSealingProcess.create({
            processor: this.processors[i],
            dataStreams: this.dataStreams,
            // Each processor gets its own fresh, uncompiled template clone: initialize() compiles it,
            // and compile() throws if a template is already compiled.
            template: this.clone_uncompiled_template(this.perProcessorTemplates[i] ?? this.unsealConditionTemplate),
            chainId: this.chainId,
            provingHints: this.buildProvingHints(),
            payment: this.paymentProvider,
        });
        // initialize() recomputes the condition root and draws a fresh random reveal-value preimage,
        // which is overridden below when resuming.
        await proc.initialize(
            BigInt(this.state!.metadata_root),
            // Stored as strings for JSON-safety; the template compile needs bigints.
            to_bigint_template_inputs(this.state!.template_inputs),
            this.state!.data_stream_mapping,
        );

        // --- Step 1: obtain the paid response (skip entirely if already persisted) ---
        if (rec.phase !== ProcessorSealPhase.Responded) {
            this.set_status(NihiliumSealingStatus.Requesting_commitments);
            this.emitProgress(SealProgressStage.RequestingCommitment, { processor_index: i });
            if (rec.phase === ProcessorSealPhase.Posting && rec.reveal_value_preimage) {
                // Crash around the paid POST: the response was never persisted. Re-POST the identical
                // request (same preimage) so an idempotent processor won't double-charge. This is the
                // one narrow, unavoidable re-pay window if the processor is not idempotent.
                proc.load_state({
                    reveal_value_preimage: rec.reveal_value_preimage,
                    phase: ClientProcessorSealingPhase.GENERATING_SECRETS,
                });
            } else {
                // Fresh: bind and persist the preimage BEFORE paying so the response stays processable.
                rec.reveal_value_preimage = proc.get_reveal_value_preimage();
                rec.phase = ProcessorSealPhase.Posting;
                await this.persist();
            }
            const raw = await proc.post_commitment_request(); // PAID POST
            rec.raw_response = raw;
            rec.phase = ProcessorSealPhase.Responded;
            await this.persist();
        } else {
            // Resuming with the paid response already in hand: restore the preimage it answers.
            proc.load_state({ reveal_value_preimage: rec.reveal_value_preimage! });
        }

        // --- Step 2: check the package locally; free to retry, never re-charges the processor ---
        this.set_status(NihiliumSealingStatus.Checking_packages);
        this.emitProgress(SealProgressStage.CheckingPackage, { processor_index: i });
        const storage_package = await proc.process_seal_response(rec.raw_response!);
        rec.storage_package = storage_package;
        rec.phase = ProcessorSealPhase.Sealed;
        if (!this.state!.unseal_condition_root) {
            this.state!.unseal_condition_root = storage_package.private_package.unseal_condition_root;
        }
        await this.persist();
        this.emitProgress(SealProgressStage.ShareSealed, { processor_index: i });
    }

    /**
     * Encrypt the vault seed to the packages' one-time keys, one wrap per qualifying subset.
     * Idempotent: skips if the ciphertext already exists in state.
     */
    private async encrypt_vault_seed(vault_seed: string): Promise<void> {
        this.set_status(NihiliumSealingStatus.Encrypting);
        if (this.state!.ciphertext) {
            return;
        }
        const bodies = this.state!.per_processor.map((r) => r.storage_package!.private_package.package.body);
        this.emitProgress(SealProgressStage.Encrypting, { subsets: this.state!.subsets.length });
        // The encryption is one synchronous call; yield first so a browser can paint the event above.
        await new Promise((resolve) => setTimeout(resolve, 0));
        this.state!.ciphertext = sealEncrypt(bodies, this.state!.subsets, vault_seed);
        await this.persist();
    }

    private assemble_seal(): NihiliumSeal {
        const packages = this.state!.per_processor.map((r) => {
            if (!r.storage_package) {
                throw new Error(`Processor ${r.processor_index} has no storage package`);
            }
            return r.storage_package;
        });
        const first = packages[0].private_package;
        // The shared fields describe the conditions only when every package has the same ones.
        const uniform = packages.every((p) => p.private_package.unseal_condition_root === first.unseal_condition_root);
        return {
            packages,
            ciphertext: this.state!.ciphertext!,
            access: { subsets: this.state!.subsets },
            shared_unseal_template: uniform ? first.unseal_template : undefined,
            shared_unseal_condition_root: uniform ? first.unseal_condition_root : undefined,
            shared_metadata_root: first.metadata_root,
            shared_proving_hints: this.buildSharedProvingHints(),
            vault_public_key: this.state!.vault_public_key,
        };
    }

    /**
     * A fresh, uncompiled copy of the template. compile() throws on an already-compiled template, so
     * each single-share process must own its own instance. The constructor rebuilds an uncompiled
     * template from the same read-only compiled_collection (module definitions); compile() only writes
     * to per-instance fields, so sharing that collection reference across clones is safe.
     */
    /**
     * Map every datastream input the template declares to the client's first datastream. Used when
     * the caller omits an explicit data_stream_mapping — correct for single-datastream templates
     * (e.g. reveal-only). compile() throws if any declared datastream input is left unmapped.
     */
    private derive_data_stream_mapping(): { [key: string]: string } {
        const mapping: { [key: string]: string } = {};
        if (this.dataStreams.length === 0) {
            return mapping;
        }
        const address = this.dataStreams[0].getAddress();
        for (const path of this.unsealConditionTemplate.data_streams ?? []) {
            for (const ds of path) {
                mapping[ds.datastream_id] = address;
            }
        }
        return mapping;
    }

    private clone_uncompiled_template(t: UnsealConditionTemplate): UnsealConditionTemplate {
        const clone = new UnsealConditionTemplate(
            t.name,
            t.description,
            t.proof_library,
            t.module_library,
            t.compiled_collection,
        );
        clone.collection_id = t.collection_id;
        return clone;
    }

    private set_status(status: NihiliumSealingStatus): void {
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

    /**
     * Deterministic, stable-across-resumes storage key. Built from the identifying seal inputs
     * (metadata root, chain, access structure, templates, template inputs, data-stream mapping and
     * processor identities) so the same seal always maps to the same slot.
     */
    private compute_storage_key(
        metadata_root: bigint,
        template_inputs: { [key: string]: any },
        data_stream_mapping: { [key: string]: string },
    ): string {
        const descriptor = {
            metadata_root: metadata_root.toString(),
            chain_id: this.chainId.toString(),
            subsets: this.subsets,
            template: this.unsealConditionTemplate.collection_id,
            per_processor_templates: this.perProcessorTemplates.map((t) => t?.collection_id ?? null),
            template_inputs,
            data_stream_mapping,
            processors: this.processors.map((p) => p.server_address),
        };
        return `nihilium_sealing_${hashRequestBody(descriptor)}`;
    }
}
