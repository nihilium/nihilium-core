import type { PathReplayProtection } from "../unseal_conditions/collections/types";
import { NihiliumSeal, SealResponse, SingleSealStoragePackage, VaultPublicKey } from "../../types/protocol/common";
import { ModuleProof } from "../unseal_conditions/modules";


/**
 * Top-level phase of a NihiliumSealingClient seal. Persisted with the state so a reloaded client
 * knows where to resume.
 */
export enum NihiliumSealingStatus {
    Ready_to_seal = "ready_to_seal",
    Paying_for_seal = "paying_for_seal",
    Payment_failed = "payment_failed",
    Requesting_commitments = "requesting_commitments",
    Checking_packages = "checking_packages",
    Encrypting = "encrypting",

    Sealed = "sealed",
    Failed = "failed",
}

/**
 * Per-processor sub-phase inside a seal. The record carries exactly the data required to resume
 * without re-charging the processor: the random reveal-value preimage (so a persisted response is
 * processable) and the raw response itself (persisted right after the paid POST).
 */
export enum ProcessorSealPhase {
    Pending = "pending",      // nothing sent yet
    Posting = "posting",      // request built + preimage persisted; about to (or in the middle of) the paid POST
    Responded = "responded",  // paid response persisted; checking it is local and free to retry
    Sealed = "sealed",        // storage_package produced
    Failed = "failed",
}

/**
 * Where a seal has got to, for callers that want to show progress. A seal is one paid call per
 * processor, a local check of each returned package, and one local encryption.
 */
export enum SealProgressStage {
    /** About to make the paid POST for one processor. */
    RequestingCommitment = "requesting_commitment",
    /** About to check that processor's package and its two signatures. */
    CheckingPackage = "checking_package",
    /** That processor's package is accepted. */
    ShareSealed = "share_sealed",
    /** About to encrypt the vault seed for every qualifying subset. */
    Encrypting = "encrypting",
    /** Packages and ciphertext done; building the NihiliumSeal. */
    Assembling = "assembling",
    Sealed = "sealed",
}

export type SealProgressEvent = {
    stage: SealProgressStage;
    /** Which processor this concerns; set on the per-share stages only. */
    processor_index?: number;
    /** n: how many processors this seal covers. */
    processor_count: number;
    /** Steps finished out of `total`. Counted, not time-weighted. */
    completed: number;
    /** 2n + 2: a request and a check per package, then the encryption and the assembly. */
    total: number;
    /** How many qualifying subsets the access structure lists. Set on Encrypting. */
    subsets?: number;
};

/**
 * Something a user should know before a seal is made, but that does not stop it. Today there is
 * one kind: a condition path that can be replayed.
 */
export type SealWarning = {
    kind: "replay_unprotected";
    /**
     * The processors whose packages are bound to these paths: every processor for the shared
     * template, one for a per-processor template.
     */
    processor_indices: number[];
    /** The paths that are not protected, each with the reason to show. */
    paths: PathReplayProtection[];
};

export type ProcessorSealRecord = {
    processor_index: number;
    phase: ProcessorSealPhase;
    // Random preimage from initialize() (32 bytes, hex); persisted so a persisted raw_response can
    // still be checked after a crash.
    reveal_value_preimage?: string;
    // Persisted immediately AFTER the paid POST, so a crash never re-hits the paid endpoint.
    raw_response?: SealResponse;
    // Final per-processor result: the accepted package and its openings.
    storage_package?: SingleSealStoragePackage;
    error?: string;
};

/**
 * Fully JSON-serializable seal state. `secret` is sensitive and is cleared once status reaches
 * Sealed; while sealing it is retained so a resume needs no re-supply.
 */
export type SerializedSealingState = {
    version: number;
    status: NihiliumSealingStatus;
    // The vault seed (32 bytes, hex). Held only while sealing: a resume must seal the SAME seed, or
    // the published vault public key would stop matching. Cleared on Sealed.
    secret?: string;
    // The public deposit key of the vault seed; kept after Sealed, since it is what the seal carries.
    vault_public_key?: VaultPublicKey;
    // Free-form, JSON-serializable state owned by a scenario subclass (e.g. the ZKEmail sealing client
    // stores the blob it encrypted to the vault, so a resume re-embeds it instead of re-encrypting).
    scenario_state?: { [key: string]: any };
    metadata_root: string;                 // bigint as decimal string
    template_inputs: { [key: string]: any };
    data_stream_mapping: { [key: string]: string };
    // The access structure: canonical list of qualifying subsets of processor indices.
    subsets: number[][];
    unseal_condition_root?: string;        // recorded for a stable storage key across resumes
    per_processor: ProcessorSealRecord[];
    ciphertext?: string;                   // set once the vault seed is encrypted to the packages
    seal?: NihiliumSeal;                   // final assembled seal
};

/**
 * Top-level phase of a NihiliumUnsealingClient unseal. Persisted so a reloaded client knows where to
 * resume. Unlike sealing, /request_unseal is never paid — resumability here avoids re-publishing
 * reveal values and re-running the local unseal ZK proofs, not re-charges.
 */
export enum NihiliumUnsealingStatus {
    Ready_to_unseal = "ready_to_unseal",
    Publishing_reveal_values = "publishing_reveal_values",
    Collecting_keys = "collecting_keys",
    Recovering_secret = "recovering_secret",
    Unsealed = "unsealed",
    Failed = "failed",
}

/** Per-processor sub-phase inside an unseal. */
export enum ProcessorUnsealPhase {
    Pending = "pending",    // not yet unsealed
    Unsealed = "unsealed",  // the processor's one-time keys were released and match its package
    Failed = "failed",
}

export type ProcessorUnsealRecord = {
    processor_index: number;
    phase: ProcessorUnsealPhase;
    // The one-time private keys this processor released (130 bytes, hex), already checked against its
    // package. Sensitive: those of a qualifying subset recover the secret; cleared once it is recovered.
    released_keys?: string;
    // Set when the processor signed a receipt for keys that do not match its package: the evidence
    // for a wrong-release claim (see WrongReleaseError).
    wrong_release?: { [key: string]: any };
    error?: string;
};

/**
 * Fully JSON-serializable unseal state. `secret` and the per-processor `released_keys` are
 * sensitive; the released keys are cleared once status reaches Unsealed.
 */
export type SerializedUnsealingState = {
    version: number;
    status: NihiliumUnsealingStatus;
    processor_indices: number[];
    reveal_published: boolean;       // the batched reveal-value publication has been posted
    data_stream_id?: string;
    // Lower bound on the anchoring timestamp of the publication every opening proof in this unseal is
    // built from. Set when the reveal values are re-batched; unset means the earliest publication.
    // Persisted so a resume keeps producing proofs against the same round.
    from_timestamp?: number;
    // "Now" from a proving perspective, shared by all k processors: the block timestamp anchoring the
    // reveal values selected by `from_timestamp`. Resolved once, by waitForProvingTimestamp().
    proving_timestamp?: number;
    // Whether the reveal values have been re-batched already; bounds the automatic re-batch to one
    // attempt per unseal.
    republished?: boolean;
    // The reply key of this unseal session, drawn once and used with every processor: public half
    // (1701 bytes, hex) and private half (130 bytes, hex). Every condition path of the session is
    // proven for this key, and processors release only to it, so it has to survive a resume: with
    // another key the shared proofs below would no longer verify. The private half only decrypts
    // the replies of this session.
    reply_key?: string;
    reply_secret?: string;
    per_processor: ProcessorUnsealRecord[];
    // Shared (produced-once) module proofs, reused across every processor that has the same condition
    // template: keyed by template id, then module_id. Persisted so a crash never re-runs an expensive
    // shared proof (e.g. ZKEmail). Only modules NOT in perProcessorModuleIds land here.
    shared_proofs?: { [template_id: string]: { [module_id: string]: ModuleProof } };
    // Free-form, JSON-serializable state owned by a scenario subclass of NihiliumUnsealingClient (e.g. the
    // ZKEmail client stores its hash-tie preimage / email subject here). Persisted so a resume reuses the
    // same scenario setup instead of regenerating it. The base client never reads its contents.
    scenario_state?: { [key: string]: any };
    secret?: string;                 // the recovered vault seed (32 bytes, hex)
};

/**
 * Pluggable persistence for client state. Kept string-keyed and synchronous-or-async so a browser
 * localStorage store, an in-memory store, or a file/DB store can all satisfy it.
 */
export interface ClientStateStore<T> {
    save(key: string, state: T): void | Promise<void>;
    load(key: string): T | null | Promise<T | null>;
    clear(key: string): void | Promise<void>;
}

/** Process-local fallback store used when no browser localStorage is available (Node, tests). */
export class InMemoryClientStateStore<T> implements ClientStateStore<T> {
    private readonly map = new Map<string, string>();
    save(key: string, state: T): void {
        this.map.set(key, JSON.stringify(state));
    }
    load(key: string): T | null {
        const raw = this.map.get(key);
        return raw ? (JSON.parse(raw) as T) : null;
    }
    clear(key: string): void {
        this.map.delete(key);
    }
}

/** Browser store backed by window.localStorage. */
export class LocalStorageClientStateStore<T> implements ClientStateStore<T> {
    save(key: string, state: T): void {
        window.localStorage.setItem(key, JSON.stringify(state));
    }
    load(key: string): T | null {
        const raw = window.localStorage.getItem(key);
        return raw ? (JSON.parse(raw) as T) : null;
    }
    clear(key: string): void {
        window.localStorage.removeItem(key);
    }
}

/** localStorage in the browser, an in-memory store otherwise. */
export function defaultClientStateStore<T>(): ClientStateStore<T> {
    try {
        if (typeof window !== "undefined" && window.localStorage !== undefined) {
            return new LocalStorageClientStateStore<T>();
        }
    } catch {
        /* accessing window/localStorage can throw in sandboxed contexts */
    }
    return new InMemoryClientStateStore<T>();
}

// --- Sealing store (typed views over the generic store; export names unchanged) ---
export type SealingStateStore = ClientStateStore<SerializedSealingState>;
export class InMemorySealingStateStore extends InMemoryClientStateStore<SerializedSealingState> {}
export class LocalStorageSealingStateStore extends LocalStorageClientStateStore<SerializedSealingState> {}
export function defaultSealingStateStore(): SealingStateStore {
    return defaultClientStateStore<SerializedSealingState>();
}

// --- Unsealing store ---
export type UnsealingStateStore = ClientStateStore<SerializedUnsealingState>;
export class InMemoryUnsealingStateStore extends InMemoryClientStateStore<SerializedUnsealingState> {}
export class LocalStorageUnsealingStateStore extends LocalStorageClientStateStore<SerializedUnsealingState> {}
export function defaultUnsealingStateStore(): UnsealingStateStore {
    return defaultClientStateStore<SerializedUnsealingState>();
}
