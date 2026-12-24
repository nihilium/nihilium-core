import { CompiledCollectionExport, RequiredUserInput } from "../../lib/unseal_conditions/collections/types";
import { UnsealProofAction } from "../../lib/unseal_conditions/types";
import type { Openings, SealRequest, SealResponse, UnsealPathProof, UnsealRequest, UnsealResponse } from "../../lib/seal/types";

// The wire types of the two processor calls live with the codec that hashes them.
export type { Openings, SealRequest, SealResponse, UnsealPathProof, UnsealRequest, UnsealResponse };

export type HexString = string ;//& { __brand: 'HexString' };

export const PROTOCOL_PROCESSOR_PATHS = {
    REQUEST_SEAL: "/request_seal",
    REQUEST_UNSEAL: "/request_unseal",
    /** The processor's staked identity and hybrid verifying key. Informational: a client must not trust it. */
    GET_IDENTITY: "/identity",
}

export const PROTOCOL_DATA_STREAM_PATHS = {
    POST_DATA: "/postData",
    GET_PROOF: "/proof/",
    IS_PROVABLE: "/isProvable/",
    GET_GLOBAL_TREE_INDEX: "/globalTreeIndex",
    GET_ADDRESS: "/address",
    GET_LATEST_GLOBAL_LEAF_PROOF: "/latestGlobalLeafProof",
}


export type ProcessorEndpoint = {
    url: string,
    is_tor: boolean,
    /**
     * The processor's staked Ethereum identity. It is the processor id inside every package, the
     * signer of commitment and receipt signatures, and the address payment tokens are issued for.
     */
    server_address: HexString,
    /**
     * The hybrid verifying key of the processor's key service (P-521 point then ML-DSA-87 key,
     * 2725 bytes, hex). Packages are checked against it. It must come from a source the client
     * trusts (the registry, or an attestation), not from the processor being checked.
     */
    hybrid_verifying_key: HexString,
}

export enum ClientProcessorSealingPhase {
    NOT_STARTED = -1,
    GENERATING_SECRETS = 0,
    REQUEST_COMMITMENT = 1,
    PROCESSING_COMMITMENT = 2,
    PROCESSING_INDIVIDUAL_REVEAL_CONDITIONS = 3,
    ENCRYPTING_SHAMIR_SECRET = 4,
    DONE = 5,
    ERROR = -99
}
export enum UnsealingStatus {
    NOT_STARTED = 0,
    REVEALING_INITIAL_CONDITION = 1,
    REVEAL_VALUE_SENT = 2,
    REVEAL_VALUE_EXPOSED = 3,
    AWAIT_OTHER_SEAL_CONDITIONS = 4,
    UNSEAL_POSSIBLE = 5,
    UNSEALING_IN_PROGRESS = 6,
    DONE = 7,
    ERROR = -99
}

export enum ProcessorStatus {
    AVAILABLE = 0,
    WARN_STAKE_DECREASING = 1,
    WARN_STAKE_LOW = 2,
    WARN_STAKE_CRITICAL = 3,
    UNAVAILABLE = 4,
    NEW_PUBLIC_KEYS_REQUIRED = 5,
    ERROR = -99
}
/**
 * One processor's part of a seal. Not to be used directly, use it through the NihiliumSeal type.
 */
export type SingleSealStoragePackage = {
    private_package: SingleShareSealPrivatePackage,
    public_package: SingleShareSealPublicPackage,
    hidden_package: SingleShareSealHiddenPackage
}

/**
 * Which groups of processors can open a seal. Each subset lists indices into `NihiliumSeal.packages`;
 * every listed subset can recover the vault seed on its own, no other group can. A k-of-n threshold
 * is the list of all k-subsets; any other monotone structure is listed the same way.
 */
export type AccessStructure = {
    subsets: number[][],
}

/**
 * Core type for Nihilium, this is the end result of the sealing phase
 * and the starting point of the unsealing phase
 * */
export type NihiliumSeal = {
    packages: SingleSealStoragePackage[],
    /**
     * The seal ciphertext in its storage encoding (hex): seal id, the client's ephemeral P-521 key,
     * one ML-KEM ciphertext per processor, the access structure and one 48-byte wrap of the vault
     * seed per qualifying subset.
     */
    ciphertext: HexString,
    /** The access structure, as stored inside `ciphertext`; repeated here so it can be read without parsing. */
    access: AccessStructure,
    shared_unseal_template?: UnsealConditionTemplateExport
    shared_unseal_condition_root?: HexString,
    shared_metadata_root?: HexString,
    shared_proving_hints?: any,
    /**
     * The vault's public deposit key. It is derived from the vault seed, which exists again only
     * after a successful unseal, so anyone holding the seal can encrypt more data into the vault
     * without unsealing it.
     */
    vault_public_key?: VaultPublicKey,
}

/** A hybrid (P-521 + ML-KEM-1024) public key, 1701 bytes, hex-encoded. */
export type VaultPublicKey = HexString;

/** The hybrid scheme every blob encrypted to a vault public key uses (crate `nihilium-seal`, `vault`). */
export const VAULT_BLOB_ALG = "NIHILIUM-v0.6-P521-MLKEM1024-HKDF512-AES256GCM" as const;

/** Data encrypted to a vault public key. `ct` is the blob as the seal crate encodes it, hex. */
export type VaultEncryptedBlob = {
    alg: typeof VAULT_BLOB_ALG;
    ct: HexString;
}

export type UnsealConditionTemplateExport = {
    name: string;
    description: string;
    unseal_proof_actions: UnsealProofAction[][];
    user_inputs: RequiredUserInput[][];
    used_input_mapping: {[key: string]: string};
    compiled_collection: CompiledCollectionExport;
    collection_id: string;
}

/**
 * What the client keeps for one processor. Everything needed to unseal through that processor:
 * its signed package, and the openings of the three commitments in it.
 *
 * Not to be used directly, use it through the NihiliumSeal type.
 * */
export type SingleShareSealPrivatePackage = {
    /** The processor's package: body, wrapped one-time keys and both signatures. */
    package: SealResponse,
    /** The values the package's commitments open to. Revealing `rv_pre` starts an unseal. */
    openings: Openings,
    /** Proof bytes of the opening step of every condition path: `rv_pre || unseal_root || metadata_root`. */
    proof: HexString,
    /** Public signals of the opening step, in OpeningVerifier order. */
    public_signals: HexString[],
    /** Decimal string; the value that must be published in a datastream before unsealing. */
    reveal_value: string,
    unseal_condition_root?: HexString,
    metadata_root?: HexString,
    unseal_template?: UnsealConditionTemplateExport,
    proving_hints?: any,
    unseal_collection_id?: string
}

/**
 * Can be shared to let others watch for the start of an unseal.
 * Not to be used directly, use it through the NihiliumSeal type.
 * */
export type SingleShareSealPublicPackage = {
    reveal_value: string,
    /** The processor's staked identity. */
    processor_id: HexString,
    /** keccak256 of the package body: what the processor's commitment signature covers. */
    package_hash: HexString,
    data_stream_ids: HexString[],
    data_stream_urls: string[]
    processor_url: string,
}

/**
 * Not to be used directly, should be used through the NihiliumSeal type.
 * */
export type SingleShareSealHiddenPackage = {}
