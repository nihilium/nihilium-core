/* tslint:disable */
/* eslint-disable */

/**
 * A request matched to its package. Holds the one-time private keys until `release`.
 */
export class OpenedRequest {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The ten public inputs (32 bytes each, concatenated) the opening step of this request
     * must carry for `reply_key` (empty: a release in the clear). The caller compares them
     * with the first step of the condition path, verifies the path, and releases to the same
     * `reply_key`.
     */
    openingInputs(reply_key: Uint8Array | number[]): Uint8Array;
    /**
     * Unsealing, second half. Call only after the chained proof has been verified with
     * `openingInputs(reply_key)` as the inputs of its first step. Can be called once.
     *
     * An empty `reply_key` releases in the clear; see `Release.clear`.
     */
    release(reply_key: Uint8Array | number[], request_hash: Uint8Array | number[]): Release;
    readonly metadataRootHash: Uint8Array;
    readonly nonce: Uint8Array;
    readonly packageHash: Uint8Array;
    readonly revealValue: Uint8Array;
    readonly unsealRoot: Uint8Array;
}

/**
 * A package as a processor returns it, before the commitment signature is added.
 */
export class Package {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    readonly body: Uint8Array;
    readonly signature: Uint8Array;
    readonly wrapped: Uint8Array;
}

/**
 * The fields of a package body. Parsing validates the keys in it.
 */
export class PackageFields {
    free(): void;
    [Symbol.dispose](): void;
    constructor(body: Uint8Array | number[]);
    readonly chainId: bigint;
    /**
     * `c_rv || c_root || c_meta`
     */
    readonly commitments: Uint8Array;
    readonly hash: Uint8Array;
    readonly nonce: Uint8Array;
    readonly processorId: Uint8Array;
    /**
     * The one-time public keys: P-521 point (133) then ML-KEM-1024 encapsulation key (1568).
     */
    readonly publicKeys: Uint8Array;
}

/**
 * A processor's long-lived secrets, kept inside wasm memory.
 */
export class ProcessorKeys {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Sealing: fresh one-time keys for the given commitments (`c_rv || c_root || c_meta`).
     */
    createPackage(chain_id: bigint, processor_id: Uint8Array | number[], commitments: Uint8Array | number[]): Package;
    constructor(signing_seed: Uint8Array | number[], storage_key: Uint8Array | number[]);
    /**
     * Unsealing, first half: checks that the request belongs to a package this processor made
     * and that the openings match it. Says nothing about whether the conditions hold.
     */
    openRequest(body: Uint8Array | number[], wrapped: Uint8Array | number[], rv_pre: Uint8Array | number[], unseal_root: Uint8Array | number[], metadata_root: Uint8Array | number[]): OpenedRequest;
    verifyingKey(): Uint8Array;
}

export class Release {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The request asked for a release in the clear (empty reply key).
     */
    readonly clear: boolean;
    /**
     * What the release receipt states.
     */
    readonly keysHash: Uint8Array;
    /**
     * The released keys, encrypted to the requester's reply key. When `clear` is set: the 130
     * key bytes themselves.
     */
    readonly reply: Uint8Array;
}

/**
 * Bit 0: the P-521 key matches the package. Bit 1: the ML-KEM seed matches. 3 means both.
 */
export function checkReleased(released: Uint8Array | number[], body: Uint8Array | number[]): number;

/**
 * `c_rv || c_root || c_meta` (96 bytes): what the client sends at sealing.
 */
export function commitments(rv_pre: Uint8Array | number[], unseal_root: Uint8Array | number[], metadata_root: Uint8Array | number[]): Uint8Array;

export function depositDecrypt(vault_seed: Uint8Array | number[], blob: Uint8Array | number[]): Uint8Array;

export function depositEncrypt(deposit_public_key: Uint8Array | number[], plaintext: Uint8Array | number[]): Uint8Array;

/**
 * The public deposit key of a seal (1701 bytes). Safe to publish.
 */
export function depositPublicKey(vault_seed: Uint8Array | number[]): Uint8Array;

/**
 * Encrypts 130 bytes of key material to a reply key, bound to a package hash and a request
 * hash. `OpenedRequest.release` is the honest use; this exists so that tests can build the
 * reply of a processor that releases other bytes than its package's keys.
 */
export function encryptReply(reply_key: Uint8Array | number[], package_hash: Uint8Array | number[], request_hash: Uint8Array | number[], keys: Uint8Array | number[]): Uint8Array;

/**
 * The hash a release receipt must state for these released keys.
 */
export function keysHash(released: Uint8Array | number[]): Uint8Array;

/**
 * The public 248-bit hash of the metadata root, as the opening step outputs it.
 */
export function metadataRootHash(metadata_root: Uint8Array | number[]): Uint8Array;

/**
 * Decrypts a processor's reply to the 130 released key bytes. They still have to pass
 * `checkReleased`.
 */
export function openReply(reply_secret: Uint8Array | number[], body: Uint8Array | number[], request_hash: Uint8Array | number[], reply: Uint8Array | number[]): Uint8Array;

/**
 * The ten public inputs of the opening step (32 bytes each, concatenated) for a package, the
 * openings a request claims for it, and the request's reply key (empty: a release in the clear).
 */
export function openingInputs(body: Uint8Array | number[], rv_pre: Uint8Array | number[], unseal_root: Uint8Array | number[], metadata_root: Uint8Array | number[], reply_key: Uint8Array | number[]): Uint8Array;

/**
 * The digest the staked Ethereum identity signs to commit to a package.
 */
export function packageDigest(chain_id: bigint, package_hash: Uint8Array | number[]): Uint8Array;

export function payloadDecrypt(vault_seed: Uint8Array | number[], blob: Uint8Array | number[]): Uint8Array;

export function payloadEncrypt(vault_seed: Uint8Array | number[], plaintext: Uint8Array | number[]): Uint8Array;

/**
 * The digest of a release receipt.
 */
export function receiptDigest(chain_id: bigint, package_hash: Uint8Array | number[], keys_hash: Uint8Array | number[], request_hash: Uint8Array | number[]): Uint8Array;

/**
 * Unsealing: `indices[i]` is the processor that released `released_keys[130 i .. 130 (i + 1)]`.
 */
export function recoverVaultSeed(seal_ciphertext: Uint8Array | number[], package_bodies: Uint8Array | number[], indices: Uint16Array | number[], released_keys: Uint8Array | number[]): Uint8Array;

/**
 * A fresh reply key pair for one unsealing request: private (130 bytes) then public (1701).
 */
export function replyKeygen(): Uint8Array;

/**
 * What the opening step of a condition path carries for the key a request asks its reply to
 * (248 bits). An empty `reply_key` asks for a release in the clear and gives `requesterPublic`.
 */
export function requesterKeyHash(reply_key: Uint8Array | number[]): Uint8Array;

/**
 * The reserved requester value of a request for a release in the clear.
 */
export function requesterPublic(): Uint8Array;

/**
 * The reveal value `RV` (248 bits) that must be published in the datastream before unsealing.
 */
export function revealValue(rv_pre: Uint8Array | number[], nonce: Uint8Array | number[]): Uint8Array;

/**
 * The access structure stored in a seal ciphertext, as the flat list `sealEncrypt` takes.
 */
export function sealAccessStructure(seal_ciphertext: Uint8Array | number[]): Uint16Array;

/**
 * Sealing: encrypts `vault_seed` so that exactly the listed subsets can recover it. Returns
 * the seal ciphertext in its storage encoding.
 */
export function sealEncrypt(package_bodies: Uint8Array | number[], access_structure: Uint16Array | number[], vault_seed: Uint8Array | number[]): Uint8Array;

export function sealId(seal_ciphertext: Uint8Array | number[]): Uint8Array;

/**
 * Checks the hybrid signature of a package against a processor's verifying key. Throws if it
 * does not verify.
 */
export function verifyPackage(verifying_key: Uint8Array | number[], body: Uint8Array | number[], signature: Uint8Array | number[]): void;

/**
 * Keccak-256 of an encoded hybrid verifying key: the identifier a registry stores.
 */
export function verifyingKeyId(verifying_key: Uint8Array | number[]): Uint8Array;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_openedrequest_free: (a: number, b: number) => void;
    readonly __wbg_package_free: (a: number, b: number) => void;
    readonly __wbg_packagefields_free: (a: number, b: number) => void;
    readonly __wbg_processorkeys_free: (a: number, b: number) => void;
    readonly __wbg_release_free: (a: number, b: number) => void;
    readonly checkReleased: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly commitments: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly depositDecrypt: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly depositEncrypt: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly depositPublicKey: (a: number, b: number) => [number, number, number, number];
    readonly encryptReply: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number, number];
    readonly keysHash: (a: number, b: number) => [number, number, number, number];
    readonly metadataRootHash: (a: number, b: number) => [number, number, number, number];
    readonly openReply: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number, number];
    readonly openedrequest_metadataRootHash: (a: number) => [number, number, number, number];
    readonly openedrequest_nonce: (a: number) => [number, number, number, number];
    readonly openedrequest_openingInputs: (a: number, b: number, c: number) => [number, number, number, number];
    readonly openedrequest_packageHash: (a: number) => [number, number, number, number];
    readonly openedrequest_release: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly openedrequest_revealValue: (a: number) => [number, number, number, number];
    readonly openedrequest_unsealRoot: (a: number) => [number, number, number, number];
    readonly openingInputs: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => [number, number, number, number];
    readonly packageDigest: (a: bigint, b: number, c: number) => [number, number, number, number];
    readonly package_body: (a: number) => [number, number];
    readonly package_signature: (a: number) => [number, number];
    readonly package_wrapped: (a: number) => [number, number];
    readonly packagefields_chainId: (a: number) => bigint;
    readonly packagefields_commitments: (a: number) => [number, number];
    readonly packagefields_hash: (a: number) => [number, number];
    readonly packagefields_new: (a: number, b: number) => [number, number, number];
    readonly packagefields_nonce: (a: number) => [number, number];
    readonly packagefields_processorId: (a: number) => [number, number];
    readonly packagefields_publicKeys: (a: number) => [number, number];
    readonly payloadDecrypt: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly payloadEncrypt: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly processorkeys_createPackage: (a: number, b: bigint, c: number, d: number, e: number, f: number) => [number, number, number];
    readonly processorkeys_new: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly processorkeys_openRequest: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number) => [number, number, number];
    readonly processorkeys_verifyingKey: (a: number) => [number, number];
    readonly receiptDigest: (a: bigint, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly recoverVaultSeed: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number, number];
    readonly release_clear: (a: number) => number;
    readonly release_keysHash: (a: number) => [number, number];
    readonly release_reply: (a: number) => [number, number];
    readonly replyKeygen: () => [number, number];
    readonly requesterKeyHash: (a: number, b: number) => [number, number, number, number];
    readonly requesterPublic: () => [number, number];
    readonly revealValue: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly sealAccessStructure: (a: number, b: number) => [number, number, number, number];
    readonly sealEncrypt: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly sealId: (a: number, b: number) => [number, number, number, number];
    readonly verifyPackage: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly verifyingKeyId: (a: number, b: number) => [number, number, number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
