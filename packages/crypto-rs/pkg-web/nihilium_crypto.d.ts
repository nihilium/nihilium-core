/* tslint:disable */
/* eslint-disable */

/**
 * A parsed `.arkvk`, with the pairing-ready key cached. The key must belong to the active suite.
 */
export class Groth16Verifier {
    free(): void;
    [Symbol.dispose](): void;
    constructor(arkvk: Uint8Array | number[]);
    /**
     * `proof`: the 512-byte EIP-2537 encoding. `public_signals`: decimal or 0x-hex, each < r. Any malformed input
     * gives false, never an exception.
     */
    verify(proof: Uint8Array | number[], public_signals: string[]): boolean;
    readonly insecureDevSetup: boolean;
    readonly numPublic: number;
}

export function base_mul(scalar: string): string[];

/**
 * Low 248 bits of Sponge(HASH_TIE; pre_image): hash_tie's `tied_hash`.
 */
export function hash_tie_digest(pre_image: string): string;

export function point_add(x1: string, y1: string, x2: string, y2: string): string[];

export function point_mul(x: string, y: string, scalar: string): string[];

export function point_neg(x: string, y: string): string[];

/**
 * `p2-sponge-v1` hash. `domain` is a domain name from params/domains.toml or a numeric id.
 */
export function poseidon2_hash(domain: string, inputs: string[]): string;

/**
 * The raw t = 3 permutation (for tests).
 */
export function poseidon2_permute(state: string[]): string[];

/**
 * A uniformly random non-zero scalar mod r.
 */
export function random_scalar(): string;

/**
 * JSON: suite id and name, field modulus, subgroup order, generator, domains.
 */
export function suite_info(): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_groth16verifier_free: (a: number, b: number) => void;
    readonly base_mul: (a: number, b: number) => [number, number, number, number];
    readonly groth16verifier_insecureDevSetup: (a: number) => number;
    readonly groth16verifier_new: (a: number, b: number) => [number, number, number];
    readonly groth16verifier_numPublic: (a: number) => number;
    readonly groth16verifier_verify: (a: number, b: number, c: number, d: number, e: number) => number;
    readonly hash_tie_digest: (a: number, b: number) => [number, number, number, number];
    readonly point_add: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number, number];
    readonly point_mul: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly point_neg: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly poseidon2_hash: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly poseidon2_permute: (a: number, b: number) => [number, number, number, number];
    readonly random_scalar: () => [number, number];
    readonly suite_info: () => [number, number];
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __externref_drop_slice: (a: number, b: number) => void;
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
