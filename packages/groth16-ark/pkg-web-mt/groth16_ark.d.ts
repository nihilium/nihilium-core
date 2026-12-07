/* tslint:disable */
/* eslint-disable */

export class ArkProver {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Accepts an `.arkkey` (v2, BLS12-381).
     */
    constructor(key: Uint8Array | number[]);
    /**
     * Prove from a circom `.wtns` buffer. Returns `JSON.stringify({ proof: "0x" + 512-byte EIP-2537 hex,
     * publicSignals: [decimal...] })`.
     */
    prove(wtns: Uint8Array | number[]): string;
    readonly insecureDevSetup: boolean;
    readonly numPublic: number;
}

export function initThreadPool(num_threads: number): Promise<any>;

/**
 * Verify an EIP-2537 proof against an `.arkvk`. Public signals are decimal or hex strings. Returns false for any
 * malformed input.
 */
export function verifyProof(vk: Uint8Array | number[], proof: Uint8Array | number[], public_signals: string[]): boolean;

export class wbg_rayon_PoolBuilder {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    build(): void;
    numThreads(): number;
    receiver(): number;
}

export function wbg_rayon_start_worker(receiver: number): void;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly __wbg_arkprover_free: (a: number, b: number) => void;
    readonly __wbg_wbg_rayon_poolbuilder_free: (a: number, b: number) => void;
    readonly arkprover_insecureDevSetup: (a: number) => number;
    readonly arkprover_new: (a: number, b: number) => [number, number, number];
    readonly arkprover_numPublic: (a: number) => number;
    readonly arkprover_prove: (a: number, b: number, c: number) => [number, number, number, number];
    readonly initThreadPool: (a: number) => any;
    readonly verifyProof: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
    readonly wbg_rayon_poolbuilder_build: (a: number) => void;
    readonly wbg_rayon_poolbuilder_numThreads: (a: number) => number;
    readonly wbg_rayon_poolbuilder_receiver: (a: number) => number;
    readonly wbg_rayon_start_worker: (a: number) => void;
    readonly memory: WebAssembly.Memory;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __externref_drop_slice: (a: number, b: number) => void;
    readonly __wbindgen_thread_destroy: (a?: number, b?: number, c?: number) => void;
    readonly __wbindgen_start: (a: number) => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput, memory?: WebAssembly.Memory, thread_stack_size?: number }} module - Passing `SyncInitInput` directly is deprecated.
 * @param {WebAssembly.Memory} memory - Deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput, memory?: WebAssembly.Memory, thread_stack_size?: number } | SyncInitInput, memory?: WebAssembly.Memory): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput>, memory?: WebAssembly.Memory, thread_stack_size?: number }} module_or_path - Passing `InitInput` directly is deprecated.
 * @param {WebAssembly.Memory} memory - Deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path: { module_or_path: InitInput | Promise<InitInput>, memory?: WebAssembly.Memory, thread_stack_size?: number } | InitInput | Promise<InitInput>, memory?: WebAssembly.Memory): Promise<InitOutput>;
