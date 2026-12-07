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

/**
 * Verify an EIP-2537 proof against an `.arkvk`. Public signals are decimal or hex strings. Returns false for any
 * malformed input.
 */
export function verifyProof(vk: Uint8Array | number[], proof: Uint8Array | number[], public_signals: string[]): boolean;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_arkprover_free: (a: number, b: number) => void;
    readonly arkprover_insecureDevSetup: (a: number) => number;
    readonly arkprover_new: (a: number, b: number) => [number, number, number];
    readonly arkprover_numPublic: (a: number) => number;
    readonly arkprover_prove: (a: number, b: number, c: number) => [number, number, number, number];
    readonly verifyProof: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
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
export default function __wbg_init (module_or_path: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
