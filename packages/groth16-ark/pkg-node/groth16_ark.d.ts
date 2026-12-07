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
     * `prove` with fixed blinding factors (decimal strings), to compare with the native prover bit for bit.
     * Testing only, so absent from the browser builds: reusing `r`, `s` leaks the witness.
     */
    proveWithRandomness(wtns: Uint8Array | number[], r: string, s: string): string;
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
