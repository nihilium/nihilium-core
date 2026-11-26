/* tslint:disable */
/* eslint-disable */

export class ArkProver {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Accepts a snarkjs `.zkey` or a native ark key (see `arkkey`), detected by magic bytes.
     */
    constructor(key: Uint8Array | number[]);
    /**
     * `prove` with fixed blinding factors (decimal strings), to reproduce a snarkjs proof bit for
     * bit. Testing only, so absent from the browser builds: reusing `r`, `s` leaks the witness.
     */
    proveWithRandomness(wtns: Uint8Array | number[], r: string, s: string): string;
    /**
     * Proves from a circom `.wtns` buffer; returns `JSON.stringify({proof, publicSignals})`.
     */
    prove(wtns: Uint8Array | number[]): string;
    readonly numPublic: number;
}
