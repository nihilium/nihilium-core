let snarkjsModule = null;
/** Load snarkjs in a way that works in ESM Node and browser. */
export async function loadSnarkjs() {
    if (!snarkjsModule) {
        // Prefer dynamic import (ESM-safe). If consumer is CJS-only Node, they can transpile or use createRequire.
        snarkjsModule = await import('snarkjs');
        // Some distros expose default export; normalize
        if (snarkjsModule?.default?.groth16 && !snarkjsModule.groth16)
            snarkjsModule = snarkjsModule.default;
    }
    return snarkjsModule;
}
export class SnarkjsBackend {
    /** @param proverOptions forwarded to snarkjs, e.g. `{ singleThread: true }`. */
    constructor(proverOptions) {
        this.proverOptions = proverOptions;
        this.name = 'snarkjs';
        this.snarkjs = null;
        this.wasm = '';
        this.zkey = '';
    }
    async init({ wasm, zkey }) {
        this.wasm = wasm;
        this.zkey = zkey;
        this.snarkjs = await loadSnarkjs();
    }
    async fullProve(input) {
        // Pass URL (browser) or filesystem path (Node). snarkjs handles both.
        return await this.snarkjs.groth16.fullProve(input, this.wasm, this.zkey, undefined, undefined, this.proverOptions);
    }
}
