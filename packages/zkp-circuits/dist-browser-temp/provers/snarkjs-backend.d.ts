import type { BackendArtifacts, Groth16Backend } from './types';
/** Load snarkjs in a way that works in ESM Node and browser. */
export declare function loadSnarkjs(): Promise<any>;
export declare class SnarkjsBackend implements Groth16Backend {
    private proverOptions?;
    readonly name: "snarkjs";
    private snarkjs;
    private wasm;
    private zkey;
    /** @param proverOptions forwarded to snarkjs, e.g. `{ singleThread: true }`. */
    constructor(proverOptions?: {
        singleThread?: boolean;
    });
    init({ wasm, zkey }: BackendArtifacts): Promise<void>;
    fullProve(input: any): Promise<any>;
}
