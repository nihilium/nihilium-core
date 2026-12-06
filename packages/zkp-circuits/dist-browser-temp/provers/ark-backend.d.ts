import type { BackendArtifacts, Groth16Backend } from './types';
export type ArkThreading = 'multi-thread' | 'single-thread';
/**
 * Multi-threaded arkworks shares one wasm memory between Web Workers, which needs
 * SharedArrayBuffer, which browsers only expose on cross-origin isolated pages
 * (COOP: same-origin + COEP: require-corp/credentialless). Node always gets the single-threaded build.
 */
export declare function canUseArkThreads(): boolean;
/**
 * arkworks Groth16 (wasm) over the existing circom circuit artifacts. The witness comes from the
 * circom `.wasm` through the in-repo `WitnessCalculator`, which reproduces the `.wtns` bytes
 * circom_runtime produced byte for byte, so proofs still verify against the unchanged zkey and the
 * already-deployed verifiers. The proving key is parsed once and kept inside the wasm `ArkProver`.
 *
 * Threading is chosen at init: multi-thread on a cross-origin isolated page when the MT prover
 * wasm is configured, else single-thread. The multi-threaded path loads the compressed arkworks
 * key (8 MB smaller than the zkey; decompressed in parallel, ~1 s); the single-threaded path
 * loads the zkey, because decompressing on one thread (~5 s) costs more than the download saves.
 */
export declare class ArkworksBackend implements Groth16Backend {
    readonly name: "arkworks";
    threading: ArkThreading | null;
    private witnessCalculator;
    private prover;
    private loading;
    init(artifacts: BackendArtifacts): Promise<void>;
    private load;
    fullProve(input: any): Promise<any>;
}
