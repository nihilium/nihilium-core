import type { ProverBackendName } from '../types/circuit_wrapper';
/** Proof object exactly as `snarkjs.groth16.fullProve` returns it (decimal strings). */
export interface SnarkjsProof {
    pi_a: string[];
    pi_b: string[][];
    pi_c: string[];
    protocol: string;
    curve: string;
}
/**
 * Artifact locations for a backend. `wasm`/`zkey` are already resolved (filesystem path in Node,
 * URL in the browser); the optional arkworks ones are still config paths (IPFS URLs) and go
 * through `resolve`, so only the files a backend actually uses get downloaded.
 */
export interface BackendArtifacts {
    wasm: string;
    zkey: string;
    /** arkworks prover wasm, single-threaded build (IPFS "ark_prover.wasm") */
    arkProverWasm?: string;
    /** arkworks prover wasm, multi-threaded build (IPFS "ark_prover_mt.wasm") */
    arkProverWasmMt?: string;
    /** compressed native arkworks proving key (IPFS "arkkey.arkkey") */
    arkKey?: string;
    resolve: (configPath: string) => Promise<string>;
}
/**
 * A Groth16 prover over the compiled circom artifacts (witness `.wasm` + `.zkey`).
 * Every backend must return the snarkjs shape so WrappedCircomCircuit can encode it unchanged.
 */
export interface Groth16Backend {
    readonly name: ProverBackendName;
    /** Idempotent. */
    init(artifacts: BackendArtifacts): Promise<void>;
    fullProve(input: any): Promise<{
        proof: SnarkjsProof;
        publicSignals: string[];
    }>;
}
