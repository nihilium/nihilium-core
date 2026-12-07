import type { ProverBackendName } from '../types/circuit_wrapper';

/** What the arkworks prover returns: the 512-byte EIP-2537 proof (A|B|C) as 0x-hex, and the public signals (decimal). */
export interface ArkProofResult {
  proof: string;
  publicSignals: string[];
}

/**
 * Artifact locations for a backend. `wasm` (circom witness generator) and `arkKey` (`.arkkey` proving key) are
 * already resolved (filesystem path in Node, URL in the browser). The prover wasm builds are still config paths
 * (possibly IPFS URLs) and go through `resolve`, so only the one the chosen threading mode needs is downloaded.
 */
export interface BackendArtifacts {
  wasm: string;
  arkKey: string;
  /** arkworks prover wasm, single-threaded build (IPFS "ark_prover.wasm") */
  arkProverWasm?: string;
  /** arkworks prover wasm, multi-threaded build (IPFS "ark_prover_mt.wasm") */
  arkProverWasmMt?: string;
  resolve: (configPath: string) => Promise<string>;
}

/** A Groth16 prover over the compiled circom artifacts (witness `.wasm` + `.arkkey`). */
export interface Groth16Backend {
  readonly name: ProverBackendName;
  /** Idempotent. */
  init(artifacts: BackendArtifacts): Promise<void>;
  fullProve(input: any): Promise<ArkProofResult>;
}
