//import { InputMap } from "@noir-lang/noir_js";

export interface CircuitConfig {
  
  environment: 'node' | 'browser';
}

export type ProverBackendName = 'snarkjs' | 'arkworks';

export interface CircuitConfigCircom {
  name: string;
  /** Groth16 prover; defaults to the global default (see setDefaultProverBackend), arkworks unless changed. */
  backend?: ProverBackendName;
  wasmPath: string;
  zkeyPath: string;
  vkeyPath?: string;
  /** arkworks backend: prover wasm, single-threaded build (required for backend 'arkworks') */
  arkProverWasmPath?: string;
  /** arkworks backend: prover wasm, multi-threaded build (used on cross-origin isolated pages) */
  arkProverWasmMtPath?: string;
  /** arkworks backend: compressed arkworks proving key (used by the multi-threaded path; zkey otherwise) */
  arkKeyPath?: string;
  signalsPath?: string;
  publicInputs?: string[];
  publicOutputs?: string[];
}


export interface CircuitOutput {
  [key: string]: bigint | bigint[];
}

export interface ProofOptions<T> {
  input: T;
}

export interface VerifyOptions {
  proof: Uint8Array;
  publicSignals: string[];
}

export interface CircuitWrapper<T> {
  get_id(): string;
  init(): Promise<void>;
  generateProof(options: ProofOptions<T>): Promise<{
    proof: Uint8Array;
    publicSignals: string[];
   
  }>;
  verifyProof(options: VerifyOptions): Promise<boolean>;
} 