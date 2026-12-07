export interface CircuitConfig {
  
  environment: 'node' | 'browser';
}

/** The Groth16 prover: arkworks (BLS12-381) is the only one. */
export type ProverBackendName = 'arkworks';

export interface CircuitConfigCircom {
  name: string;
  /** Groth16 prover; defaults to the global default (see setDefaultProverBackend). */
  backend?: ProverBackendName;
  /** circom witness generator */
  wasmPath: string;
  /** arkworks proving key (`.arkkey`, from `ark-setup`) */
  arkKeyPath: string;
  /** arkworks verifying key (`.arkvk`); needed for verifyProof */
  arkVkPath?: string;
  /** arkworks prover wasm, single-threaded build */
  arkProverWasmPath?: string;
  /** arkworks prover wasm, multi-threaded build (used on cross-origin isolated pages) */
  arkProverWasmMtPath?: string;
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