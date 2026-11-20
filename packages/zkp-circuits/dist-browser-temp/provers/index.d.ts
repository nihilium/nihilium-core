import type { ProverBackendName } from '../types/circuit_wrapper';
import type { Groth16Backend } from './types';
export type { Groth16Backend, SnarkjsProof, BackendArtifacts } from './types';
export { SnarkjsBackend, loadSnarkjs } from './snarkjs-backend';
export { ArkworksBackend, canUseArkThreads } from './ark-backend';
export type { ArkThreading } from './ark-backend';
/**
 * Backend used by every circuit that does not set `backend` explicitly. Default: arkworks
 * (NIHILIUM_PROVER=snarkjs in Node switches it back). Circuits without an arkworks prover wasm
 * configured fall back to snarkjs unless they ask for arkworks explicitly.
 */
export declare function setDefaultProverBackend(name: ProverBackendName): void;
export declare function getDefaultProverBackend(): ProverBackendName;
export declare function createBackend(name: ProverBackendName): Groth16Backend;
