import type { ProverBackendName } from '../types/circuit_wrapper';
import type { Groth16Backend } from './types';
import { SnarkjsBackend } from './snarkjs-backend';
import { ArkworksBackend } from './ark-backend';

export type { Groth16Backend, SnarkjsProof, BackendArtifacts } from './types';
export { SnarkjsBackend, loadSnarkjs } from './snarkjs-backend';
export { ArkworksBackend, canUseArkThreads } from './ark-backend';
export type { ArkThreading } from './ark-backend';

function envDefault(): ProverBackendName {
  const fromEnv = typeof process !== 'undefined' ? process.env?.NIHILIUM_PROVER : undefined;
  return fromEnv === 'snarkjs' ? 'snarkjs' : 'arkworks';
}

// Kept on globalThis, not in module scope: the browser client-sdk ends up with two copies of this
// package (its own import plus the one inlined into @nihilium/core's bundle), and the setting must
// reach the circuits core actually proves with.
const GLOBAL_KEY = '__nihiliumProverBackend';

/**
 * Backend used by every circuit that does not set `backend` explicitly. Default: arkworks
 * (NIHILIUM_PROVER=snarkjs in Node switches it back). Circuits without an arkworks prover wasm
 * configured fall back to snarkjs unless they ask for arkworks explicitly.
 */
export function setDefaultProverBackend(name: ProverBackendName): void {
  if (name !== 'snarkjs' && name !== 'arkworks') throw new Error(`Unknown prover backend: ${name}`);
  (globalThis as any)[GLOBAL_KEY] = name;
}

export function getDefaultProverBackend(): ProverBackendName {
  return (globalThis as any)[GLOBAL_KEY] ?? envDefault();
}

export function createBackend(name: ProverBackendName): Groth16Backend {
  return name === 'arkworks' ? new ArkworksBackend() : new SnarkjsBackend();
}
