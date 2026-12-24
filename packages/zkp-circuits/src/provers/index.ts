import type { ProverBackendName } from '../types/circuit_wrapper';
import type { Groth16Backend } from './types';
import { ArkworksBackend } from './ark-backend';

export type { Groth16Backend, ArkProofResult, BackendArtifacts } from './types';
export { ArkworksBackend, canUseArkThreads } from './ark-backend';
export type { ArkThreading } from './ark-backend';

// Kept on globalThis, not in module scope: the browser client-sdk ends up with two copies of this
// package (its own import plus the one inlined into @nihilium-pq/core's bundle), and the setting must
// reach the circuits core actually proves with.
const GLOBAL_KEY = '__nihiliumProverBackend';

/**
 * There is a single Groth16 prover: arkworks (BLS12-381). The setter exists to reject a backend that does not exist
 * rather than silently ignoring it.
 */
export function setDefaultProverBackend(name: ProverBackendName): void {
  if (name !== 'arkworks') throw new Error(`Unknown prover backend: ${name}`);
  (globalThis as any)[GLOBAL_KEY] = name;
}

export function getDefaultProverBackend(): ProverBackendName {
  return (globalThis as any)[GLOBAL_KEY] ?? 'arkworks';
}

export function createBackend(name: ProverBackendName): Groth16Backend {
  if (name !== 'arkworks') throw new Error(`Unknown prover backend: ${name}`);
  return new ArkworksBackend();
}
