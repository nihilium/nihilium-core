import type { ProverBackendName } from '../types/circuit_wrapper';
import type { Groth16Backend } from './types';
import { ArkworksBackend } from './ark-backend';

export type { Groth16Backend, SnarkjsProof, BackendArtifacts } from './types';
export { ArkworksBackend, canUseArkThreads } from './ark-backend';
export type { ArkThreading } from './ark-backend';

// Kept on globalThis, not in module scope: the browser client-sdk ends up with two copies of this
// package (its own import plus the one inlined into @nihilium/core's bundle), and the setting must
// reach the circuits core actually proves with.
const GLOBAL_KEY = '__nihiliumProverBackend';

/**
 * There is a single Groth16 prover: arkworks.
 *
 * The snarkjs backend was removed rather than kept as an alternative — snarkjs is GPL-3.0 and this
 * package is inlined into the published browser bundle, so shipping it meant conveying GPL code
 * inside an Apache-2.0 artifact. Witness calculation and proof verification moved to the in-repo
 * replacements (`src/witness/calculator.ts`, `src/groth16/verify.ts`), which are byte-compatible
 * with what snarkjs produced; snarkjs itself stays a dev-only oracle for differential tests.
 *
 * These two functions survive so existing call sites keep compiling; the setter exists for symmetry
 * and to reject a backend that no longer exists at runtime rather than silently ignoring it.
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
