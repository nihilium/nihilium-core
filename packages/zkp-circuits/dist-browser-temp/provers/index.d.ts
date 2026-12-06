import type { ProverBackendName } from '../types/circuit_wrapper';
import type { Groth16Backend } from './types';
export type { Groth16Backend, SnarkjsProof, BackendArtifacts } from './types';
export { ArkworksBackend, canUseArkThreads } from './ark-backend';
export type { ArkThreading } from './ark-backend';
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
export declare function setDefaultProverBackend(name: ProverBackendName): void;
export declare function getDefaultProverBackend(): ProverBackendName;
export declare function createBackend(name: ProverBackendName): Groth16Backend;
