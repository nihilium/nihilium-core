import { WrappedCircomCircuit, PROOF_BYTES, UNPINNED } from './circom-wrapper';
import type { IPFSConfig, GeneratedProof } from './circom-wrapper';
import { setDefaultProverBackend, getDefaultProverBackend } from './provers';
import type { ProverBackendName } from './types/circuit_wrapper';
import hashTieIPFS from './ipfsrefs/hash_tie.json';
import * as cryptoTools from './utils/tools';
import { hashTools } from './utils/tools';

const IPFS_GATEWAY = 'https://amethyst-hollow-lungfish-86.mypinata.cloud';

/**
 * Circuits come from the pinned IPFS set, unless `NIHILIUM_CIRCUITS_DIR` (Node) points at a local
 * `circom-circuits/build` directory from `scripts/build_circuit.sh`; tests and local development use that.
 */
function circuit(refs: { circuitName: string; files: IPFSConfig['files'] }): WrappedCircomCircuit {
  const localDir = typeof process !== 'undefined' && process.env ? process.env.NIHILIUM_CIRCUITS_DIR : undefined;
  if (localDir && typeof window === 'undefined') {
    const path = require('path');
    return WrappedCircomCircuit.fromLocalDir(path.join(localDir, refs.circuitName), refs.circuitName);
  }
  return WrappedCircomCircuit.fromIPFS({ gateway: IPFS_GATEWAY, circuitName: refs.circuitName, files: refs.files });
}

export const circomHashTie = circuit(hashTieIPFS);

export {
  cryptoTools,
  hashTools,
  WrappedCircomCircuit,
  IPFSConfig,
  GeneratedProof,
  PROOF_BYTES,
  UNPINNED,
  // Groth16 prover selection (arkworks is the only backend)
  setDefaultProverBackend,
  getDefaultProverBackend,
  ProverBackendName,
};
