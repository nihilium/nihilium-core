/**
 * Privacy Library
 * 
 * A TypeScript library for privacy-preserving computations using Circom
 */

// Export the main components
export * from './common_index';

import { Processor } from './lib/processor/processor';
import { LocalKeyBackend, EnclaveKeyBackend, EnclaveError, enclaveSteps } from './lib/processor/key_backend';

import * as DataStream from './lib/data_stream/EVMDataStreamDualMerkleNonZK';
import * as Persistence from './lib/persistence/DataStreamFilePersistence';

export type { ProcessorConfig } from './lib/processor/processor';
export type { KeyBackend } from './lib/processor/key_backend';

export {
  Processor,
  LocalKeyBackend,
  EnclaveKeyBackend,
  EnclaveError,
  enclaveSteps,
  DataStream,
  Persistence,
 }
