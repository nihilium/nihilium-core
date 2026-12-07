/**
 * Public type surface — the single flat namespace for all Nihilium domain types.
 *
 * Re-exports every protocol / proof / module / collection declaration so consumers can
 * reach them as `types.X`. These modules mix type aliases with the classes, enums and
 * functions they describe (e.g. BasicAddressMap, UnsealConditionCollection, the enums), so
 * this barrel carries values too — it is emitted as real JS, not types-only.
 */
export * from './protocol/common';
export * from '../lib/unseal_conditions/proofs/types';
export * from '../lib/unseal_conditions/modules/types';
export * from '../lib/unseal_conditions/collections/types';
export * from '../lib/unseal_conditions/collections/UnsealConditionCollection';
export * from '../lib/unseal_conditions/collections/UnsealConditionTemplate';

// Data-stream contracts are pure interfaces.
export type {
  IDataStream,
  IDualDataStream,
  ProofResult,
  LatestGlobalLeafProofResult,
  DualProofResult,
  DualLatestGlobalLeafProofResult,
} from '../lib/data_stream/types';

// Crypto primitive types (Bandersnatch points, keys, ciphertexts). Type-only: the runtime values
// (FIELD_MODULUS, GENERATOR, …) live on `cryptoTools`.
import type { cryptoTools } from '@nihilium/zkp-circuits';
export type Point = cryptoTools.Point;
export type PrivKey = cryptoTools.PrivKey;
export type PubKey = cryptoTools.PubKey;
export type Keypair = cryptoTools.Keypair;
export type Ciphertext = cryptoTools.Ciphertext;
export type SchnorrSignature = cryptoTools.SchnorrSignature;
