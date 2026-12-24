/**
 * Registry key helpers.
 *
 * A processor's key service signs packages with a hybrid key (ECDSA P-521 + ML-DSA-87). The
 * registry stores the key's id and publishes the key in an event. No contract checks a hybrid
 * signature: clients do, against a key whose id they read from the registry.
 */

import { getBytes, keccak256 } from "ethers";

/** Encoded hybrid verifying key: P-521 point (133 bytes) then ML-DSA-87 key (2592 bytes). */
export const HYBRID_KEY_LENGTH = 2725;

/** keccak256 of the encoded hybrid verifying key: the key id the ProcessorRegistry stores. */
export function hybridKeyId(hybridVerifyingKey: string): string {
  if (getBytes(hybridVerifyingKey).length !== HYBRID_KEY_LENGTH) {
    throw new Error(`A hybrid verifying key is ${HYBRID_KEY_LENGTH} bytes`);
  }
  return keccak256(hybridVerifyingKey);
}
