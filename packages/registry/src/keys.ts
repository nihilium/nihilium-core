/**
 * Registry key helpers: the on-chain key id and the proof of possession that `addKey` checks.
 *
 * Keys are Bandersnatch points in the prime-order subgroup. The proof of possession is built in Rust
 * (crypto-rs `pok`, through `cryptoTools.proveKeyPossession`) and verified on-chain by `Bandersnatch.sol`:
 * a Schnorr proof bound to the chain, the registry, the sender and the key type, plus Q with 4·Q == key.
 * No secret goes on-chain.
 */

import { keccak256, solidityPacked } from "ethers";
import { cryptoTools } from "@nihilium/zkp-circuits";

export type KeyPossessionProof = cryptoTools.KeyPossessionProof;

export const FIELD_MODULUS: bigint = cryptoTools.FIELD_MODULUS;
export const SUBGROUP_ORDER: bigint = cryptoTools.SUBGROUP_ORDER;
export const REGISTRY_KEY_TYPE = cryptoTools.REGISTRY_KEY_TYPE;

/** keccak256(abi.encodePacked(x, y)): the key id the registry contracts store. */
export function keyId(keyX: bigint, keyY: bigint): string {
  return keccak256(solidityPacked(["uint256", "uint256"], [keyX, keyY]));
}

/** Whether (x, y) is a valid registry key: on the curve, in the prime-order subgroup, not the identity. */
export function isValidKey(keyX: bigint, keyY: bigint): boolean {
  return !(keyX === 0n && keyY === 1n) && cryptoTools.isValidPoint([keyX, keyY]);
}

/**
 * Prove possession of the secret scalar `sk` for an `addKey` call made by `sender` on `registry`.
 * keyType: 0 = HE, 1 = Signing (the DatastreamRegistry only takes Signing keys).
 */
export function proveKeyPossession(
  sk: bigint,
  ctx: { chainId: bigint | number; registry: string; sender: string; keyType: number }
): KeyPossessionProof {
  return cryptoTools.proveKeyPossession(sk, ctx);
}
