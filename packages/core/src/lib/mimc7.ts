import { keccak_256 } from "@noble/hashes/sha3";
import { utf8ToBytes } from "@noble/hashes/utils";

/**
 * MiMC7 over the BN254 scalar field — the hash the MiMC Merkle trees and the on-chain
 * `IMimc7Hasher` contracts use.
 *
 * This replaces `circomlibjs`'s `buildMimc7()`, which is GPL-3.0 and reached the published browser
 * bundle through `lib/utils.ts`. It is written against the published MiMC7 construction (Liu,
 * Jiang, He, Liu, Vijayakumar — "MiMC: Efficient Encryption and Cryptographic Hashing with
 * Multiplicative Complexity", Asiacrypt 2020) in the iden3 parameterisation, and is verified
 * element-for-element against circomlibjs in `test/mimc7.test.ts`, together with the historical
 * `ZERO` constant committed in `lib/utils.ts` that existing trees are rooted in.
 *
 * 91 rounds, all arithmetic mod p:
 *
 *     t_0 = x_in + k
 *     t_i = t_{i-1}^7 + k + c_i          (i = 1..90)
 *     out = t_90 + k
 *
 * The round constants are the keccak chain seeded with the ASCII string "mimc", reduced into the
 * field, with `c_0 = 0`. The right-hand input doubles as the key and is added once more at the end,
 * so hashing a single value means passing `0n` on the right.
 */

/** BN254 scalar field modulus (a.k.a. `r`, a.k.a. the "snark field size"). */
export const FR_ORDER = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

const N_ROUNDS = 91;

function modFr(value: bigint): bigint {
    const reduced = value % FR_ORDER;
    return reduced < 0n ? reduced + FR_ORDER : reduced;
}

const ROUND_CONSTANTS: readonly bigint[] = (() => {
    const constants: bigint[] = new Array<bigint>(N_ROUNDS);
    constants[0] = 0n;
    let digest = keccak_256(utf8ToBytes("mimc"));
    for (let i = 1; i < N_ROUNDS; i++) {
        digest = keccak_256(digest);
        let value = 0n;
        for (let b = 0; b < digest.length; b++) value = (value << 8n) | BigInt(digest[b]);
        constants[i] = value % FR_ORDER;
    }
    return constants;
})();

export function mimc7Hash(left: bigint, right: bigint): bigint {
    const xIn = modFr(left);
    const k = modFr(right);
    let r = 0n;
    for (let i = 0; i < N_ROUNDS; i++) {
        const t = modFr(i === 0 ? xIn + k : r + k + ROUND_CONSTANTS[i]);
        const t2 = (t * t) % FR_ORDER;
        const t4 = (t2 * t2) % FR_ORDER;
        r = (t4 * t2 * t) % FR_ORDER;
    }
    return modFr(r + k);
}
