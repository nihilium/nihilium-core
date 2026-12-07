/**
 * DLEQ attribution of partial decryptions (Chaum-Pedersen over Bandersnatch), implemented in crypto-rs `dleq`.
 *
 * A processor holding sk publishes D = sk·ek for an ElGamal ephemeral key ek, with a proof that
 * dlog_G(pk) == dlog_ek(D). The partial is then attributable to the registered pk, which makes a partial that
 * surfaces outside a valid unsealing flow slashable (whitepaper §7.2, §8.2). Attribution composes linearly: a partial
 * made with Σ_{i∈T} sk_i attributes to Σ_{i∈T} pk_i, so a colluder that strips several layers is attributable to the
 * sum of their keys.
 */
import * as rs from '@nihilium/crypto-rs';
import type { Point } from './tools';

/** A partial decryption D = sk·ek with its DLEQ proof (D as 64-byte hex, c and z decimal). */
export interface SerializedPartial {
    D: string;
    c: string;
    z: string;
}

const dec = (v: bigint) => v.toString();

export function provePartialDecryption(sk: bigint, ek: Point): SerializedPartial {
    return JSON.parse(rs.dleq_prove_partial(dec(sk), dec(ek[0]), dec(ek[1])));
}

/** True iff `partial` is pk's partial decryption of ek. False for any malformed input. */
export function attributePartialDecryption(pk: Point, ek: Point, partial: SerializedPartial): boolean {
    return rs.dleq_attribute(dec(pk[0]), dec(pk[1]), dec(ek[0]), dec(ek[1]), JSON.stringify(partial));
}

/**
 * Find the subset (of at least `minSize` keys) of `candidates` whose summed key the combined partial attributes to.
 * Returns the candidate indices, or null. Exponential in the candidate count, which is capped by `maxCandidates`.
 */
export function attributeCombinedPartial(
    candidates: Point[],
    ek: Point,
    partial: SerializedPartial,
    minSize = 1,
    maxCandidates = 16,
): number[] | null {
    const cands = JSON.stringify(candidates.map(p => [dec(p[0]), dec(p[1])]));
    return JSON.parse(rs.dleq_attribute_combined(cands, dec(ek[0]), dec(ek[1]), JSON.stringify(partial), minSize, maxCandidates));
}
