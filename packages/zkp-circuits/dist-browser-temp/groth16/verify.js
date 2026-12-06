/**
 * Groth16 verification over BN254.
 *
 * Replaces `snarkjs.groth16.verify`. It reads the `groth16_vkey.json` that the (build-time) snarkjs
 * toolchain already emits and accepts the proof in the `{pi_a, pi_b, pi_c}` shape the rest of the
 * codebase uses, so no circuit artifact, zkey or deployed verifier has to change.
 *
 * The check is the standard Groth16 identity (Groth, Eurocrypt 2016):
 *
 *     e(A, B) == e(alpha, beta) * e(sum, gamma) * e(C, delta)
 *
 * folded into a single pairing product that must equal one:
 *
 *     e(A, B) * e(-alpha, beta) * e(-sum, gamma) * e(-C, delta) == 1
 *
 * `sum` is the public-input commitment
 *
 *     IC[0] + Σ publicSignals[i] · IC[i+1]
 *
 * where IC[0] is the term for x₀ = 1 and is always included. circom's witness index 0 holds that
 * constant 1 but is *not* part of `publicSignals`, which is why IC has nPublic + 1 entries.
 *
 * Coordinate conventions (verified against the deployed verifiers by test, not assumed):
 *   - G1 points are `[x, y, z]` decimal strings, z normally "1".
 *   - G2 points are `[[x.c0, x.c1], [y.c0, y.c1], [z.c0, z.c1]]`, with the Fq2 element
 *     c0 + c1·u and u² = -1 — the same order snarkjs writes and the same order the arkworks prover
 *     reads out of the zkey (see groth16-ark/src/lib.rs and src/zkey.rs).
 *
 * Points are checked to lie on the curve and in the r-order subgroup, matching the on-chain
 * `requireValidG1` / `requireValidG2` guards; without the subgroup check a malleated proof could be
 * accepted by the pairing equation alone.
 */
import { bn254 } from "@noble/curves/bn254";
const { Fr, Fp, Fp2, Fp12 } = bn254.fields;
const G1Point = bn254.G1.ProjectivePoint;
const G2Point = bn254.G2.ProjectivePoint;
function toScalar(value) {
    if (typeof value === "bigint")
        return value;
    if (typeof value === "number")
        return BigInt(value);
    const text = String(value).trim();
    if (!/^(0x)?[0-9a-fA-F]+$/.test(text))
        throw new Error(`Not a number: ${JSON.stringify(value)}`);
    return BigInt(text);
}
function isZeroJson(z) {
    return z.every((part) => toScalar(part) === 0n);
}
function g1FromJson(point) {
    if (!Array.isArray(point) || point.length !== 3)
        throw new Error("G1 point must be [x, y, z]");
    if (isZeroJson(point))
        return G1Point.ZERO;
    const x = Fp.create(toScalar(point[0]));
    const y = Fp.create(toScalar(point[1]));
    const z = toScalar(point[2]);
    if (z === 1n)
        return G1Point.fromAffine({ x, y });
    // General projective: affine x = X/Z², y = Y/Z³.
    const zi = Fp.inv(z);
    const zi2 = Fp.sqr(zi);
    return G1Point.fromAffine({ x: Fp.mul(x, zi2), y: Fp.mul(y, Fp.mul(zi2, zi)) });
}
function g2FromJson(point) {
    if (!Array.isArray(point) || point.length !== 3)
        throw new Error("G2 point must be [[x0,x1],[y0,y1],[z0,z1]]");
    if (isZeroJson(point[0]) && isZeroJson(point[1]) && isZeroJson(point[2]))
        return G2Point.ZERO;
    const x = Fp2.create({ c0: toScalar(point[0][0]), c1: toScalar(point[0][1]) });
    const y = Fp2.create({ c0: toScalar(point[1][0]), c1: toScalar(point[1][1]) });
    const z = Fp2.create({ c0: toScalar(point[2][0]), c1: toScalar(point[2][1]) });
    if (Fp2.eql(z, Fp2.ONE))
        return G2Point.fromAffine({ x, y });
    const zi = Fp2.inv(z);
    const zi2 = Fp2.sqr(zi);
    return G2Point.fromAffine({ x: Fp2.mul(x, zi2), y: Fp2.mul(y, Fp2.mul(zi2, zi)) });
}
// noble's points expose `is0()` at runtime but leave it out of the declared Group / ProjPointType
// interfaces, so the check runs against this structural view of them.
const asCheckable = (point) => point;
function inPrimeOrderSubgroup(p) {
    if (p.is0())
        return true;
    return p.multiply(Fr.ORDER - 1n).equals(p.negate());
}
/** Σ IC[i]·xᵢ with x₀ = 1, i.e. IC[0] + Σ publicSignals[i-1]·IC[i]. */
function publicInputCommitment(ic, publicSignals) {
    let sum = g1FromJson(ic[0]);
    for (let i = 0; i < publicSignals.length; i++) {
        const scalar = toScalar(publicSignals[i]) % Fr.ORDER;
        sum = sum.add(g1FromJson(ic[i + 1]).multiply(scalar));
    }
    return sum;
}
/**
 * Verify a Groth16 proof against a snarkjs-format vkey.
 *
 * Returns false for any structurally invalid or non-matching proof rather than throwing, so callers
 * can treat it exactly like `snarkjs.groth16.verify`. Throws only when the *key* is unusable
 * (wrong protocol/curve, IC length inconsistent with nPublic), which is a configuration error.
 */
export function verifyGroth16(vkey, publicSignals, proof) {
    if (!vkey || typeof vkey !== "object")
        throw new Error("verifyGroth16: no verification key");
    if (vkey.protocol && vkey.protocol !== "groth16")
        throw new Error(`Unsupported protocol: ${vkey.protocol}`);
    if (vkey.curve && vkey.curve !== "bn128" && vkey.curve !== "bn254") {
        throw new Error(`Unsupported curve: ${vkey.curve}`);
    }
    const ic = vkey.IC || vkey.vk_ic;
    if (!Array.isArray(ic))
        throw new Error("verifyGroth16: vkey has no IC array");
    const signals = publicSignals || [];
    if (typeof vkey.nPublic === "number" && signals.length !== vkey.nPublic) {
        throw new Error(`verifyGroth16: expected ${vkey.nPublic} public signals, got ${signals.length}`);
    }
    if (ic.length !== signals.length + 1) {
        throw new Error(`verifyGroth16: IC has ${ic.length} entries but there are ${signals.length} public signals`);
    }
    if (!proof || !proof.pi_a || !proof.pi_b || !proof.pi_c)
        return false;
    let a;
    let b;
    let c;
    let alpha;
    let beta;
    let gamma;
    let delta;
    try {
        a = g1FromJson(proof.pi_a);
        b = g2FromJson(proof.pi_b);
        c = g1FromJson(proof.pi_c);
        alpha = g1FromJson(vkey.vk_alpha_1);
        beta = g2FromJson(vkey.vk_beta_2);
        gamma = g2FromJson(vkey.vk_gamma_2);
        delta = g2FromJson(vkey.vk_delta_2);
        // Coordinates in range is not enough: the point must satisfy the curve equation.
        for (const p of [a, c, alpha])
            p.assertValidity();
        for (const p of [b, beta, gamma, delta])
            p.assertValidity();
    }
    catch {
        // Malformed points, coordinates out of range, non-invertible Z: not a valid proof.
        return false;
    }
    if (![a, c, alpha].every(p => inPrimeOrderSubgroup(asCheckable(p))))
        return false;
    if (![b, beta, gamma, delta].every(p => inPrimeOrderSubgroup(asCheckable(p))))
        return false;
    const inputs = publicInputCommitment(ic, signals);
    try {
        // e(A,B) · e(-α,β) · e(-inputs,γ) · e(-C,δ) == 1, in one final exponentiation.
        const product = bn254.pairingBatch([
            { g1: a, g2: b },
            { g1: alpha.negate(), g2: beta },
            { g1: inputs.negate(), g2: gamma },
            { g1: c.negate(), g2: delta },
        ]);
        return Fp12.eql(product, Fp12.ONE);
    }
    catch {
        // noble refuses to pair with the identity; such a proof cannot satisfy the equation either.
        return false;
    }
}
