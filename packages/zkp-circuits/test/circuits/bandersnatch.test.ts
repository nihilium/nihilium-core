import { expect } from "chai";
import { Harness, rs, vectors, expectWitnessFailure, FIELD_MODULUS, SUBGROUP_ORDER } from "../helpers/circuit";

const neg = (v: string) => ((FIELD_MODULUS - BigInt(v)) % FIELD_MODULUS).toString();

describe("circom Bandersnatch == Rust", function () {
    this.timeout(600000);
    let sub: Harness;
    let mul: Harness;
    let bits: Harness;
    const curve = vectors("curve.json");

    before(async () => {
        sub = await Harness.load("subgroup_harness");
        mul = await Harness.load("scalar_mul_harness");
        bits = await Harness.load("strict_bits_harness");
    });

    it("subgroup check accepts subgroup points, including the identity", async () => {
        for (const v of curve.scalar_mul) {
            const w = await sub.witness({ x: v.point[0], y: v.point[1] });
            expect(sub.r1csCheck(w)).to.equal(true);
        }
        expect(sub.r1csCheck(await sub.witness({ x: "0", y: "1" }))).to.equal(true);
    });

    it("subgroup check rejects P + T, (0, -1), off-curve points and the exceptional point", async () => {
        for (const [x, y] of curve.non_subgroup) await expectWitnessFailure(sub, { x, y });
        await expectWitnessFailure(sub, { x: curve.off_curve[0], y: curve.off_curve[1] });
        await expectWitnessFailure(sub, { x: curve.exceptional_pair.q[0], y: curve.exceptional_pair.q[1] });
    });

    it("a forged quarter witness cannot pass a non-subgroup point (r1cs-check)", async () => {
        // Honest witness for a subgroup point P, then swap P for P + T and keep the witness for Q.
        const p = curve.scalar_mul[4].point;
        const w = await sub.witness({ x: p[0], y: p[1] });
        let t = sub.tamper(w, "x", BigInt(neg(p[0])));
        t = sub.tamper(t, "y", BigInt(neg(p[1])));
        expect(sub.r1csCheck(t)).to.equal(false);
        // A different quarter Q' = Q + G does not quadruple to P.
        const q = [sub.get(w, "c.qx"), sub.get(w, "c.qy")].map(String);
        const q2 = rs.point_add(q[0], q[1], ...curve.generator);
        let t2 = sub.tamper(w, "c.qx", BigInt(q2[0]));
        t2 = sub.tamper(t2, "c.qy", BigInt(q2[1]));
        expect(sub.r1csCheck(t2)).to.equal(false);
    });

    it("fixed-base, variable-base, add and double match Rust", async () => {
        const scalars = ["1", "2", "7", "8", "255", (SUBGROUP_ORDER - 1n).toString(), rs.random_scalar(), rs.random_scalar()];
        for (const k of scalars) {
            const p = rs.base_mul(rs.random_scalar());
            const q = rs.base_mul(rs.random_scalar());
            const w = await mul.witness({ k, px: p[0], py: p[1], qx: q[0], qy: q[1] });
            expect(mul.getArray(w, "fixed", 2).map(String), `k=${k}`).to.deep.equal(rs.base_mul(k));
            expect(mul.getArray(w, "var_", 2).map(String)).to.deep.equal(rs.point_mul(p[0], p[1], k));
            expect(mul.getArray(w, "sum", 2).map(String)).to.deep.equal(rs.point_add(p[0], p[1], q[0], q[1]));
            expect(mul.getArray(w, "dbl", 2).map(String)).to.deep.equal(rs.point_add(p[0], p[1], p[0], p[1]));
            expect(mul.r1csCheck(w)).to.equal(true);
        }
        // P + (-P) = identity, k = 0 gives the identity
        const p = rs.base_mul("12345");
        const np = rs.point_neg(p[0], p[1]);
        const w = await mul.witness({ k: "0", px: p[0], py: p[1], qx: np[0], qy: np[1] });
        expect(mul.getArray(w, "sum", 2).map(String)).to.deep.equal(["0", "1"]);
        expect(mul.getArray(w, "fixed", 2).map(String)).to.deep.equal(["0", "1"]);
        expect(mul.getArray(w, "var_", 2).map(String)).to.deep.equal(["0", "1"]);
    });

    it("scalar multiplication rejects tampered outputs and non-subgroup bases", async () => {
        const p = rs.base_mul("99");
        const q = rs.base_mul("100");
        const w = await mul.witness({ k: "5", px: p[0], py: p[1], qx: q[0], qy: q[1] });
        expect(mul.r1csCheck(mul.tamper(w, "fixed[0]", mul.get(w, "fixed[0]") + 1n))).to.equal(false);
        expect(mul.r1csCheck(mul.tamper(w, "var_[1]", mul.get(w, "var_[1]") + 1n))).to.equal(false);
        await expectWitnessFailure(mul, { k: "5", px: neg(p[0]), py: neg(p[1]), qx: q[0], qy: q[1] });
        // the exceptional addition pair: Q is rejected before the incomplete addition is reached
        const ex = curve.exceptional_pair;
        await expectWitnessFailure(mul, { k: "5", px: ex.p[0], py: ex.p[1], qx: ex.q[0], qy: ex.q[1] });
    });

    it("strict 255-bit decomposition and the s < r comparison", async () => {
        for (const v of ["0", "1", (FIELD_MODULUS - 1n).toString(), rs.random_scalar()]) {
            const w = await bits.witness({ v, s: "5" });
            const recomposed = bits.getArray(w, "bits", 255).reduce((acc, b, i) => acc + (b << BigInt(i)), 0n);
            expect(recomposed.toString()).to.equal(v);
            expect(bits.r1csCheck(w)).to.equal(true);
        }
        const lt = async (s: bigint) => bits.get(await bits.witness({ v: "3", s: s.toString() }), "lt_r");
        expect(await lt(SUBGROUP_ORDER - 1n)).to.equal(1n);
        expect(await lt(SUBGROUP_ORDER)).to.equal(0n);
        expect(await lt(SUBGROUP_ORDER + 1n)).to.equal(0n);
        expect(await lt(0n)).to.equal(1n);
        // Alias attack: decompose v as the integer v + p (fits in 255 bits for small v). Booleanity and
        // recomposition still hold mod p; only the <= p - 1 check stops it.
        const v = 5n;
        const w = await bits.witness({ v: v.toString(), s: "1" });
        let t = w.slice();
        const alias = v + FIELD_MODULUS;
        for (let i = 0; i < 255; i++) t = bits.tamper(t, `bits[${i}]`, (alias >> BigInt(i)) & 1n);
        // Recompute the comparator chain honestly for the aliased bits, so that the only constraint left to catch
        // the alias is `le === 1` (value <= p - 1).
        const pm1 = FIELD_MODULUS - 1n;
        const patchComparator = (wit: bigint[], value: bigint): bigint[] => {
            let out = wit.slice();
            let eqv = 1n;
            let ltv = 0n;
            for (let k = 0; k < 255; k++) {
                const i = 254 - k;
                const e = eqv * ((value >> BigInt(i)) & 1n);
                if (bits.symbols.has(`main.nb.le.e[${i}]`)) out = bits.tamper(out, `nb.le.e[${i}]`, e); // e[254] folds away
                if (((pm1 >> BigInt(i)) & 1n) === 1n) {
                    ltv = ltv + eqv - e;
                    eqv = e;
                } else {
                    eqv = eqv - e;
                }
            }
            return bits.tamper(out, "nb.le.lt", ltv);
        };
        t = patchComparator(t, alias);
        expect(bits.r1csCheck(t)).to.equal(false);
        // Control: the same patching applied to the honest decomposition is accepted, so the rejection above comes
        // from the range check and not from a stale intermediate.
        expect(bits.r1csCheck(patchComparator(w, v))).to.equal(true);
        // And with the alias, every constraint except the final range check holds: lt = 0 and eq = 0 (alias > p - 1).
        expect(bits.get(t, "nb.le.lt")).to.equal(0n);
    });
});
