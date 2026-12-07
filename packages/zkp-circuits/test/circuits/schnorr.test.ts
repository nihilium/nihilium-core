import { expect } from "chai";
import { Harness, rs, vectors, expectWitnessFailure, FIELD_MODULUS, SUBGROUP_ORDER } from "../helpers/circuit";

const neg = (v: string) => ((FIELD_MODULUS - BigInt(v)) % FIELD_MODULUS).toString();

describe("circom SchnorrVerify == Rust schnorr", function () {
    this.timeout(600000);
    let h: Harness;
    const cases = vectors("schnorr.json").cases;
    const input = (v: any, over: Record<string, string> = {}) => ({
        Ax: v.pk[0], Ay: v.pk[1], S: v.s, R8x: v.R[0], R8y: v.R[1], M: v.m, ...over,
    });

    before(async () => {
        h = await Harness.load("schnorr_harness");
    });

    it("accepts Rust signatures (golden vectors and fresh ones)", async () => {
        for (const v of cases) {
            const w = await h.witness(input(v));
            expect(h.r1csCheck(w)).to.equal(true);
            // --O2 folds the sponge output into the bit decomposition: recompose the challenge from cA's bits
            const c = h.getArray(w, "cA.in", 255).reduce((acc, b, i) => acc + (b << BigInt(i)), 0n);
            expect(c.toString()).to.equal(v.c);
        }
        const kp = JSON.parse(rs.generate_keypair());
        const m = rs.random_scalar();
        const sig = JSON.parse(rs.schnorr_sign(kp.sk, m));
        const w = await h.witness({ Ax: kp.pk[0], Ay: kp.pk[1], S: sig.s, R8x: sig.R[0], R8y: sig.R[1], M: m });
        expect(h.r1csCheck(w)).to.equal(true);
    });

    it("rejects wrong message, wrong key, s + 1, s + r, and R or A outside the subgroup", async () => {
        const v = cases[0];
        await expectWitnessFailure(h, input(v, { M: (BigInt(v.m) + 1n).toString() }));
        const other = cases[1];
        await expectWitnessFailure(h, input(v, { Ax: other.pk[0], Ay: other.pk[1] }));
        await expectWitnessFailure(h, input(v, { S: (BigInt(v.s) + 1n).toString() }));
        // s + r is the same scalar mod r; the explicit range check rejects it
        await expectWitnessFailure(h, input(v, { S: (BigInt(v.s) + SUBGROUP_ORDER).toString() }));
        await expectWitnessFailure(h, input(v, { R8x: neg(v.R[0]), R8y: neg(v.R[1]) }));
        await expectWitnessFailure(h, input(v, { Ax: neg(v.pk[0]), Ay: neg(v.pk[1]) }));
        await expectWitnessFailure(h, input(v, { Ax: "0", Ay: "1" }));
    });

    it("rejects tampered intermediate signals (r1cs-check)", async () => {
        const v = cases[2];
        const w = await h.witness(input(v));
        // flip one bit of the challenge decomposition
        const bit = h.get(w, "cA.in[17]");
        expect(h.r1csCheck(h.tamper(w, "cA.in[17]", 1n - bit))).to.equal(false);
        // change an intermediate of c·A
        expect(h.r1csCheck(h.tamper(w, "cA.add[17].xout", h.get(w, "cA.add[17].xout") + 1n))).to.equal(false);
        // change a signature-scalar bit
        const sbit = h.get(w, "sBits.out[3]");
        expect(h.r1csCheck(h.tamper(w, "sBits.out[3]", 1n - sbit))).to.equal(false);
    });
});
