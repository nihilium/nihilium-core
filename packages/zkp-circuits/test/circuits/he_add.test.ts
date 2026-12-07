import { expect } from "chai";
import { Harness, rs, vectors, expectWitnessFailure, FIELD_MODULUS } from "../helpers/circuit";

const neg = (v: string) => ((FIELD_MODULUS - BigInt(v)) % FIELD_MODULUS).toString();
const flat = (pts: string[][]) => pts.flat();

describe("circom HomomorphicAdd == Rust elgamal", function () {
    this.timeout(1200000);
    let h: Harness;
    const ev = vectors("elgamal.json");

    before(async () => {
        h = await Harness.load("he_add_harness");
    });

    function inputFor(orgCase: any, addCase: any) {
        return {
            input_add: addCase.message,
            publicKey: ev.pk,
            nonceKey_add: addCase.nonces,
            point_org: flat(orgCase.encrypted_messages),
            ephemeralKey_org: flat(orgCase.ephemeral_keys),
        };
    }

    it("equals Enc(input_add) + original, chunk by chunk, and decrypts to the sum", async () => {
        const org = ev.cases[2];
        for (const add of [ev.cases[0], ev.cases[1], ev.cases[2]]) {
            const w = await h.witness(inputFor(org, add));
            const pts = h.getArray(w, "point_he", 16).map(String);
            const eph = h.getArray(w, "ephemeralKey_he", 16).map(String);
            for (let i = 0; i < 8; i++) {
                const ep = add.encrypted_messages[i];
                const op = org.encrypted_messages[i];
                expect([pts[2 * i], pts[2 * i + 1]]).to.deep.equal(rs.point_add(ep[0], ep[1], op[0], op[1]));
                const ee = add.ephemeral_keys[i];
                const oe = org.ephemeral_keys[i];
                expect([eph[2 * i], eph[2 * i + 1]]).to.deep.equal(rs.point_add(ee[0], ee[1], oe[0], oe[1]));
            }
            const solver = new rs.DlogSolver(16, 32);
            const ct = JSON.stringify({
                ephemeral_keys: Array.from({ length: 8 }, (_, i) => [eph[2 * i], eph[2 * i + 1]]),
                encrypted_messages: Array.from({ length: 8 }, (_, i) => [pts[2 * i], pts[2 * i + 1]]),
            });
            expect(solver.decrypt(ev.sk, ct)).to.equal((BigInt(org.message) + BigInt(add.message)).toString());
            solver.free();
            expect(h.r1csCheck(w)).to.equal(true);
        }
    });

    it("rejects input_add >= 2^248, identity or non-subgroup keys, and non-subgroup ciphertext points", async () => {
        const base = inputFor(ev.cases[2], ev.cases[1]);
        await expectWitnessFailure(h, { ...base, input_add: (1n << 248n).toString() });
        await expectWitnessFailure(h, { ...base, publicKey: ["0", "1"] });
        await expectWitnessFailure(h, { ...base, publicKey: [neg(ev.pk[0]), neg(ev.pk[1])] });
        const badOrg = base.point_org.slice();
        badOrg[6] = neg(badOrg[6]);
        badOrg[7] = neg(badOrg[7]);
        await expectWitnessFailure(h, { ...base, point_org: badOrg });
        const badEph = base.ephemeralKey_org.slice();
        badEph[0] = neg(badEph[0]);
        badEph[1] = neg(badEph[1]);
        await expectWitnessFailure(h, { ...base, ephemeralKey_org: badEph });
    });

    it("rejects tampered outputs (r1cs-check)", async () => {
        const w = await h.witness(inputFor(ev.cases[2], ev.cases[1]));
        expect(h.r1csCheck(h.tamper(w, "point_he[3]", h.get(w, "point_he[3]") + 1n))).to.equal(false);
        expect(h.r1csCheck(h.tamper(w, "ephemeralKey_he[10]", h.get(w, "ephemeralKey_he[10]") + 1n))).to.equal(false);
    });
});
