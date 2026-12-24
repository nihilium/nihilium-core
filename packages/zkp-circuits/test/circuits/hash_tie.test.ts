// hash_tie against the Rust reference (crypto-rs `circuit_inputs`): the public signals of an honest witness equal
// the Rust ones exactly and satisfy the R1CS; tampered witnesses fail r1cs-check.
import { expect } from "chai";
import { Harness, rs, FIELD_MODULUS } from "../helpers/circuit";

describe("circom hash_tie == Rust circuit_inputs::hash_tie", function () {
    this.timeout(600000);
    let h: Harness;

    before(async () => {
        h = await Harness.loadBuilt("hash_tie");
    });

    it("tied_hash is the low 248 bits of Sponge(HASH_TIE; pre_image), tied_value passes through", async () => {
        for (const pre of [rs.random_scalar(), "0", (FIELD_MODULUS - 1n).toString()]) {
            const value = rs.random_scalar();
            const w = await h.witness({ pre_image: pre, tied_value_input: value });
            const digest = rs.hash_tie_digest(pre);
            expect(Harness.publicSignals(w, 2)).to.deep.equal([digest, value]);
            expect(BigInt(digest) < 1n << 248n).to.equal(true);
            const full = BigInt(rs.poseidon2_hash("HASH_TIE", [pre]));
            expect(BigInt(digest)).to.equal(full & ((1n << 248n) - 1n));
            expect(h.r1csCheck(w)).to.equal(true);
        }
    });

    it("the truncation is unique: an aliased bit decomposition or a forged digest fails r1cs-check", async () => {
        const w = await h.witness({ pre_image: "12345", tied_value_input: "1" });
        const t = w.slice();
        t[1] = (t[1] + 1n) % FIELD_MODULUS;
        expect(h.r1csCheck(t)).to.equal(false);
        // flipping a high (discarded) bit alone breaks the recomposition into the sponge output
        const highBit = "bits.out[250]";
        if (h.symbols.has(`main.${highBit}`)) {
            expect(h.r1csCheck(h.tamper(w, highBit, 1n - h.get(w, highBit)))).to.equal(false);
        }
    });
});
