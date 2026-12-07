import { expect } from "chai";
import { Harness, rs, vectors, big, FIELD_MODULUS } from "../helpers/circuit";

// Poseidon2 permutation and p2-sponge-v1 in circom must equal nihilium-crypto exactly.
describe("circom Poseidon2 == Rust", function () {
    this.timeout(600000);
    let h: Harness;
    const rand = () => ((BigInt(rs.random_scalar()) * 7919n) % FIELD_MODULUS).toString(); // any field element
    before(async () => {
        h = await Harness.load("poseidon2_harness");
    });

    const shapes: [string, number, string][] = [
        ["in1", 1, "SEVERED_COMMIT"],
        ["in2", 2, "METADATA_COMMIT"],
        ["in3", 3, "USER_PREIMAGE"],
        ["in5", 5, "SCHNORR_CHALLENGE"],
        ["in8", 8, "SEAL_MESSAGE"],
        ["in16", 16, "CT_POINTS"],
    ];

    function input(perm: string[], fill: (n: number) => string[]) {
        const inp: Record<string, unknown> = { perm_in: perm };
        for (const [name, n] of shapes) inp[name] = fill(n);
        return inp;
    }

    it("matches the golden permutation vectors and random sponge inputs", async () => {
        for (const v of vectors("poseidon2.json").permutation_t3) {
            const inp = input(v.input, n => Array.from({ length: n }, rand));
            const w = await h.witness(inp);
            expect(h.getArray(w, "perm_out", 3).map(String)).to.deep.equal(v.output);
            for (const [name, n, dom] of shapes) {
                const expected = rs.poseidon2_hash(dom, (inp[name] as string[]));
                expect(h.get(w, `out${n}`).toString(), `${dom} n=${n}`).to.equal(expected);
            }
            expect(h.r1csCheck(w)).to.equal(true);
        }
    });

    it("matches the golden sponge vectors of the same shapes", async () => {
        const golden = vectors("poseidon2.json").sponge;
        const pick = (dom: number, n: number) => golden.find((g: any) => g.domain === dom && g.inputs.length === n);
        const d = JSON.parse(rs.suite_info()).domains;
        const inp = input(["0", "1", "2"], n => {
            const shape = shapes.find(s => s[1] === n)!;
            return pick(d[shape[2]], n).inputs;
        });
        const w = await h.witness(inp);
        for (const [, n, dom] of shapes) {
            expect(h.get(w, `out${n}`).toString()).to.equal(pick(d[dom], n).output);
        }
        // HorizenLabs KAT through the circuit: permutation of [0, 1, 2]
        const kat = vectors("poseidon2.json"); // golden file carries the suite; the KAT itself is checked in Rust
        expect(kat.meta.suite).to.equal("NIH-BLS12381-BANDERSNATCH-P2T3-v1");
        expect(h.getArray(w, "perm_out", 3).map(String)).to.deep.equal(rs.poseidon2_permute(["0", "1", "2"]));
    });

    it("rejects a tampered S-box output", async () => {
        const w = await h.witness(input(["1", "2", "3"], n => Array.from({ length: n }, rand)));
        const tampered = h.tamper(w, "perm_out[0]", h.get(w, "perm_out[0]") + 1n);
        expect(h.r1csCheck(tampered)).to.equal(false);
        expect(big(rs.poseidon2_permute(["1", "2", "3"]))).to.deep.equal(h.getArray(w, "perm_out", 3));
    });
});
