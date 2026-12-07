// The generated Solidity Poseidon2 (permutation + p2-sponge-v1) equals nihilium-crypto, and the Poseidon2Verifier
// unseal condition accepts exactly the right preimages.
import { expect } from "chai";
import { ethers } from "hardhat";
import { rs, suite as info, FIELD_MODULUS as P, vectors as loadVectors, toBytes32 as b32 } from "./helpers/rust";

const vectors = loadVectors("poseidon2.json");

describe("Solidity Poseidon2 == Rust", function () {
    this.timeout(300000);
    let harness: any;
    let verifier: any;

    before(async () => {
        harness = await (await ethers.getContractFactory("Poseidon2Harness")).deploy();
        verifier = await (await ethers.getContractFactory("Poseidon2Verifier")).deploy();
    });

    it("permutation matches the golden vectors (and the HorizenLabs KAT input)", async () => {
        for (const v of vectors.permutation_t3) {
            const out = await harness.permute(...v.input);
            expect(out.map(String)).to.deep.equal(v.output);
        }
        expect((await harness.permute(0, 1, 2)).map(String)).to.deep.equal(rs.poseidon2_permute(["0", "1", "2"]));
    });

    it("sponge matches every golden vector and reports gas", async () => {
        for (const v of vectors.sponge) {
            expect((await harness.hash(v.domain, v.inputs)).toString(), `domain ${v.domain} n=${v.inputs.length}`).to.equal(v.output);
        }
        const [, gas1] = await harness.hashGas(info.domains.USER_PREIMAGE, ["5"]);
        const [, gas16] = await harness.hashGas(info.domains.CT_POINTS, vectors.sponge.find((v: any) => v.inputs.length === 16).inputs);
        console.log(`      Poseidon2 sponge gas: n=1 ${gas1}, n=16 ${gas16}`);
    });

    it("sponge rejects non-canonical inputs and empty input", async () => {
        await expect(harness.hash(1, [P])).to.be.reverted;
        await expect(harness.hash(1, [])).to.be.reverted;
    });

    it("Poseidon2Verifier: 1, 2 and 3 inputs, wrong hash, malformed calls", async () => {
        const a = 11n, b = 22n, c = 33n;
        const h1 = rs.poseidon2_hash("USER_PREIMAGE", [a.toString()]);
        const h2 = rs.poseidon2_hash("USER_PREIMAGE", [a.toString(), b.toString()]);
        const h3 = rs.poseidon2_hash("USER_PREIMAGE", [a.toString(), b.toString(), c.toString()]);
        expect(await verifier.verify("0x", [b32(a), b32(0), b32(0), b32(h1)])).to.equal(true);
        expect(await verifier.verify("0x", [b32(a), b32(b), b32(0), b32(h2)])).to.equal(true);
        expect(await verifier.verify("0x", [b32(a), b32(b), b32(c), b32(h3)])).to.equal(true);
        expect(await verifier.verify("0x", [b32(a), b32(b), b32(0), b32(h1)])).to.equal(false);
        expect(await verifier.verify("0x", [b32(a), b32(0), b32(c), b32(h3)])).to.equal(false);
        expect(await verifier.verify("0x", [b32(a + P), b32(0), b32(0), b32(h1)])).to.equal(false);
        expect(await verifier.verify("0x01", [b32(a), b32(0), b32(0), b32(h1)])).to.equal(false);
        expect(await verifier.verify("0x", [b32(a), b32(0), b32(h1)])).to.equal(false);
    });
});
