import { assert } from "chai";
import hre from "hardhat";
import { readFileSync } from "fs";
import * as path from "path";

// Node loads a TypeScript file with only erasable syntax as an ES module, where hardhat has no
// named exports and __dirname does not exist. This form works in both module systems.
const { ethers } = hre;

/**
 * OpeningVerifier against the vectors that the Rust crate `nihilium-seal` pins
 * (apps/tee-verifier/crates/seal-crypto/tests/vectors/protocol.json). The crate, its wasm build and
 * this contract must agree on every commitment, so the contract is tested on the crate's values and
 * not on values derived here.
 */
const vectors = JSON.parse(readFileSync(
    path.resolve(process.cwd(), "../../apps/tee-verifier/crates/seal-crypto/tests/vectors/protocol.json"), "utf8"));

function opening(p: any): string {
    return ethers.concat([p.rv_pre, p.unseal_root, p.metadata_root]);
}

function inputs(p: any): string[] {
    return [p.reveal_value, p.unseal_root, p.metadata_root_hash, p.c_rv, p.c_root, p.c_meta, p.nonce];
}

function flip(hex: string, byte: number): string {
    const b = ethers.getBytes(hex);
    b[byte] ^= 0x01;
    return ethers.hexlify(b);
}

describe("OpeningVerifier", () => {
    let verifier: any;

    before(async () => {
        verifier = await (await ethers.getContractFactory("OpeningVerifier")).deploy();
        await verifier.waitForDeployment();
    });

    it("accepts the openings of every vector package", async () => {
        assert.isAbove(vectors.processors.length, 0);
        for (const p of vectors.processors) {
            assert.isTrue(await verifier.verify(opening(p), inputs(p)));
        }
    });

    it("outputs a reveal value and a metadata hash below 2^248", async () => {
        for (const p of vectors.processors) {
            assert.equal(ethers.getBytes(p.reveal_value)[0], 0);
            assert.equal(ethers.getBytes(p.metadata_root_hash)[0], 0);
        }
    });

    it("rejects a change to any public input", async () => {
        const p = vectors.processors[0];
        for (let i = 0; i < 7; i++) {
            const changed = inputs(p);
            changed[i] = flip(changed[i], 31);
            assert.isFalse(await verifier.verify(opening(p), changed), `public input ${i}`);
        }
    });

    it("rejects a change to any part of the opening", async () => {
        const p = vectors.processors[0];
        for (const byte of [0, 31, 32, 63, 64, 95]) {
            assert.isFalse(await verifier.verify(flip(opening(p), byte), inputs(p)), `opening byte ${byte}`);
        }
    });

    it("rejects another package's opening", async () => {
        const [a, b] = vectors.processors;
        assert.isFalse(await verifier.verify(opening(a), inputs(b)));
        assert.isFalse(await verifier.verify(opening(b), inputs(a)));
    });

    it("rejects malformed lengths without reverting", async () => {
        const p = vectors.processors[0];
        assert.isFalse(await verifier.verify(opening(p) + "00", inputs(p)));
        assert.isFalse(await verifier.verify(ethers.dataSlice(opening(p), 0, 95), inputs(p)));
        assert.isFalse(await verifier.verify(opening(p), inputs(p).slice(0, 6)));
        assert.isFalse(await verifier.verify(opening(p), [...inputs(p), ethers.ZeroHash]));
    });
});
