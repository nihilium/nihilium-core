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

/** The ten public inputs of the opening step of a vector package, for the vector's reply key. */
function inputs(p: any): string[] {
    return [...p.opening_inputs];
}

const tag = (label: string) => ethers.keccak256(ethers.toUtf8Bytes(label));
const to248 = (hash: string) => ethers.toBeHex(BigInt(hash) >> 8n, 32);
/** Inputs 8 and 9 as the contract derives them from inputs 0, 2 and 7. */
function bound(signals: string[]): string[] {
    const out = [...signals];
    out[8] = to248(ethers.keccak256(ethers.concat([tag("NIHILIUM-v0.6/bound-rv"), out[0], out[7]])));
    out[9] = to248(ethers.keccak256(ethers.concat([tag("NIHILIUM-v0.6/bound-meta"), out[2], out[7]])));
    return out;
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

    it("carries the first seven inputs of the package and three that name the requester", async () => {
        for (const p of vectors.processors) {
            assert.lengthOf(p.opening_inputs, 10);
            assert.deepEqual(p.opening_inputs.slice(0, 7),
                [p.reveal_value, p.unseal_root, p.metadata_root_hash, p.c_rv, p.c_root, p.c_meta, p.nonce]);
            // the requester key hash is Keccak(tag, reply key) cut to 248 bits, as the crate computes it
            assert.equal(p.opening_inputs[7], p.requester_key_hash);
            assert.equal(p.requester_key_hash, to248(ethers.keccak256(ethers.concat([tag("NIHILIUM-v0.6/requester"), p.reply_key]))));
            // the bound values are what this file derives from the labels, and below 2^248
            assert.deepEqual(bound(p.opening_inputs), p.opening_inputs);
            for (const i of [7, 8, 9]) assert.equal(ethers.getBytes(p.opening_inputs[i])[0], 0, `input ${i}`);
        }
    });

    it("accepts the same opening for another requester, with that requester's bound values only", async () => {
        const [a, b] = vectors.processors;
        // the reserved value for a release in the clear
        assert.equal(await verifier.REQUESTER_PUBLIC(), vectors.requester_public);
        assert.equal(vectors.requester_public, to248(tag("NIHILIUM-v0.6/requester/public")));
        assert.equal(a.opening_inputs_public[7], vectors.requester_public);
        assert.isTrue(await verifier.verify(opening(a), a.opening_inputs_public));
        // The step is a pure function of the openings: for any key hash below 2^248 there is a valid
        // set of inputs. Nothing here ties the step to one requester; later steps do, by taking
        // inputs 7 to 9 as their own.
        const other = bound([...inputs(a).slice(0, 7), b.requester_key_hash, ethers.ZeroHash, ethers.ZeroHash]);
        assert.isTrue(await verifier.verify(opening(a), other));
        assert.notEqual(other[8], a.opening_inputs[8]);
        assert.notEqual(other[9], a.opening_inputs[9]);
        // one requester's key hash with another requester's bound values
        for (const i of [8, 9]) {
            const mixed = [...other];
            mixed[i] = a.opening_inputs[i];
            assert.isFalse(await verifier.verify(opening(a), mixed), `input ${i}`);
        }
    });

    it("rejects a requester key hash of 2^248 or more", async () => {
        const p = vectors.processors[0];
        const wide = [...inputs(p)];
        wide[7] = ethers.toBeHex(BigInt(wide[7]) | (1n << 248n), 32);
        // consistent bound values, so the width is the only thing wrong
        assert.isFalse(await verifier.verify(opening(p), bound(wide)));
        wide[7] = ethers.toBeHex((1n << 256n) - 1n, 32);
        assert.isFalse(await verifier.verify(opening(p), bound(wide)));
    });

    it("rejects a change to any public input", async () => {
        const p = vectors.processors[0];
        for (let i = 0; i < 10; i++) {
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
        // the seven inputs of the opening step before it carried the requester
        assert.isFalse(await verifier.verify(opening(p), inputs(p).slice(0, 7)));
        assert.isFalse(await verifier.verify(opening(p), [...inputs(p), ethers.ZeroHash]));
    });
});
