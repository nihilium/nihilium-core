// Node smoke test for the wasm build. It loads both entry points (pkg-node, and the synchronous inline web build)
// and checks results against the golden vectors in params/vectors.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const vec = name => JSON.parse(readFileSync(path.join(here, "../../../params/vectors", name), "utf8"));
const require = createRequire(import.meta.url);
const node = require("../pkg-node/nihilium_crypto.cjs");
const web = await import("../pkg-web/inline.js");

for (const [label, c] of [["pkg-node", node], ["inline web", web]]) {
    const info = JSON.parse(c.suite_info());
    assert.equal(info.suiteName, "NIH-BLS12381-BANDERSNATCH-P2T3-v1");

    for (const v of vec("poseidon2.json").sponge) {
        assert.equal(c.poseidon2_hash(String(v.domain), v.inputs), v.output, `sponge domain ${v.domain}`);
    }
    for (const v of vec("poseidon2.json").permutation_t3) {
        assert.deepEqual(c.poseidon2_permute(v.input), v.output);
    }
    const p = info.fieldModulus;
    assert.throws(() => c.poseidon2_hash("SEAL_MESSAGE", [p]), /non-canonical/);

    const cv = vec("curve.json");
    // The Bandersnatch reference the circuit tests use: points outside the subgroup are refused as inputs.
    for (const v of cv.scalar_mul) {
        assert.deepEqual(c.base_mul(v.k), v.point);
        assert.deepEqual(c.point_mul(...cv.generator, v.k), v.point);
    }
    for (const v of cv.add) {
        assert.deepEqual(c.point_add(...v.p, ...v.q), v.sum);
        assert.deepEqual(c.point_add(...v.sum, ...c.point_neg(...v.q)), v.p);
    }
    for (const bad of [...cv.non_subgroup, cv.off_curve, cv.exceptional_pair.q]) {
        assert.throws(() => c.point_add(...bad, ...cv.generator), /invalid point/);
    }
    // The key and proof-of-possession exports are gone with the Bandersnatch registry keys.
    for (const gone of ["derive_keypair", "generate_keypair", "keypair_from_scalar", "pok_prove"]) {
        assert.equal(c[gone], undefined, `${gone} is still exported`);
    }
    // hash_tie's tied_hash: the low 248 bits of the HASH_TIE sponge.
    const pre = "123456789";
    assert.equal(BigInt(c.hash_tie_digest(pre)), BigInt(c.poseidon2_hash("HASH_TIE", [pre])) & ((1n << 248n) - 1n));
    console.log(`${label}: vectors ok`);
}

console.log("crypto-rs smoke: ok");
