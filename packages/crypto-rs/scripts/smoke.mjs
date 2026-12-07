// Node smoke test for the wasm build. It loads both entry points (pkg-node, and the synchronous inline web build),
// checks results against the golden vectors in params/vectors, runs an HE round trip through the BSGS solver, and
// checks the dlog acceptance budget (table build < 5 s, 8-chunk decrypt < 500 ms).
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
    for (const v of cv.scalar_mul) {
        assert.deepEqual(c.base_mul(v.k), v.point);
        assert.deepEqual(c.point_quarter(...v.point), v.quarter);
    }
    for (const [x, y] of cv.non_subgroup) assert.equal(c.point_is_valid(x, y), false);
    assert.equal(c.point_is_valid(...cv.off_curve), false);
    assert.equal(c.point_is_valid(...cv.exceptional_pair.q), false);

    for (const v of vec("schnorr.json").cases) {
        assert.equal(c.schnorr_verify(...v.pk, v.m, ...v.R, v.s), true);
        assert.equal(c.schnorr_verify(...v.pk, v.m, ...v.R, (BigInt(v.s) + 1n).toString()), false);
        const sig = JSON.parse(c.schnorr_sign(v.sk, v.m));
        assert.equal(c.schnorr_verify(...v.pk, v.m, ...sig.R, sig.s), true);
    }

    const ev = vec("elgamal.json");
    for (const v of ev.cases) {
        const ct = JSON.parse(c.he_encrypt(v.message, ...ev.pk, v.nonces, false));
        assert.deepEqual(ct.ephemeral_keys, v.ephemeral_keys);
        assert.deepEqual(ct.encrypted_messages, v.encrypted_messages);
        assert.deepEqual(c.he_split(v.message), v.chunks);
    }

    const ecv = vec("ecies.json");
    for (const v of ecv.cases) {
        assert.equal(Buffer.from(c.ecies_decrypt(ecv.sk, JSON.stringify(v.blob))).toString("hex"), v.plaintext);
    }
    const blob = c.ecies_encrypt(...ecv.pk, new TextEncoder().encode("hello"));
    assert.equal(new TextDecoder().decode(c.ecies_decrypt(ecv.sk, blob)), "hello");

    const dv = vec("dleq.json");
    assert.equal(c.dleq_attribute(...dv.pk, ...dv.ek, JSON.stringify(dv.partial)), true);
    for (const v of vec("keyderiv.json").cases) {
        assert.deepEqual(JSON.parse(c.derive_keypair(v.secret, "he")).pk, v.he_pk);
        assert.deepEqual(JSON.parse(c.derive_keypair(v.secret, "signing")).pk, v.signing_pk);
    }
    console.log(`${label}: vectors ok`);
}

// HE round trip and dlog budget (pkg-node).
const kp = JSON.parse(node.generate_keypair());
const max248 = ((1n << 248n) - 1n).toString();
const a = node.he_encrypt(max248, ...kp.pk, [], false);
const b = node.he_encrypt(max248, ...kp.pk, [], false);
const sum = node.he_add(a, b);

let t = performance.now();
const solver = new node.DlogSolver(20, 32);
const buildMs = performance.now() - t;
t = performance.now();
const dec = solver.decrypt(kp.sk, sum);
const decMs = performance.now() - t;
assert.equal(dec, (2n * ((1n << 248n) - 1n)).toString());
t = performance.now();
const rnd = BigInt("0x" + Buffer.from(crypto.getRandomValues(new Uint8Array(31))).toString("hex"));
assert.equal(solver.decrypt(kp.sk, node.he_encrypt(rnd.toString(), ...kp.pk, [], false)), rnd.toString());
const decRandMs = performance.now() - t;
console.log(`dlog: table(2^20) build ${buildMs.toFixed(0)} ms, worst-case 8-chunk decrypt ${decMs.toFixed(0)} ms, random decrypt ${decRandMs.toFixed(0)} ms`);
assert.ok(buildMs < 5000, "table build over the 5 s budget");
assert.ok(decMs < 500, "8-chunk decrypt over the 500 ms budget");

// DTE through wasm
const keys = [0, 1, 2].map(() => JSON.parse(node.generate_keypair()));
const pkg = node.dte_encrypt(new TextEncoder().encode("vault"), JSON.stringify(keys.map(k => k.pk)), 2, 3);
assert.equal(new TextDecoder().decode(node.dte_decrypt([keys[0].sk, keys[2].sk], pkg)), "vault");
assert.throws(() => node.dte_decrypt([keys[0].sk], pkg));

console.log("crypto-rs smoke: ok");
