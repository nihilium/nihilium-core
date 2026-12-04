import * as fs from "fs";
import * as path from "path";
import { expect } from "chai";
import { WrappedCircomCircuit } from "../src/circom-wrapper";
import { setDefaultProverBackend, getDefaultProverBackend } from "../src/provers";
import { verifyGroth16 } from "../src/groth16/verify";
import { WitnessCalculator } from "../src/witness/calculator";
import { loadSnarkjs, snarkjsFullProve, snarkjsVerify, circomRuntimeWTNSBin } from "./helpers/snarkjs-oracle";
import { artifacts, arkProverWasm, fixture, ARK_DIR, FIXTURE_DIR } from "../bench/common";

// Needs the local circom build artifacts, @nihilium/groth16-ark built (npm run build -w @nihilium/groth16-ark;
// its Node build carries proveWithRandomness for the exact-proof comparison)
// and the fixtures from `npx ts-node bench/gen-fixtures.ts`.
const ready = (c: string) => fs.existsSync(artifacts(c).zkey) && fs.existsSync(path.join(FIXTURE_DIR, `${c}.input.json`));

const toHexSignals = (signals: string[]) => signals.map(s => "0x" + BigInt(s).toString(16).padStart(64, "0"));
const bytes = (a: ArrayLike<number>) => Buffer.from(a);

/** Normalise a witness attempt so two implementations can be deep-compared whether they pass or throw. */
const settle = (p: Promise<Uint8Array>): Promise<{ ok: Buffer } | { err: string }> =>
    p.then(v => ({ ok: bytes(v) }), (e: any) => ({ err: String(e && e.message || e).split("\n")[0] }));

/** Deep-copy `input` with its first numeric leaf incremented, so a witness can't be replayed. */
function bumpFirstScalar(input: any): any {
    let done = false;
    const walk = (o: any): any => {
        if (done) return o;
        if (Array.isArray(o)) return o.map(walk);
        if (o && typeof o === "object") return Object.fromEntries(Object.entries(o).map(([k, v]) => [k, walk(v)]));
        if (typeof o === "string" && /^\d+$/.test(o)) { done = true; return (BigInt(o) + 1n).toString(); }
        return o;
    };
    const out = walk(JSON.parse(JSON.stringify(input)));
    if (!done) throw new Error("no numeric leaf found to perturb");
    return out;
}

// arkworks is the only prover; snarkjs survives purely as the reference these tests diff against
// (see test/helpers/snarkjs-oracle.ts). Every assertion here is "the in-repo replacement agrees
// with the GPL reference implementation", which is what licenses the replacement to be trusted.
describe("arkworks prover backend (drop-in for snarkjs)", function () {
    for (const circuit of ["hash_tie", "opening_proof"]) {
        describe(circuit, function () {
            const results: Record<string, any> = {};
            let wrapper: WrappedCircomCircuit;
            let vkey: any;
            let a: ReturnType<typeof artifacts>;

            before(async function () {
                if (!ready(circuit)) this.skip();
                a = artifacts(circuit);
                const { input } = fixture(circuit);
                vkey = JSON.parse(fs.readFileSync(a.vkey, "utf8"));
                wrapper = new WrappedCircomCircuit({ name: circuit, wasmPath: a.wasm, zkeyPath: a.zkey, vkeyPath: a.vkey, arkProverWasmPath: arkProverWasm.single, backend: "arkworks" });
                await wrapper.init();
                results.arkworks = await wrapper.generateProof({ input });
                results.snarkjs = await snarkjsFullProve(input, a.wasm, a.zkey);
            });

            it("arkworks proof verifies against the existing vkey (snarkjs oracle)", async function () {
                const r = results.arkworks;
                const decimal = r.publicSignals.map(s => BigInt(s).toString());
                expect(await snarkjsVerify(vkey, decimal, r.rawProof)).to.equal(true);
            });

            it("rejects a tampered public signal (snarkjs oracle)", async function () {
                const r = results.arkworks;
                const bad = [...r.publicSignals];
                bad[0] = "0x" + (BigInt(bad[0]) + 1n).toString(16).padStart(64, "0");
                expect(await snarkjsVerify(vkey, bad.map(s => BigInt(s).toString()), r.rawProof)).to.equal(false);
            });

            it("the in-repo verifier agrees with snarkjs on valid, tampered and malformed proofs", async function () {
                const r = results.arkworks;
                const decimal = r.publicSignals.map(s => BigInt(s).toString());
                expect(verifyGroth16(vkey, r.publicSignals, r.rawProof)).to.equal(await snarkjsVerify(vkey, decimal, r.rawProof));

                const badSignal = [...r.publicSignals];
                badSignal[0] = "0x" + (BigInt(badSignal[0]) + 1n).toString(16).padStart(64, "0");
                expect(verifyGroth16(vkey, badSignal, r.rawProof)).to.equal(false);

                const badProof = JSON.parse(JSON.stringify(r.rawProof));
                badProof.pi_c[0] = ((BigInt(badProof.pi_c[0]) + 1n) % (2n ** 254n)).toString();
                expect(verifyGroth16(vkey, r.publicSignals, badProof)).to.equal(await snarkjsVerify(vkey, decimal, badProof));

                // hex scalars are what this codebase hands around; both encodings must agree
                const hex = (v: any) => "0x" + BigInt(v).toString(16);
                const hexProof = {
                    ...r.rawProof,
                    pi_a: r.rawProof.pi_a.map(hex),
                    pi_b: r.rawProof.pi_b.map((row: any[]) => row.map(hex)),
                    pi_c: r.rawProof.pi_c.map(hex),
                };
                expect(verifyGroth16(vkey, r.publicSignals, hexProof)).to.equal(true);
                expect(await wrapper.verifyProof({ proof: hexProof, publicSignals: r.publicSignals })).to.equal(true);
            });

            it("public signals match snarkjs exactly", function () {
                expect(results.arkworks.publicSignals).to.deep.equal(toHexSignals(results.snarkjs.publicSignals));
            });

            it("the in-repo witness calculator reproduces circom_runtime's .wtns byte for byte", async function () {
                const { input } = fixture(circuit);
                const expected = await circomRuntimeWTNSBin(input, a.wasm);
                const wc = await WitnessCalculator.instantiate(new Uint8Array(fs.readFileSync(a.wasm)));
                expect(bytes(await wc.calculateWTNSBin(input))).to.deep.equal(bytes(expected));
            });

            it("a perturbed input agrees with circom_runtime and is not the fixture witness", async function () {
                // HashTie has no assertion, so bumping pre_image yields a different valid witness;
                // opening_proof does assert, so both sides must fail the same way. Either outcome is
                // fine as long as the two implementations agree — and a success must not be the
                // committed .wtns, which rules out replaying a stored blob.
                const perturbed = bumpFirstScalar(fixture(circuit).input);
                const wasm = new Uint8Array(fs.readFileSync(a.wasm));
                const wc = await WitnessCalculator.instantiate(wasm);
                const ours = await settle(wc.calculateWTNSBin(perturbed));
                const theirs = await settle(circomRuntimeWTNSBin(perturbed, a.wasm));
                expect(ours).to.deep.equal(theirs);
                if (ours.ok) expect(ours.ok).to.not.deep.equal(bytes(fs.readFileSync(fixture(circuit).wtnsPath)));
            });

            it("with snarkjs's own r and s, arkworks reproduces the snarkjs proof exactly", async function () {
                const nodeProver = path.join(ARK_DIR, "pkg-node", "groth16_ark.cjs");
                if (!fs.existsSync(nodeProver)) this.skip();
                const { wtnsPath } = fixture(circuit);
                // groth16.prove draws r, then s, via curve.Fr.random() on this shared curve instance
                const snarkjs = await loadSnarkjs();
                const curve = await snarkjs.curves.getCurveFromName("bn128");
                const random = curve.Fr.random;
                const drawn: Uint8Array[] = [];
                curve.Fr.random = function () { const v = random.call(this); drawn.push(v); return v; };
                let expected;
                try {
                    expected = await snarkjs.groth16.prove(a.zkey, wtnsPath);
                } finally {
                    curve.Fr.random = random;
                }
                expect(drawn.length).to.equal(2);
                const [r, s] = drawn.map(v => curve.Fr.toObject(v).toString());

                const { ArkProver } = require(nodeProver);
                const prover = new ArkProver(fs.readFileSync(a.zkey));
                const actual = JSON.parse(prover.proveWithRandomness(fs.readFileSync(wtnsPath), r, s));
                prover.free();
                expect(actual).to.deep.equal(JSON.parse(JSON.stringify(expected)));
            });

            it("generateProof() returns the shape the snarkjs backend used to produce", function () {
                const k = results.arkworks, s = results.snarkjs;
                expect(Object.keys(k).sort()).to.deep.equal(["circomProof", "proof", "publicSignals", "rawProof"]);
                expect(k.proof).to.be.instanceOf(Uint8Array);
                expect(k.proof.length).to.equal(256);
                expect(Object.keys(k.rawProof).sort()).to.deep.equal(Object.keys(s.proof).sort());
                expect(k.rawProof.pi_b.length).to.equal(3);
                expect(Object.keys(k.circomProof).sort()).to.deep.equal(Object.keys(k.rawProof).sort());
            });
        });
    }

    it("fromIPFS: Node fetches the single-thread prover wasm + zkey from the gateway, never the MT wasm or arkkey", async function () {
        if (!ready("hash_tie")) this.skip();
        const a = artifacts("hash_tie");
        const run = `t${Date.now()}`; // unique fake CIDs so the .ipfs-cache can't serve them
        const blobs: Record<string, string> = {
            [`${run}-wasm`]: a.wasm, [`${run}-zkey`]: a.zkey, [`${run}-vkey`]: a.vkey,
            [`${run}-prover`]: arkProverWasm.single, [`${run}-prover-mt`]: arkProverWasm.multi,
            [`${run}-arkkey`]: path.join(path.dirname(a.zkey), "groth16_pkey.arkkey"),
        };
        const requested: string[] = [];
        const http = await import("http");
        const gateway = http.createServer((req, res) => {
            const cid = (req.url ?? "").replace(/^\/ipfs\//, "");
            if (!blobs[cid]) { res.statusCode = 404; return res.end(); }
            requested.push(cid);
            fs.createReadStream(blobs[cid]).pipe(res);
        });
        await new Promise<void>(r => gateway.listen(0, "127.0.0.1", r));
        try {
            const w = WrappedCircomCircuit.fromIPFS({
                gateway: `http://127.0.0.1:${(gateway.address() as any).port}`,
                circuitName: "hash_tie",
                files: {
                    "verifier.sol": `${run}-verifier`, "vkey.json": `${run}-vkey`, "zkey.zkey": `${run}-zkey`, "wasm.wasm": `${run}-wasm`,
                    "ark_prover.wasm": `${run}-prover`, "ark_prover_mt.wasm": `${run}-prover-mt`, "arkkey.arkkey": `${run}-arkkey`,
                },
            });
            w.setBackend("arkworks");
            await w.init();
            const r = await w.generateProof({ input: fixture("hash_tie").input });
            expect(await w.verifyProof({ proof: r.rawProof, publicSignals: r.publicSignals })).to.equal(true);
            expect(w.getArkThreading()).to.equal("single-thread");
            expect(requested.sort()).to.deep.equal([`${run}-prover`, `${run}-vkey`, `${run}-wasm`, `${run}-zkey`]);
        } finally {
            gateway.close();
            const cacheDir = path.join(process.cwd(), ".ipfs-cache");
            for (const f of fs.existsSync(cacheDir) ? fs.readdirSync(cacheDir) : []) {
                if (f.includes(run)) fs.unlinkSync(path.join(cacheDir, f));
            }
        }
    });

    it("arkworks is the default and the only backend", function () {
        expect(getDefaultProverBackend()).to.equal("arkworks");
        expect(() => setDefaultProverBackend("snarkjs" as any)).to.throw(/Unknown prover backend/);
        expect(() => setDefaultProverBackend("groth16" as any)).to.throw(/Unknown prover backend/);
        const a = artifacts("hash_tie");
        const w = new WrappedCircomCircuit({ name: "hash_tie", wasmPath: a.wasm, zkeyPath: a.zkey, vkeyPath: a.vkey, arkProverWasmPath: arkProverWasm.single });
        expect(w.getBackendName()).to.equal("arkworks");
    });

    it("a circuit with no arkworks prover wasm fails loudly instead of falling back to snarkjs", async function () {
        const a = artifacts("hash_tie");
        const w = new WrappedCircomCircuit({ name: "hash_tie", wasmPath: a.wasm, zkeyPath: a.zkey, vkeyPath: a.vkey });
        expect(w.getBackendName()).to.equal("arkworks");
        const error = await w.init().then(() => null, (e: any) => String(e.message));
        expect(error).to.match(/no prover wasm configured/);
    });

    it("nothing under src/ imports the GPL reference implementations", function () {
        // The differential tests above are allowed to reach snarkjs; shipped code is not. This is the
        // source-level half of scripts/check-licenses.mjs, which only sees the built bundle.
        const srcDir = path.join(__dirname, "..", "src");
        const banned = /\bfrom\s+["'](snarkjs|circom_runtime|ffjavascript)["']\s*;?\s*$|\brequire\(\s*["'](snarkjs|circom_runtime|ffjavascript)["']\s*\)/m;
        const offenders: string[] = [];
        const scan = (dir: string) => {
            for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
                const p = path.join(dir, entry.name);
                if (entry.isDirectory()) scan(p);
                else if (/\.tsx?$/.test(entry.name) && banned.test(fs.readFileSync(p, "utf8"))) offenders.push(path.relative(srcDir, p));
            }
        };
        scan(srcDir);
        expect(offenders).to.deep.equal([]);
    });
});
