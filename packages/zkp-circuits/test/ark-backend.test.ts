import * as fs from "fs";
import * as path from "path";
import { expect } from "chai";
import { WrappedCircomCircuit } from "../src/circom-wrapper";
import { setDefaultProverBackend, getDefaultProverBackend, loadSnarkjs } from "../src/provers";
import { artifacts, arkProverWasm, fixture, ARK_DIR, FIXTURE_DIR } from "../bench/common";

// Needs the local circom build artifacts, @nihilium/groth16-ark built (npm run build -w @nihilium/groth16-ark;
// its Node build carries proveWithRandomness for the exact-proof comparison)
// and the fixtures from `npx ts-node bench/gen-fixtures.ts`.
const ready = (c: string) => fs.existsSync(artifacts(c).zkey) && fs.existsSync(path.join(FIXTURE_DIR, `${c}.input.json`));

describe("arkworks prover backend (drop-in for snarkjs)", function () {
    for (const circuit of ["hash_tie", "opening_proof"]) {
        describe(circuit, function () {
            const results: Record<string, any> = {};
            const wrappers: Record<string, WrappedCircomCircuit> = {};

            before(async function () {
                if (!ready(circuit)) this.skip();
                const a = artifacts(circuit);
                const { input } = fixture(circuit);
                for (const backend of ["snarkjs", "arkworks"] as const) {
                    wrappers[backend] = new WrappedCircomCircuit({ name: circuit, wasmPath: a.wasm, zkeyPath: a.zkey, vkeyPath: a.vkey, arkProverWasmPath: arkProverWasm.single, backend });
                    await wrappers[backend].init();
                    results[backend] = await wrappers[backend].generateProof({ input });
                }
            });

            it("arkworks proof verifies against the existing vkey", async function () {
                const r = results.arkworks;
                expect(await wrappers.snarkjs.verifyProof({ proof: r.rawProof, publicSignals: r.publicSignals })).to.equal(true);
            });

            it("rejects a tampered public signal", async function () {
                const r = results.arkworks;
                const bad = [...r.publicSignals];
                bad[0] = "0x" + (BigInt(bad[0]) + 1n).toString(16).padStart(64, "0");
                expect(await wrappers.snarkjs.verifyProof({ proof: r.rawProof, publicSignals: bad })).to.equal(false);
            });

            it("public signals match snarkjs exactly", function () {
                expect(results.arkworks.publicSignals).to.deep.equal(results.snarkjs.publicSignals);
            });

            it("with snarkjs's own r and s, arkworks reproduces the snarkjs proof exactly", async function () {
                const nodeProver = path.join(ARK_DIR, "pkg-node", "groth16_ark.cjs");
                if (!fs.existsSync(nodeProver)) this.skip();
                const a = artifacts(circuit);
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

            it("generateProof() returns the same shape as the snarkjs backend", function () {
                const s = results.snarkjs, k = results.arkworks;
                expect(Object.keys(k).sort()).to.deep.equal(Object.keys(s).sort());
                expect(k.proof).to.be.instanceOf(Uint8Array);
                expect(k.proof.length).to.equal(256);
                expect(Object.keys(k.rawProof).sort()).to.deep.equal(Object.keys(s.rawProof).sort());
                expect(k.rawProof.pi_b.length).to.equal(3);
                expect(Object.keys(k.circomProof).sort()).to.deep.equal(Object.keys(s.circomProof).sort());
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

    it("defaults to arkworks; setDefaultProverBackend switches circuits without an explicit backend", async function () {
        if (!ready("hash_tie")) this.skip();
        if (process.env.NIHILIUM_PROVER === "snarkjs") this.skip();
        const a = artifacts("hash_tie");
        const before = getDefaultProverBackend();
        try {
            const w = new WrappedCircomCircuit({ name: "hash_tie", wasmPath: a.wasm, zkeyPath: a.zkey, vkeyPath: a.vkey, arkProverWasmPath: arkProverWasm.single });
            expect(w.getBackendName()).to.equal("arkworks");
            setDefaultProverBackend("snarkjs");
            expect(w.getBackendName()).to.equal("snarkjs");
            await w.init();
            const r = await w.generateProof({ input: fixture("hash_tie").input });
            expect(await w.verifyProof({ proof: r.rawProof, publicSignals: r.publicSignals })).to.equal(true);
        } finally {
            setDefaultProverBackend(before);
        }
    });

    it("circuits without an arkworks prover wasm fall back to snarkjs unless arkworks is explicit", function () {
        const a = artifacts("hash_tie");
        const w = new WrappedCircomCircuit({ name: "hash_tie", wasmPath: a.wasm, zkeyPath: a.zkey, vkeyPath: a.vkey });
        expect(getDefaultProverBackend()).to.equal(process.env.NIHILIUM_PROVER === "snarkjs" ? "snarkjs" : "arkworks");
        expect(w.getBackendName()).to.equal("snarkjs");
        w.setBackend("arkworks");
        expect(w.getBackendName()).to.equal("arkworks");
    });
});
