// The arkworks proving pipeline end to end, with no snarkjs anywhere:
//   circom witness (in-repo WitnessCalculator) -> wasm ArkProver (.arkkey) -> 512-byte EIP-2537 proof
//   -> crypto-rs Groth16Verifier (.arkvk), groth16-ark wasm verifyProof and native ark-verify, which must all agree.
// The references are the native Rust prover (bit-exact with fixed blinding factors), crypto-rs for the circuit's
// public outputs, and circom's own generated witness_calculator.js for the witness bytes.
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { execFileSync } from "child_process";
import { expect } from "chai";
import { WrappedCircomCircuit, PROOF_BYTES, UNPINNED } from "../src/circom-wrapper";
import { setDefaultProverBackend, getDefaultProverBackend } from "../src/provers";
import { WitnessCalculator } from "../src/witness/calculator";
import { REPO_ROOT, PKG_DIR, rs, FIELD_MODULUS } from "./helpers/circuit";

const BUILD_DIR = path.join(PKG_DIR, "circom-circuits", "build");
const BIN = path.join(REPO_ROOT, "target", "release");
const ARK_DIR = path.join(REPO_ROOT, "packages", "groth16-ark");
const FIXED_RAND_PROVER = path.join(REPO_ROOT, "target", "fixed-randomness", "release", "ark-prove");
// eslint-disable-next-line @typescript-eslint/no-var-requires
const arkNode = require(path.join(ARK_DIR, "pkg-node", "groth16_ark.cjs"));

const CIRCUIT = "groth16_smoke";
const dir = path.join(BUILD_DIR, CIRCUIT);
const files = {
    wasm: path.join(dir, `${CIRCUIT}_js`, `${CIRCUIT}.wasm`),
    witnessCalculatorJs: path.join(dir, `${CIRCUIT}_js`, "witness_calculator.js"),
    arkkey: path.join(dir, `${CIRCUIT}.arkkey`),
    arkvk: path.join(dir, `${CIRCUIT}.arkvk`),
    proverWasm: path.join(ARK_DIR, "pkg-web", "groth16_ark_bg.wasm"),
    proverWasmMt: path.join(ARK_DIR, "pkg-web-mt", "groth16_ark_bg.wasm"),
};

const hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
const flip = (b: Uint8Array, i: number) => { const c = Uint8Array.from(b); c[i] ^= 1; return c; };
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "ark-backend-"));

function nativeProve(wtns: Uint8Array, randomness?: [string, string]): { proof: string; publicSignals: string[] } {
    const d = tmp();
    try {
        fs.writeFileSync(path.join(d, "w.wtns"), wtns);
        const extra = randomness ? ["--randomness", ...randomness] : [];
        const bin = randomness ? FIXED_RAND_PROVER : path.join(BIN, "ark-prove");
        return JSON.parse(execFileSync(bin, [files.arkkey, path.join(d, "w.wtns"), ...extra], { encoding: "utf8" }));
    } finally {
        fs.rmSync(d, { recursive: true, force: true });
    }
}

function nativeVerify(proof: Uint8Array, publicSignals: string[]): boolean {
    const out = execFileSync(path.join(BIN, "ark-verify"), [files.arkvk, "-"], {
        input: JSON.stringify({ proof: hex(proof), publicSignals }),
        encoding: "utf8",
    });
    return out.trim() === "true";
}

/** circom's generated witness_calculator.js (the reference the in-repo calculator must match byte for byte). */
async function circomWtns(input: any): Promise<Uint8Array> {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const builder = require(files.witnessCalculatorJs);
    const wc = await builder(fs.readFileSync(files.wasm));
    return wc.calculateWTNSBin(input, 0);
}

const settle = (p: Promise<Uint8Array>): Promise<{ ok: Buffer } | { err: true }> =>
    p.then(v => ({ ok: Buffer.from(v) }), () => ({ err: true as const }));

describe("arkworks prover pipeline (BLS12-381, no snarkjs)", function () {
    this.timeout(600000);
    let wrapper: WrappedCircomCircuit;
    let input: { secret: string; sk: string; tag: string };
    let result: { proof: Uint8Array; publicSignals: string[] };

    before(async function () {
        if (!fs.existsSync(files.arkkey) || !fs.existsSync(files.arkvk)) {
            execFileSync(path.join(PKG_DIR, "scripts", "build_circuit.sh"), [CIRCUIT], { stdio: "inherit" });
        }
        if (!fs.existsSync(FIXED_RAND_PROVER)) {
            execFileSync("cargo", ["build", "--release", "-q", "-p", "groth16-ark", "--features", "native,fixed-randomness",
                "--bin", "ark-prove", "--target-dir", path.join(REPO_ROOT, "target", "fixed-randomness")], { cwd: REPO_ROOT, stdio: "inherit" });
        }
        input = { secret: rs.random_scalar(), sk: rs.random_scalar(), tag: "42" };
        wrapper = WrappedCircomCircuit.fromLocalDir(dir, CIRCUIT);
        await wrapper.init();
        result = await wrapper.generateProof({ input });
    });

    it("generateProof returns a 512-byte EIP-2537 proof and 32-byte hex public signals", function () {
        expect(Object.keys(result).sort()).to.deep.equal(["proof", "publicSignals"]);
        expect(result.proof).to.be.instanceOf(Uint8Array);
        expect(result.proof.length).to.equal(PROOF_BYTES);
        for (const s of result.publicSignals) expect(s).to.match(/^0x[0-9a-f]{64}$/);
        expect(wrapper.getArkThreading()).to.equal("single-thread");
    });

    it("public signals equal the Rust reference (digest, pk, tag_out, tag)", function () {
        const dec = result.publicSignals.map(s => BigInt(s).toString());
        expect(dec[0]).to.equal(rs.poseidon2_hash("SEVERED_COMMIT", [input.secret]));
        expect(dec.slice(1, 3)).to.deep.equal(rs.base_mul(input.sk));
        expect(dec.slice(3)).to.deep.equal(["42", "42"]);
    });

    it("the three verifiers accept the proof: crypto-rs (wrapper), groth16-ark wasm and native ark-verify", async function () {
        expect(await wrapper.verifyProof(result)).to.equal(true);
        expect(await wrapper.verifyProof({ proof: hex(result.proof), publicSignals: result.publicSignals })).to.equal(true);
        expect(arkNode.verifyProof(fs.readFileSync(files.arkvk), result.proof, result.publicSignals)).to.equal(true);
        expect(nativeVerify(result.proof, result.publicSignals)).to.equal(true);
        expect(await wrapper.isInsecureDevSetup()).to.equal(true);
    });

    it("the three verifiers reject the same tampered and malformed inputs", async function () {
        const pubs = result.publicSignals;
        const bump = (i: number, by: bigint) => pubs.map((s, j) => (j === i ? "0x" + (BigInt(s) + by).toString(16) : s));
        const cases: [string, Uint8Array, string[]][] = [
            ["A bit flip", flip(result.proof, 127), pubs],
            ["B bit flip", flip(result.proof, 128 + 255), pubs],
            ["C bit flip", flip(result.proof, 511), pubs],
            ["nonzero Fp padding", flip(result.proof, 0), pubs],
            ["B c0/c1 swapped", Uint8Array.from([...result.proof.slice(0, 128), ...result.proof.slice(192, 256), ...result.proof.slice(128, 192), ...result.proof.slice(320, 384), ...result.proof.slice(256, 320), ...result.proof.slice(384)]), pubs],
            ["A and C swapped", Uint8Array.from([...result.proof.slice(384), ...result.proof.slice(128, 384), ...result.proof.slice(0, 128)]), pubs],
            ["511 bytes", result.proof.slice(0, 511), pubs],
            ["513 bytes", Uint8Array.from([...result.proof, 0]), pubs],
            ["signal + 1", result.proof, bump(0, 1n)],
            ["signal + r (non-canonical alias)", result.proof, bump(3, FIELD_MODULUS)],
            ["one signal missing", result.proof, pubs.slice(0, -1)],
            ["one signal extra", result.proof, [...pubs, "0x01"]],
        ];
        const vk = fs.readFileSync(files.arkvk);
        for (const [name, proof, signals] of cases) {
            expect(await wrapper.verifyProof({ proof, publicSignals: signals }), `crypto-rs: ${name}`).to.equal(false);
            expect(arkNode.verifyProof(vk, proof, signals), `groth16-ark wasm: ${name}`).to.equal(false);
            expect(nativeVerify(proof, signals), `native: ${name}`).to.equal(false);
        }
    });

    it("with fixed r and s the wasm prover reproduces the native Rust proof bit for bit", async function () {
        const wc = await WitnessCalculator.instantiate(new Uint8Array(fs.readFileSync(files.wasm)));
        const wtns = await wc.calculateWTNSBin(input);
        const r = rs.random_scalar(), s = rs.random_scalar();
        const prover = new arkNode.ArkProver(fs.readFileSync(files.arkkey));
        try {
            const wasm = JSON.parse(prover.proveWithRandomness(wtns, r, s));
            const native = nativeProve(wtns, [r, s]);
            expect(wasm).to.deep.equal(native);
            expect(wasm.proof).to.not.equal(hex(result.proof), "random blinding differs from fixed");
            // and different blinding factors give a different, still valid proof
            const other = JSON.parse(prover.proveWithRandomness(wtns, r, rs.random_scalar()));
            expect(other.proof).to.not.equal(wasm.proof);
            expect(nativeVerify(Buffer.from(other.proof.slice(2), "hex"), other.publicSignals)).to.equal(true);
        } finally {
            prover.free();
        }
    });

    it("the in-repo witness calculator reproduces circom's witness_calculator.js byte for byte", async function () {
        const wc = await WitnessCalculator.instantiate(new Uint8Array(fs.readFileSync(files.wasm)));
        expect(Buffer.from(await wc.calculateWTNSBin(input))).to.deep.equal(Buffer.from(await circomWtns(input)));
        // a second input: a different witness, and still identical between the two implementations
        const other = { ...input, secret: (BigInt(input.secret) + 1n).toString() };
        const ours = await settle(wc.calculateWTNSBin(other));
        expect(ours).to.deep.equal(await settle(circomWtns(other)));
        expect((ours as any).ok).to.not.deep.equal(Buffer.from(await circomWtns(input)));
        // an input >= p: both reject or both reduce identically
        const big = { ...input, secret: FIELD_MODULUS.toString() };
        expect(await settle(wc.calculateWTNSBin(big))).to.deep.equal(await settle(circomWtns(big)));
    });

    it("fromIPFS in Node fetches the single-thread prover, key and witness wasm, never the MT build; the vk on verify", async function () {
        const run = `t${Date.now()}`; // unique fake CIDs so the .ipfs-cache can't serve them
        const blobs: Record<string, string> = {
            [`${run}-wasm`]: files.wasm, [`${run}-arkkey`]: files.arkkey, [`${run}-arkvk`]: files.arkvk,
            [`${run}-prover`]: files.proverWasm, [`${run}-prover-mt`]: files.proverWasmMt,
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
                circuitName: CIRCUIT,
                files: {
                    "verifier.sol": `${run}-verifier`, "wasm.wasm": `${run}-wasm`, "arkkey.arkkey": `${run}-arkkey`,
                    "arkvk.arkvk": `${run}-arkvk`, "ark_prover.wasm": `${run}-prover`, "ark_prover_mt.wasm": `${run}-prover-mt`,
                },
            });
            await w.init();
            const r = await w.generateProof({ input });
            expect(requested.sort()).to.deep.equal([`${run}-arkkey`, `${run}-prover`, `${run}-wasm`]);
            expect(await w.verifyProof(r)).to.equal(true);
            expect(requested.sort()).to.deep.equal([`${run}-arkkey`, `${run}-arkvk`, `${run}-prover`, `${run}-wasm`]);
            expect(w.getArkThreading()).to.equal("single-thread");
        } finally {
            gateway.close();
            const cacheDir = path.join(process.cwd(), ".ipfs-cache");
            for (const f of fs.existsSync(cacheDir) ? fs.readdirSync(cacheDir) : []) {
                if (f.includes(run)) fs.unlinkSync(path.join(cacheDir, f));
            }
        }
    });

    it("an artifact that is not pinned for the active suite fails at init with a pointer to local artifacts", async function () {
        const w = WrappedCircomCircuit.fromIPFS({
            gateway: "http://127.0.0.1:9",
            circuitName: CIRCUIT,
            files: { "verifier.sol": UNPINNED, "wasm.wasm": UNPINNED, "arkkey.arkkey": UNPINNED, "arkvk.arkvk": UNPINNED, "ark_prover.wasm": UNPINNED },
        });
        const error = await w.init().then(() => null, (e: any) => String(e.message));
        expect(error).to.match(/not pinned/).and.to.match(/NIHILIUM_CIRCUITS_DIR/);
    });

    it("a verifying key from another suite is refused", function () {
        const vk = Uint8Array.from(fs.readFileSync(files.arkvk));
        vk[8] ^= 0x02; // suite id (u64 LE at offset 8)
        expect(() => new rs.Groth16Verifier(vk)).to.throw(/suite/);
    });

    it("arkworks is the default and the only backend", function () {
        expect(getDefaultProverBackend()).to.equal("arkworks");
        expect(() => setDefaultProverBackend("snarkjs" as any)).to.throw(/Unknown prover backend/);
        const w = WrappedCircomCircuit.fromLocalDir(dir, CIRCUIT);
        expect(w.getBackendName()).to.equal("arkworks");
    });

    it("a circuit with no prover wasm fails loudly", async function () {
        const w = new WrappedCircomCircuit({ name: CIRCUIT, wasmPath: files.wasm, arkKeyPath: files.arkkey });
        const error = await w.init().then(() => null, (e: any) => String(e.message));
        expect(error).to.match(/no prover wasm configured/);
    });

    it("nothing under src/ imports GPL code (snarkjs, circom_runtime, ffjavascript, circom's generated JS)", function () {
        // Source-level half of scripts/check-licenses.mjs, which only sees the built bundle. Tests may load circom's
        // generated witness_calculator.js as a reference; shipped code may not.
        const srcDir = path.join(PKG_DIR, "src");
        const banned = /\bfrom\s+["'](snarkjs|circom_runtime|ffjavascript)["']|\brequire\(\s*["'](snarkjs|circom_runtime|ffjavascript)["']\s*\)|witness_calculator(\.js)?["']/;
        const offenders: string[] = [];
        const scan = (d: string) => {
            for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
                const p = path.join(d, entry.name);
                if (entry.isDirectory()) scan(p);
                else if (/\.[cm]?[tj]sx?$/.test(entry.name) && banned.test(fs.readFileSync(p, "utf8"))) offenders.push(path.relative(srcDir, p));
            }
        };
        scan(srcDir);
        expect(offenders).to.deep.equal([]);
    });
});
