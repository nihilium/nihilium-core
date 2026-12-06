/**
 * Single-threaded Groth16 prover benchmark: snarkjs vs arkworks (wasm + native), on the
 * existing compiled circom artifacts. Also checks that arkworks output is a drop-in:
 * snarkjs verifies it against the existing vkey, public signals match, and
 * WrappedCircomCircuit returns the same shape for both backends.
 *
 * Prereqs: npm run build -w @nihilium/groth16-ark (+ build:native), npx ts-node bench/gen-fixtures.ts
 * Run:     npx ts-node bench/prover-bench.ts            (cwd: packages/zkp-circuits)
 * Env:     BENCH_ITERS (default 10), BENCH_CIRCUITS (default "hash_tie,opening_proof"),
 *          BENCH_MULTITHREAD=1 adds snarkjs with its default worker pool for reference.
 */
import * as fs from "fs";
import * as path from "path";
import { execFileSync } from "child_process";
import { artifacts, arkProverWasm, fixture } from "./common";
import { WrappedCircomCircuit } from "../src/circom-wrapper";

const snarkjs = require("snarkjs");
const ffjavascript = require("ffjavascript");
const { WitnessCalculatorBuilder } = require("circom_runtime");
const { ArkProver } = require("@nihilium/groth16-ark/node");

const ITERS = Number(process.env.BENCH_ITERS ?? 10);
const WARMUP = 2;
const CIRCUITS = (process.env.BENCH_CIRCUITS ?? "hash_tie,opening_proof").split(",");
const ARK_DIR = path.join(__dirname, "..", "..", "groth16-ark");
const NATIVE_BENCH = path.join(ARK_DIR, "target", "release", "bench");

type Stats = { min: number; median: number; mean: number };
type Row = { variant: string; witness?: Stats; prove?: Stats; total: Stats; note?: string };

function stats(xs: number[]): Stats {
    const s = [...xs].sort((a, b) => a - b);
    return { min: s[0], median: s[Math.floor(s.length / 2)], mean: s.reduce((a, b) => a + b, 0) / s.length };
}

async function time<T>(fn: () => Promise<T>): Promise<[T, number]> {
    const t = performance.now();
    const r = await fn();
    return [r, performance.now() - t];
}

/** Runs `step` WARMUP + ITERS times; `step` returns per-phase timings in ms. */
async function measure(step: () => Promise<Record<string, number>>): Promise<Record<string, Stats>> {
    for (let i = 0; i < WARMUP; i++) await step();
    const runs: Record<string, number[]> = {};
    for (let i = 0; i < ITERS; i++) {
        for (const [k, v] of Object.entries(await step())) (runs[k] ??= []).push(v);
    }
    return Object.fromEntries(Object.entries(runs).map(([k, v]) => [k, stats(v)]));
}

function check(cond: boolean, msg: string) {
    console.log(`  ${cond ? "PASS" : "FAIL"}  ${msg}`);
    if (!cond) process.exitCode = 1;
}

async function benchCircuit(circuit: string): Promise<Row[]> {
    const a = artifacts(circuit);
    const { input } = fixture(circuit);
    const vkey = JSON.parse(fs.readFileSync(a.vkey, "utf8"));
    const zkeyBytes = new Uint8Array(fs.readFileSync(a.zkey));
    const wasmBytes = new Uint8Array(fs.readFileSync(a.wasm));
    const rows: Row[] = [];

    // --- correctness / drop-in checks ---
    console.log(`\n[${circuit}] correctness`);
    const ref = await snarkjs.groth16.fullProve(input, a.wasm, a.zkey, undefined, undefined, { singleThread: true });
    const arkProver = new ArkProver(zkeyBytes);
    const wc = await WitnessCalculatorBuilder(wasmBytes);
    const ark = JSON.parse(arkProver.prove(await wc.calculateWTNSBin(input)));
    check(await snarkjs.groth16.verify(vkey, ark.publicSignals, ark.proof), "arkworks proof verifies with snarkjs + existing vkey");
    check(JSON.stringify(ark.publicSignals) === JSON.stringify(ref.publicSignals), `public signals identical to snarkjs (${ark.publicSignals.length})`);
    const tampered = [...ark.publicSignals];
    tampered[0] = (BigInt(tampered[0]) + 1n).toString();
    check(!(await snarkjs.groth16.verify(vkey, tampered, ark.proof)), "tampered public signal is rejected");

    const viaWrapper: Record<string, any> = {};
    for (const backend of ["snarkjs", "arkworks"] as const) {
        const w = new WrappedCircomCircuit({ name: circuit, wasmPath: a.wasm, zkeyPath: a.zkey, vkeyPath: a.vkey, arkProverWasmPath: arkProverWasm.single, backend });
        await w.init();
        viaWrapper[backend] = await w.generateProof({ input });
        check(await w.verifyProof({ proof: viaWrapper[backend].rawProof, publicSignals: viaWrapper[backend].publicSignals }), `WrappedCircomCircuit(${backend}) proof verifies`);
    }
    const shape = (r: any) => JSON.stringify({
        keys: Object.keys(r).sort(),
        proofLen: r.proof.length,
        circomKeys: Object.keys(r.circomProof).sort(),
        rawKeys: Object.keys(r.rawProof).sort(),
    });
    check(shape(viaWrapper.snarkjs) === shape(viaWrapper.arkworks), "generateProof() return shape identical across backends");
    check(viaWrapper.arkworks.proof.length === 256, "encodeProofForContract gives 256 bytes");
    check(JSON.stringify(viaWrapper.snarkjs.publicSignals) === JSON.stringify(viaWrapper.arkworks.publicSignals), "0x-hex publicSignals identical across backends");

    // --- timings ---
    console.log(`[${circuit}] timing ${WARMUP} warm-up + ${ITERS} runs per variant ...`);

    const sjPath = await measure(async () => {
        const [, total] = await time(() => snarkjs.groth16.fullProve(input, a.wasm, a.zkey, undefined, undefined, { singleThread: true }));
        return { total };
    });
    rows.push({ variant: "snarkjs fullProve (path, singleThread)", total: sjPath.total, note: "production call shape" });

    const sjMem = await measure(async () => {
        const wtns = { type: "mem" } as any;
        const [, witness] = await time(() => snarkjs.wtns.calculate(input, wasmBytes, wtns));
        const [, prove] = await time(() => snarkjs.groth16.prove({ type: "mem", data: zkeyBytes }, wtns, undefined, { singleThread: true }));
        return { witness, prove, total: witness + prove };
    });
    rows.push({ variant: "snarkjs (preloaded, singleThread)", ...sjMem } as Row);

    if (process.env.BENCH_MULTITHREAD) {
        const sjMt = await measure(async () => {
            const [, total] = await time(() => snarkjs.groth16.fullProve(input, a.wasm, a.zkey));
            return { total };
        });
        rows.push({ variant: "snarkjs fullProve (default, multithread)", total: sjMt.total, note: "reference only" });
    }

    const [, arkLoad] = await time(async () => new ArkProver(zkeyBytes));
    const arkWasm = await measure(async () => {
        const [wtns, witness] = await time(() => wc.calculateWTNSBin(input));
        const [, prove] = await time(async () => JSON.parse(arkProver.prove(wtns)));
        return { witness, prove, total: witness + prove };
    });
    rows.push({ variant: "arkworks wasm (Node V8)", ...arkWasm, note: `zkey parse ${arkLoad.toFixed(0)} ms (once)` } as Row);

    if (fs.existsSync(NATIVE_BENCH)) {
        const out = JSON.parse(execFileSync(NATIVE_BENCH, [a.zkey, fixture(circuit).wtnsPath, String(ITERS)], { encoding: "utf8" }));
        const prove = { min: out.min_ms, median: out.median_ms, mean: out.mean_ms };
        rows.push({ variant: "arkworks native (reference)", prove, total: prove, note: `zkey parse ${out.load_ms.toFixed(0)} ms, witness excluded` });
    } else {
        console.log(`  (native bench binary missing at ${NATIVE_BENCH}; run npm run build:native in packages/groth16-ark)`);
    }
    return rows;
}

function fmt(s?: Stats) {
    return s ? `${s.median.toFixed(0).padStart(6)} (${s.min.toFixed(0)})` : "     -";
}

async function main() {
    console.log(`node ${process.version}, iters=${ITERS}, warmup=${WARMUP}`);
    const [, curveBuild] = await time(() => ffjavascript.buildBn128(true));
    const arkWasmSize = fs.statSync(arkProverWasm.single).size;

    const results: Record<string, Row[]> = {};
    for (const c of CIRCUITS) results[c] = await benchCircuit(c);

    console.log(`\nTimes in ms: median (min). snarkjs singleThread rebuilds its bn128 wasm curve per proof (~${curveBuild.toFixed(0)} ms, included).`);
    console.log(`arkworks wasm binary: ${(arkWasmSize / 1024).toFixed(0)} KiB\n`);
    for (const [c, rows] of Object.entries(results)) {
        const base = rows.find(r => r.variant.startsWith("snarkjs (preloaded"))!.total.median;
        console.log(`${c}`);
        console.log(`  ${"variant".padEnd(42)} ${"witness".padStart(12)} ${"prove".padStart(12)} ${"total".padStart(12)}  vs snarkjs`);
        for (const r of rows) {
            const speedup = `${(base / r.total.median).toFixed(2)}x`;
            console.log(`  ${r.variant.padEnd(42)} ${fmt(r.witness).padStart(12)} ${fmt(r.prove).padStart(12)} ${fmt(r.total).padStart(12)}  ${speedup.padStart(6)}  ${r.note ?? ""}`);
        }
        console.log();
    }
    fs.writeFileSync(path.join(__dirname, "results.json"), JSON.stringify({ node: process.version, iters: ITERS, results }, null, 2));
}

main().then(() => process.exit(process.exitCode ?? 0), e => { console.error(e); process.exit(1); });
