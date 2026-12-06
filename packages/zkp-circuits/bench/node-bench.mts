/**
 * Node/native prover benchmark with memory: snarkjs vs arkworks, single- and multi-threaded.
 * Each variant runs in its own child process; the parent samples that process tree's PSS.
 *
 * Run: node bench/node-bench.mts        (cwd: packages/zkp-circuits; Node >= 23.6 for .mts)
 * Prereq (packages/groth16-ark): npm run build:node && npm run build:native && npm run build:native-mt
 * Env: BENCH_ITERS (10), BENCH_CIRCUITS ("hash_tie,opening_proof"), BENCH_THREADS (all cores),
 *      BENCH_VARIANTS ("snarkjs-st,ark-wasm-st,ark-native-st,snarkjs-mt,ark-native-mt")
 *
 * Note: JS variants time witness + proof (circom witness wasm, ~200 ms for opening_proof);
 * the native variants prove from a precomputed .wtns, so they time the proof only.
 */
import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { MarkerSampler, median, printTable, treePssMiB, verifyInRunner } from "./procmem.mts";

const here = path.dirname(fileURLToPath(import.meta.url));
const arkDir = path.join(here, "..", "..", "groth16-ark");
const ITERS = Number(process.env.BENCH_ITERS ?? 10);
const THREADS = Number(process.env.BENCH_THREADS ?? os.availableParallelism());
const CIRCUITS = (process.env.BENCH_CIRCUITS ?? "hash_tie,opening_proof").split(",");
const VARIANTS = (process.env.BENCH_VARIANTS ?? "snarkjs-st,ark-wasm-st,ark-native-st,snarkjs-mt,ark-native-mt").split(",");
const LABELS: Record<string, string> = {
    "snarkjs-st": "snarkjs        1 thread",
    "ark-wasm-st": "arkworks wasm  1 thread",
    "ark-native-st": "arkworks native 1 thread *",
    "snarkjs-mt": `snarkjs        ${THREADS} threads`,
    "ark-native-mt": `arkworks native ${THREADS} thr *`,
};

function command(variant: string, circuit: string): [string, string[], NodeJS.ProcessEnv] {
    const zkey = path.join(here, "..", "circom-circuits", "build", circuit, "groth16_pkey.zkey");
    const wtns = path.join(here, "fixtures", `${circuit}.wtns`);
    // native: warm-up is inside the binary; markers go to stderr
    if (variant === "ark-native-st") return [path.join(arkDir, "target/release/bench"), [zkey, wtns, String(ITERS)], { BENCH_MARKERS: "1" }];
    if (variant === "ark-native-mt") return [path.join(arkDir, "target/par/release/bench"), [zkey, wtns, String(ITERS)], { BENCH_MARKERS: "1", RAYON_NUM_THREADS: String(THREADS) }];
    const threads = variant === "snarkjs-mt" ? [String(THREADS)] : [];
    return [process.execPath, [path.join(here, "node-variant.cjs"), variant, circuit, String(ITERS), ...threads], {}];
}

function runVariant(variant: string, circuit: string): Promise<any> {
    const [cmd, args, env] = command(variant, circuit);
    const child = spawn(cmd, args, { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
    // blank = the bare runtime (node or the binary) before any artifact is read; sampled on first output
    let sampler: MarkerSampler | undefined;
    let output = "";
    return new Promise((resolve, reject) => {
        const onData = (buf: Buffer) => {
            output += buf.toString();
            for (const line of buf.toString().split("\n")) {
                if (!line.startsWith("BENCH:")) continue;
                const e = JSON.parse(line.slice(6));
                sampler ??= new MarkerSampler(child.pid!, treePssMiB(child.pid!));
                try { sampler.onMarker(e); } catch (err) { reject(err); }
            }
        };
        child.stdout.on("data", onData);
        child.stderr.on("data", onData);
        child.on("exit", code => {
            sampler?.stop();
            if (code !== 0 || !sampler || !sampler.r.times.length) return reject(new Error(`${variant} exited ${code}\n${output.slice(-2000)}`));
            resolve(sampler.r);
        });
    });
}

console.log(`node ${process.version}, ${os.cpus()[0].model}, threads=${THREADS}, ${ITERS} timed runs`);
const results: Record<string, Record<string, any>> = {};
for (const circuit of CIRCUITS) {
    results[circuit] = {};
    for (const variant of VARIANTS) {
        process.stdout.write(`[${circuit}] ${variant} ... `);
        const r = await runVariant(variant, circuit);
        await verifyInRunner(r, path.join(here, "..", "circom-circuits", "build", circuit, "groth16_vkey.json"));
        results[circuit][variant] = r;
        console.log(`${median(r.times).toFixed(0)} ms, peak +${(Math.max(...r.iterPeaks) - r.blank).toFixed(0)} MiB, verifies: ${r.ok}`);
    }
}

console.log(`\nmemory = PSS of the variant's process tree minus the bare runtime (node or the native binary) before loading anything.`);
console.log(`idle = after artifacts loaded + 1 proof; peak = max during a timed proof; range = spread of per-proof peaks`);
console.log(`* native proves from a precomputed witness (proof time only); JS rows include witness generation\n`);
for (const [circuit, byVariant] of Object.entries(results)) printTable(circuit, byVariant, LABELS, "snarkjs-st");
fs.writeFileSync(path.join(here, `results.node.t${THREADS}.json`), JSON.stringify(results, null, 2));
// snarkjs (used by verifyInRunner) leaves worker threads alive
process.exit(0);
