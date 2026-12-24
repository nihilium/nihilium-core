// Child process for node-bench.mts: runs the arkworks wasm prover (single-threaded) so its memory can be attributed.
// Usage: node node-variant.cjs ark-wasm-st <circuit> <iters>
// Emits BENCH:{json} marker lines on stdout (same protocol as the browser page). The witness comes from circom's
// generated witness_calculator.js in the build directory (a dev tool here; the SDK uses src/witness/calculator.ts).
const [variant, circuit, itersArg] = process.argv.slice(2);
const fs = require("fs");
const path = require("path");

const mark = (event, data = {}) => process.stdout.write("BENCH:" + JSON.stringify({ event, ...data }) + "\n");
const dir = path.join(__dirname, "..", "circom-circuits", "build", circuit);
const ITERS = Number(itersArg ?? 10);
const WARMUP = 2;

async function setup(wasmBytes, keyBytes) {
    if (variant !== "ark-wasm-st") throw new Error("unknown variant " + variant);
    const { ArkProver } = require("@nihilium-pq/groth16-ark/node");
    const builder = require(path.join(dir, `${circuit}_js`, "witness_calculator.js"));
    const t = performance.now();
    const prover = new ArkProver(keyBytes);
    mark("key-parsed", { ms: performance.now() - t });
    const wc = await builder(wasmBytes);
    return async input => JSON.parse(prover.prove(await wc.calculateWTNSBin(input, 0)));
}

async function main() {
    mark("start");
    const wasmBytes = new Uint8Array(fs.readFileSync(path.join(dir, `${circuit}_js`, `${circuit}.wasm`)));
    const keyBytes = new Uint8Array(fs.readFileSync(path.join(dir, `${circuit}.arkkey`)));
    const input = JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures", `${circuit}.input.json`), "utf8"));
    const prove = await setup(wasmBytes, keyBytes);
    const first = await prove(input); // verified by the parent
    mark("ready", { proof: first, threads: 1 });
    for (let i = 0; i < WARMUP + ITERS; i++) {
        const timed = i >= WARMUP;
        mark("iter-start", { i, timed });
        const t = performance.now();
        await prove(input);
        mark("iter-end", { i, timed, ms: performance.now() - t });
    }
    mark("done");
}

main().then(() => process.exit(0), e => { mark("error", { message: String(e && e.stack || e) }); process.exit(1); });
