// Child process for node-bench.mts: runs ONE prover variant so its memory can be attributed.
// Usage: node node-variant.cjs <snarkjs-st|snarkjs-mt|ark-wasm-st> <circuit> <iters> [threads]
// Emits BENCH:{json} marker lines on stdout (same protocol as the browser page).
const [variant, circuit, itersArg, threadsArg] = process.argv.slice(2);
if (threadsArg) {
    // ffjavascript sizes snarkjs' worker pool from navigator.hardwareConcurrency (Node >= 21 has it)
    Object.defineProperty(Object.getPrototypeOf(navigator), "hardwareConcurrency", { get: () => Number(threadsArg) });
}
const fs = require("fs");
const path = require("path");

const mark = (event, data = {}) => process.stdout.write("BENCH:" + JSON.stringify({ event, ...data }) + "\n");
const dir = path.join(__dirname, "..", "circom-circuits", "build", circuit);
const ITERS = Number(itersArg ?? 10);
const WARMUP = 2;

async function setup(wasmBytes, zkeyBytes) {
    if (variant === "snarkjs-st" || variant === "snarkjs-mt") {
        const snarkjs = require("snarkjs");
        const singleThread = variant === "snarkjs-st";
        return async input => {
            const wtns = { type: "mem" };
            await snarkjs.wtns.calculate(input, wasmBytes, wtns);
            return snarkjs.groth16.prove({ type: "mem", data: zkeyBytes }, wtns, undefined, { singleThread });
        };
    }
    if (variant === "ark-wasm-st") {
        const { ArkProver } = require("@nihilium/groth16-ark/node");
        const { WitnessCalculatorBuilder } = require("circom_runtime");
        const t = performance.now();
        const prover = new ArkProver(zkeyBytes);
        mark("zkey-parsed", { ms: performance.now() - t });
        const wc = await WitnessCalculatorBuilder(wasmBytes);
        return async input => JSON.parse(prover.prove(await wc.calculateWTNSBin(input)));
    }
    throw new Error("unknown variant " + variant);
}

async function main() {
    mark("start");
    const wasmBytes = new Uint8Array(fs.readFileSync(path.join(dir, `${circuit}_js`, `${circuit}.wasm`)));
    const zkeyBytes = new Uint8Array(fs.readFileSync(path.join(dir, "groth16_pkey.zkey")));
    const input = JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures", `${circuit}.input.json`), "utf8"));
    const prove = await setup(wasmBytes, zkeyBytes);
    // Verified by the parent: snarkjs.groth16.verify here would start snarkjs' worker pool and
    // charge its memory to this variant.
    const first = await prove(input);
    mark("ready", { proof: first, threads: navigator.hardwareConcurrency });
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
