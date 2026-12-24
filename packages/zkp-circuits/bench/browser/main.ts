// In-browser half of bench/browser-bench.mts. Runs ONE variant per page load (?variant=&circuit=)
// so the runner can attribute Chrome's memory to it; emits BENCH:{...} console markers around
// each proof so the runner can take per-iteration memory peaks.
import { WitnessCalculator } from "../../src/witness/calculator";

declare const __BENCH__: {
    iters: number;
    warmup: number;
    arkProverWasm: { single: string; multi: string };
    circuits: Record<string, { wasm: string; arkKey: string; input: string }>;
};

const params = new URLSearchParams(location.search);
const variant = params.get("variant")!;
const c = __BENCH__.circuits[params.get("circuit")!];
const mark = (event: string, data: Record<string, unknown> = {}) => console.log("BENCH:" + JSON.stringify({ event, ...data }));
const bytes = async (url: string) => new Uint8Array(await (await fetch(url)).arrayBuffer());

/** Returns a prove(input) for the variant, after loading everything it needs (not timed). */
async function setup(wasmBytes: Uint8Array) {
    let ArkProver: any;
    // glue only; the prover wasm is passed in explicitly, as the SDK does with IPFS
    if (variant === "ark-mt") {
        const mt: any = await import("@nihilium-pq/groth16-ark/mt");
        await mt.default({ module_or_path: __BENCH__.arkProverWasm.multi });
        await mt.initThreadPool(navigator.hardwareConcurrency);
        ArkProver = mt.ArkProver;
    } else if (variant === "ark-st") {
        const st: any = await import("@nihilium-pq/groth16-ark");
        await st.default({ module_or_path: __BENCH__.arkProverWasm.single });
        ArkProver = st.ArkProver;
    } else {
        throw new Error("unknown variant " + variant);
    }
    const keyBytes = await bytes(c.arkKey);
    const t = performance.now();
    const prover = new ArkProver(keyBytes);
    mark("key-parsed", { ms: performance.now() - t });
    const wc = await WitnessCalculator.instantiate(wasmBytes);
    return async (input: any) => JSON.parse(prover.prove(await wc.calculateWTNSBin(input)));
}

async function run() {
    if (!crossOriginIsolated) throw new Error("page is not cross-origin isolated (SharedArrayBuffer unavailable)");
    const wasmBytes = await bytes(c.wasm);
    const input = await (await fetch(c.input)).json();
    const prove = await setup(wasmBytes);

    const first = await prove(input); // verified by the runner in Node
    mark("ready", { proof: first, threads: navigator.hardwareConcurrency, userAgent: navigator.userAgent });

    for (let i = 0; i < __BENCH__.warmup + __BENCH__.iters; i++) {
        const timed = i >= __BENCH__.warmup;
        mark("iter-start", { i, timed });
        const t = performance.now();
        await prove(input);
        mark("iter-end", { i, timed, ms: performance.now() - t });
    }
    mark("done");
}

run().catch(e => mark("error", { message: String(e?.stack ?? e) }));
