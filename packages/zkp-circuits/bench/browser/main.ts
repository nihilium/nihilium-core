// In-browser half of bench/browser-bench.mts. Runs ONE variant per page load (?variant=&circuit=)
// so the runner can attribute Chrome's memory to it; emits BENCH:{...} console markers around
// each proof so the runner can take per-iteration memory peaks.
import * as snarkjs from "snarkjs";
import { WitnessCalculatorBuilder } from "circom_runtime";

declare const __BENCH__: {
    iters: number;
    warmup: number;
    arkProverWasm: { single: string; multi: string };
    circuits: Record<string, { wasm: string; zkey: string; arkKey?: string; vkey: string; input: string }>;
};

const params = new URLSearchParams(location.search);
const variant = params.get("variant")!;
const c = __BENCH__.circuits[params.get("circuit")!];
const mark = (event: string, data: Record<string, unknown> = {}) => console.log("BENCH:" + JSON.stringify({ event, ...data }));
const bytes = async (url: string) => new Uint8Array(await (await fetch(url)).arrayBuffer());

/** Returns a prove(input) for the variant, after loading everything it needs (not timed). */
async function setup(wasmBytes: Uint8Array, zkeyBytes: Uint8Array) {
    const threads = navigator.hardwareConcurrency;
    switch (variant) {
        case "snarkjs-st":
        case "snarkjs-mt": {
            const singleThread = variant === "snarkjs-st";
            return async (input: any) => {
                const wtns: any = { type: "mem" };
                await snarkjs.wtns.calculate(input, wasmBytes, wtns);
                return snarkjs.groth16.prove({ type: "mem", data: zkeyBytes } as any, wtns, undefined, { singleThread } as any);
            };
        }
        case "ark-st":
        case "ark-mt": {
            let ArkProver: any;
            // glue only; the prover wasm is passed in explicitly, as the SDK does with IPFS
            if (variant === "ark-mt") {
                const mt: any = await import("@nihilium/groth16-ark/mt");
                await mt.default({ module_or_path: __BENCH__.arkProverWasm.multi });
                await mt.initThreadPool(threads);
                ArkProver = mt.ArkProver;
            } else {
                const st: any = await import("@nihilium/groth16-ark");
                await st.default({ module_or_path: __BENCH__.arkProverWasm.single });
                ArkProver = st.ArkProver;
            }
            const keyBytes = c.arkKey ? await bytes(c.arkKey) : zkeyBytes;
            const t = performance.now();
            const prover = new ArkProver(keyBytes);
            mark("zkey-parsed", { ms: performance.now() - t });
            const wc = await WitnessCalculatorBuilder(wasmBytes);
            return async (input: any) => JSON.parse(prover.prove(await wc.calculateWTNSBin(input)));
        }
    }
    throw new Error("unknown variant " + variant);
}

async function run() {
    if (!crossOriginIsolated) throw new Error("page is not cross-origin isolated (SharedArrayBuffer unavailable)");
    const [wasmBytes, zkeyBytes] = await Promise.all([bytes(c.wasm), bytes(c.zkey)]);
    const input = await (await fetch(c.input)).json();
    const prove = await setup(wasmBytes, zkeyBytes);

    // Verified by the runner in Node: snarkjs.groth16.verify here would start snarkjs' worker
    // pool in this page and charge its memory to every variant.
    const first = await prove(input);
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
