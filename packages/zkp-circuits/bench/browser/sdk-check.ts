// In-browser half of bench/browser-sdk-check.mts: the real SDK path (WrappedCircomCircuit.fromIPFS
// with backend 'arkworks') against a cross-origin IPFS gateway.
import { WrappedCircomCircuit } from "../../src/circom-wrapper";

declare const __SDK_CHECK__: { gateway: string; refs: Record<string, any>; inputs: Record<string, string> };

const mark = (event: string, data: Record<string, unknown> = {}) => console.log("BENCH:" + JSON.stringify({ event, ...data }));

async function run() {
    const results: Record<string, unknown> = {};
    for (const [name, files] of Object.entries(__SDK_CHECK__.refs)) {
        const circuit = WrappedCircomCircuit.fromIPFS({ gateway: __SDK_CHECK__.gateway, circuitName: name, files });
        circuit.setBackend("arkworks");
        let t = performance.now();
        await circuit.init();
        const initMs = performance.now() - t;
        const input = await (await fetch(__SDK_CHECK__.inputs[name])).json();
        t = performance.now();
        const r = await circuit.generateProof({ input });
        const proveMs = performance.now() - t;
        const ok = await circuit.verifyProof({ proof: r.rawProof, publicSignals: r.publicSignals });
        results[name] = { threading: circuit.getArkThreading(), initMs, proveMs, ok, proofBytes: r.proof.length };
    }
    mark("done", { crossOriginIsolated: (globalThis as any).crossOriginIsolated === true, threads: navigator.hardwareConcurrency, results });
}

run().catch(e => mark("error", { message: String(e?.stack ?? e) }));
