/**
 * Real-browser prover benchmark: snarkjs vs arkworks, single- and multi-threaded, with memory.
 *
 * Serves bench/browser/ with Vite (cross-origin isolated, so SharedArrayBuffer and wasm threads
 * work) and drives headless Chrome via playwright-core. Every variant runs in a FRESH browser and
 * the runner samples the PSS of Chrome's whole process tree (renderer, workers, GPU, browser), so
 * memory is attributable to the variant and shared pages are not double-counted.
 *
 * Run: node bench/browser-bench.mts      (cwd: packages/zkp-circuits; Node >= 23.6 for .mts)
 * Prereq: npm run build  in packages/groth16-ark
 * Env: BENCH_ITERS (10), BENCH_CIRCUITS ("hash_tie,opening_proof"),
 *      BENCH_VARIANTS ("snarkjs-st,ark-st,snarkjs-mt,ark-mt"),
 *      BENCH_THREADS (overrides navigator.hardwareConcurrency, which sizes BOTH snarkjs' and
 *      arkworks' worker pools; default: all cores), CHROME_PATH (/usr/bin/google-chrome)
 */
import { createServer } from "vite";
import { chromium } from "playwright-core";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { MarkerSampler, median, printTable, treePssMiB, verifyInRunner } from "./procmem.mts";

const here = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.join(here, "..");
const repoRoot = path.join(pkgRoot, "..", "..");
const ITERS = Number(process.env.BENCH_ITERS ?? 10);
const WARMUP = 2;
const CIRCUITS = (process.env.BENCH_CIRCUITS ?? "hash_tie,opening_proof").split(",");
const VARIANTS = (process.env.BENCH_VARIANTS ?? "snarkjs-st,ark-st,snarkjs-mt,ark-mt").split(",");
const THREADS = process.env.BENCH_THREADS ? Number(process.env.BENCH_THREADS) : undefined;
// Proving key the arkworks variants load: "zkey" (default, the snarkjs artifact), "arkkey"
// (native uncompressed) or "c.arkkey" (native compressed); see `zkey2ark` in packages/groth16-ark.
const KEY = process.env.BENCH_KEY ?? "zkey";
const LABELS: Record<string, string> = {
    "snarkjs-st": "snarkjs  1 thread",
    "ark-st": "arkworks 1 thread",
    "snarkjs-mt": "snarkjs  multi-thread",
    "ark-mt": "arkworks multi-thread",
};
const fsUrl = (p: string) => `/@fs${p}`;

const circuits = Object.fromEntries(CIRCUITS.map(name => {
    const dir = path.join(pkgRoot, "circom-circuits", "build", name);
    return [name, {
        wasm: fsUrl(path.join(dir, `${name}_js`, `${name}.wasm`)),
        zkey: fsUrl(path.join(dir, "groth16_pkey.zkey")),
        arkKey: KEY === "zkey" ? undefined : fsUrl(path.join(here, "fixtures", `${name}.${KEY}`)),
        vkey: fsUrl(path.join(dir, "groth16_vkey.json")),
        input: fsUrl(path.join(here, "fixtures", `${name}.input.json`)),
    }];
}));

async function runVariant(url: string, circuit: string, variant: string) {
    // launchServer (not launch) so the browser's pid is known and its process tree can be sampled
    const browserServer = await chromium.launchServer({ executablePath: process.env.CHROME_PATH ?? "/usr/bin/google-chrome", headless: true });
    const root = browserServer.process().pid!;
    const browser = await chromium.connect(browserServer.wsEndpoint());
    const page = await browser.newPage();
    if (THREADS) await page.addInitScript(`Object.defineProperty(Navigator.prototype, "hardwareConcurrency", { get: () => ${THREADS} });`);

    await page.waitForTimeout(500);
    // blank = fresh Chrome on about:blank, subtracted from every figure
    const sampler = new MarkerSampler(root, treePssMiB(root));
    const done = new Promise<void>((resolve, reject) => {
        page.on("console", m => {
            const t = m.text();
            if (!t.startsWith("BENCH:")) return;
            try { if (sampler.onMarker(JSON.parse(t.slice(6)))) resolve(); } catch (e) { reject(e); }
        });
        page.on("pageerror", e => reject(e));
    });
    try {
        await page.goto(`${url}?variant=${variant}&circuit=${circuit}`);
        await done;
    } finally {
        sampler.stop();
        await browser.close();
        await browserServer.close();
    }
    const r = sampler.r;
    await verifyInRunner(r, path.join(pkgRoot, "circom-circuits", "build", circuit, "groth16_vkey.json"));
    return r;
}

const server = await createServer({
    configFile: false,
    root: path.join(here, "browser"),
    logLevel: "warn",
    define: {
        __BENCH__: JSON.stringify({
            iters: ITERS, warmup: WARMUP, circuits,
            arkProverWasm: {
                single: fsUrl(path.join(repoRoot, "packages/groth16-ark/pkg-web/groth16_ark_bg.wasm")),
                multi: fsUrl(path.join(repoRoot, "packages/groth16-ark/pkg-web-mt/groth16_ark_bg.wasm")),
            },
        }),
    },
    resolve: { conditions: ["browser", "import", "module", "default"] },
    optimizeDeps: { exclude: ["@nihilium/groth16-ark"], esbuildOptions: { target: "esnext" } },
    worker: { format: "es" },
    build: { target: "esnext" },
    server: {
        port: 0,
        fs: { allow: [repoRoot] },
        // cross-origin isolation: required for SharedArrayBuffer (arkworks threads)
        headers: { "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Embedder-Policy": "require-corp" },
    },
});
await server.listen();
const url = server.resolvedUrls!.local[0];

const results: Record<string, Record<string, any>> = {};
try {
    for (const circuit of CIRCUITS) {
        results[circuit] = {};
        for (const variant of VARIANTS) {
            process.stdout.write(`[${circuit}] ${variant} ... `);
            const r = await runVariant(url, circuit, variant);
            results[circuit][variant] = r;
            console.log(`${median(r.times).toFixed(0)} ms, peak +${(Math.max(...r.iterPeaks) - r.blank).toFixed(0)} MiB over blank Chrome, verifies: ${r.ok}`);
        }
    }
} finally {
    await server.close();
}

const anyResult = Object.values(Object.values(results)[0])[0];
console.log(`\n${anyResult.userAgent}`);
console.log(`threads (navigator.hardwareConcurrency): ${anyResult.threads}; ${ITERS} timed runs after ${WARMUP} warm-ups; fresh browser per variant; arkworks key: ${KEY}`);
for (const [circuit, byVariant] of Object.entries(results)) {
    for (const [variant, r] of Object.entries<any>(byVariant)) if (r.zkeyParseMs !== undefined) console.log(`  ${circuit} ${variant}: key parse ${r.zkeyParseMs.toFixed(0)} ms`);
}
console.log(`memory = PSS of the whole Chrome process tree minus the same fresh browser on about:blank (~${median(Object.values(results).flatMap(v => Object.values<any>(v)).map(r => r.blank)).toFixed(0)} MiB).`);
console.log(`idle = after artifacts loaded + 1 proof; peak = max during a timed proof; range = spread of per-proof peaks\n`);
for (const [circuit, byVariant] of Object.entries(results)) printTable(circuit, byVariant, LABELS, "snarkjs-st");
const failed = Object.values(results).flatMap(v => Object.values<any>(v)).filter(r => !r.ok).length;
console.log(failed ? `FAIL: ${failed} variant(s) produced proofs that do not verify` : "PASS: every variant's proof verifies with snarkjs against the existing vkey");
fs.writeFileSync(path.join(here, `results.browser${THREADS ? `.t${THREADS}` : ""}${KEY === "zkey" ? "" : `.${KEY}`}.json`), JSON.stringify(results, null, 2));
process.exit(failed ? 1 : 0);
