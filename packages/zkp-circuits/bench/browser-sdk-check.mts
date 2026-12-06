/**
 * Checks the SDK's arkworks path in a real browser: WrappedCircomCircuit.fromIPFS + backend
 * 'arkworks', with every artifact (circuit wasm, zkey, arkworks key, prover wasm) fetched from an
 * IPFS-style gateway on a DIFFERENT origin that, like Pinata, only sends
 * `Access-Control-Allow-Origin: *`. Runs the page twice:
 *   - cross-origin isolated (COOP/COEP): expects multi-thread + the compressed arkworks key
 *   - not isolated:                      expects single-thread + the zkey
 * and reports which files each run downloaded, init/prove times and whether proofs verify.
 *
 * Run: node bench/browser-sdk-check.mts   (cwd: packages/zkp-circuits)
 * Prereq: npm run build in packages/groth16-ark; bench/gen-fixtures.ts; arkkeys in the build dirs
 *         (node scripts/upload_to_pinata.js <circuit> --dry-run creates them)
 */
import { createServer } from "vite";
import { chromium } from "playwright-core";
import * as fs from "node:fs";
import * as http from "node:http";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.join(here, "..");
const repoRoot = path.join(pkgRoot, "..", "..");
const arkDir = path.join(repoRoot, "packages", "groth16-ark");
const CIRCUITS = (process.env.BENCH_CIRCUITS ?? "hash_tie,opening_proof").split(",");

// fake CIDs -> files, in the same shape as src/ipfsrefs/<circuit>.json
const blobs: Record<string, string> = {
    "ark-prover": path.join(arkDir, "pkg-web", "groth16_ark_bg.wasm"),
    "ark-prover-mt": path.join(arkDir, "pkg-web-mt", "groth16_ark_bg.wasm"),
};
const refs: Record<string, any> = {};
for (const c of CIRCUITS) {
    const dir = path.join(pkgRoot, "circom-circuits", "build", c);
    Object.assign(blobs, {
        [`${c}-wasm`]: path.join(dir, `${c}_js`, `${c}.wasm`),
        [`${c}-zkey`]: path.join(dir, "groth16_pkey.zkey"),
        [`${c}-vkey`]: path.join(dir, "groth16_vkey.json"),
        [`${c}-arkkey`]: path.join(dir, "groth16_pkey.arkkey"),
    });
    refs[c] = {
        "verifier.sol": `${c}-verifier`,
        "vkey.json": `${c}-vkey`,
        "zkey.zkey": `${c}-zkey`,
        "wasm.wasm": `${c}-wasm`,
        "ark_prover.wasm": "ark-prover",
        "ark_prover_mt.wasm": "ark-prover-mt",
        "arkkey.arkkey": `${c}-arkkey`,
    };
}
for (const f of Object.values(blobs)) if (!fs.existsSync(f)) throw new Error(`missing ${f}`);

// the "gateway": its own origin, CORS only (no CORP), like the Pinata gateway
let requested: string[] = [];
const gateway = http.createServer((req, res) => {
    const cid = decodeURIComponent((req.url ?? "").replace(/^\/ipfs\//, ""));
    const file = blobs[cid];
    res.setHeader("Access-Control-Allow-Origin", "*");
    if (!file) { res.statusCode = 404; return res.end(); }
    requested.push(cid);
    fs.createReadStream(file).pipe(res);
});
await new Promise<void>(r => gateway.listen(0, "127.0.0.1", r));
const gatewayUrl = `http://127.0.0.1:${(gateway.address() as any).port}`;

async function check(isolated: boolean) {
    const server = await createServer({
        configFile: false,
        root: path.join(here, "browser"),
        logLevel: "warn",
        define: {
            __SDK_CHECK__: JSON.stringify({
                gateway: gatewayUrl,
                refs,
                inputs: Object.fromEntries(CIRCUITS.map(c => [c, `/@fs${path.join(here, "fixtures", `${c}.input.json`)}`])),
            }),
        },
        resolve: { conditions: ["browser", "import", "module", "default"] },
        optimizeDeps: { exclude: ["@nihilium/groth16-ark"], esbuildOptions: { target: "esnext" } },
        worker: { format: "es" },
        server: {
            port: 0,
            host: "localhost",
            fs: { allow: [repoRoot] },
            headers: isolated ? { "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Embedder-Policy": "require-corp" } : {},
        },
    });
    await server.listen();
    const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH ?? "/usr/bin/google-chrome", headless: true });
    requested = [];
    try {
        const page = await browser.newPage();
        const result = await new Promise<any>((resolve, reject) => {
            page.on("console", m => {
                const t = m.text();
                if (!t.startsWith("BENCH:")) return;
                const e = JSON.parse(t.slice(6));
                if (e.event === "done") resolve(e);
                if (e.event === "error") reject(new Error(e.message));
            });
            page.on("pageerror", reject);
            page.goto(`${server.resolvedUrls!.local[0]}sdk-check.html`).catch(reject);
        });
        return { ...result, requested: [...new Set(requested)] };
    } finally {
        await browser.close();
        await server.close();
    }
}

let failed = false;
for (const isolated of [true, false]) {
    const r = await check(isolated);
    const expected = isolated ? "multi-thread" : "single-thread";
    console.log(`\n${isolated ? "cross-origin isolated page" : "plain page (no COOP/COEP)"}: crossOriginIsolated=${r.crossOriginIsolated}, hardwareConcurrency=${r.threads}`);
    for (const [c, x] of Object.entries<any>(r.results)) {
        const good = x.ok && x.threading === expected && x.proofBytes === 256;
        failed ||= !good;
        console.log(`  ${good ? "PASS" : "FAIL"}  ${c.padEnd(14)} ${x.threading.padEnd(13)} init ${x.initMs.toFixed(0).padStart(5)} ms  prove ${x.proveMs.toFixed(0).padStart(5)} ms  verifies: ${x.ok}`);
    }
    console.log(`  fetched from gateway: ${r.requested.join(", ")}`);
    const wantKey = isolated ? "-arkkey" : "-zkey", avoidKey = isolated ? "-zkey" : "-arkkey";
    const keysOk = CIRCUITS.every(c => r.requested.includes(c + wantKey) && !r.requested.includes(c + avoidKey))
        && r.requested.includes(isolated ? "ark-prover-mt" : "ark-prover") && !r.requested.includes(isolated ? "ark-prover" : "ark-prover-mt");
    failed ||= !keysOk;
    console.log(`  ${keysOk ? "PASS" : "FAIL"}  downloaded only the ${isolated ? "multi-thread wasm + arkkey" : "single-thread wasm + zkey"}`);
}
gateway.close();
process.exit(failed ? 1 : 0);
