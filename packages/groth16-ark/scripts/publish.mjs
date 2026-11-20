#!/usr/bin/env node
/**
 * Publishes @nihilium/groth16-ark (called from the root `publish-lib`).
 *  - skips when this version is already on npm, so publish-lib can run for every client-sdk release;
 *  - refuses when the built prover wasm differs from the one pinned on IPFS: the SDK bundles this
 *    package's JS glue but loads ark_prover*.wasm from IPFS, and the two must come from one build.
 * Pass --dry-run to check and `npm pack --dry-run` without publishing.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const refsDir = join(root, "..", "zkp-circuits", "src", "ipfsrefs");
const GATEWAY = "https://amethyst-hollow-lungfish-86.mypinata.cloud";
const dryRun = process.argv.includes("--dry-run");
const { name, version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));

const npm = (args, opts = {}) => execFileSync("npm", args, { cwd: root, encoding: "utf8", ...opts });
let published = false;
try {
    published = npm(["view", `${name}@${version}`, "version"], { stdio: ["ignore", "pipe", "ignore"] }).trim() === version;
} catch { /* E404: never published */ }
if (published && !dryRun) {
    console.log(`${name}@${version} is already on npm, skipping (bump the version to publish a new build)`);
    process.exit(0);
}

const sha = (buf) => createHash("sha256").update(buf).digest("hex");
const pinned = { "ark_prover.wasm": "pkg-web", "ark_prover_mt.wasm": "pkg-web-mt" };
const refs = JSON.parse(readFileSync(join(refsDir, "opening_proof.json"), "utf8")).files;
for (const [file, dir] of Object.entries(pinned)) {
    const local = join(root, dir, "groth16_ark_bg.wasm");
    if (!existsSync(local)) throw new Error(`${local} missing; run npm run build -w ${name}`);
    const cid = refs[file];
    if (!cid) throw new Error(`no ${file} in ${refsDir}/opening_proof.json`);
    const res = await fetch(`${GATEWAY}/ipfs/${cid}`);
    if (!res.ok) throw new Error(`fetching ${file} (${cid}): HTTP ${res.status}`);
    const remote = Buffer.from(await res.arrayBuffer());
    if (sha(remote) !== sha(readFileSync(local))) {
        throw new Error(`${dir}/groth16_ark_bg.wasm differs from the pinned ${file} (${cid}). ` +
            "Re-pin with zkp-circuits/scripts/upload_to_pinata.js, or rebuild from the pinned source.");
    }
    console.log(`${dir}/groth16_ark_bg.wasm matches the pinned ${file} (${cid})`);
}

npm(dryRun ? ["pack", "--dry-run"] : ["publish", "--access", "public"], { stdio: "inherit" });
