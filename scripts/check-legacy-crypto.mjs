#!/usr/bin/env node
// Guard against legacy crypto creeping back into the repo after the BN254/BabyJubJub -> BLS12-381/
// Bandersnatch migration: BabyJubJub, BN254 constants/curve names, EdDSA-Poseidon, BN254 Poseidon
// libraries, and the snarkjs/circomkit proving toolchain (proving is arkworks-only).
//
// Scans tracked files and untracked files that are not ignored (git ls-files --cached --others
// --exclude-standard), so a new file is checked before anyone remembers to add it. ZKEmail / ZKPassport
// integrations stay on their upstream BN254 circuits and are allowlisted.
//
//   node scripts/check-legacy-crypto.mjs            -> exit 1 when anything is found
//   node scripts/check-legacy-crypto.mjs --report   -> print findings, always exit 0
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const REPORT = process.argv.includes("--report");

const PATTERNS = [
    ["babyjubjub", /baby[_-]?jub/i],
    ["bjj", /\bBJJ\b|\bBjj[A-Z_]/],
    ["bn254 name", /\bbn128\b|\bbn254\b|alt_bn128|\bBn254\b|ark[-_]bn254/i],
    ["bn254 r", /21888242871839275222246405745257275088548364400416034343698204186575808495617|30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001/i],
    ["bn254 q", /21888242871839275222246405745257275088696311157297823662689037894645226208583|30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47/i],
    ["babyjub a/d/A", /\b16870[068]\b/],
    ["eddsa-poseidon", /eddsa[-_]?poseidon/i],
    ["bn254 poseidon libs", /poseidon2-evm|poseidon-lite|circomlibjs/],
    ["snarkjs toolchain", /\bsnarkjs\b|\bcircomkit\b|\bffjavascript\b|circom_runtime/],
    ["zkey/ptau artifacts", /\.zkey\b|\.ptau\b/],
];

// Paths (prefix or regex) that may legitimately contain matches.
const ALLOW = [
    "scripts/check-legacy-crypto.mjs",
    "packages/core/test/legacy_crypto_guard.test.ts",
    // The licence checker names GPL tools (snarkjs, circom_runtime) as markers to detect in published bundles.
    "scripts/check-licenses.mjs",
    /(^|\/)package-lock\.json$/,
    /(^|\/)Cargo\.lock$/,
    // ZKEmail / ZKPassport stay on their upstream BN254 circuits (out of scope).
    "packages/client-sdk/src/scenarios/zkemail/",
    "packages/client-sdk/test/zkemail_",
    "packages/client-sdk/test/zkpassport_",
    /^packages\/core\/contracts\/proofs\/(EmailSendVerifier|ZKEmailProof|ZKPassportProof|FormatBoundData|TestZKPassportUpstream|DKIMRegistry)\.sol$/,
    /^packages\/core\/src\/lib\/unseal_conditions\/modules\/standard_modules\/(ZKEmail|ZKPassport)[^/]*\.ts$/,
    "packages/core/src/lib/unseal_conditions/modules/dummy_modules/",
    /^packages\/core\/test\/(zkemail|zkpassport)_/,
    "packages/core/scripts/zkpassport_verifiers.mjs",
    // Vendored third-party code.
    "packages/registry/lib/forge-std/",
];

// Files that may name a retired library or curve for one stated reason: [path or regex, [pattern names], why].
// Narrower than ALLOW: any other pattern in the same file is still reported.
const ALLOW_PATTERNS = [
    [/^\.(git|docker)ignore$/, ["zkey/ptau artifacts"], "ignore rules for stray artifacts"],
    ["THIRD_PARTY_LICENSES.md", ["bn254 name", "bn254 poseidon libs", "snarkjs toolchain"], "names what was replaced and the ZKEmail dependency"],
    ["README.md", ["bn254 name", "babyjubjub"], "documents the 2.0 migration and the ZKEmail/ZKPassport exception"],
    ["packages/client-sdk/vite.config.mjs", ["bn254 name"], "ZKEmail email hash bundling"],
    // poseidon-lite is BN254 Poseidon for the ZKEmail email hash (scenarios/zkemail/email_hash.ts).
    ["packages/client-sdk/package.json", ["bn254 poseidon libs"], "ZKEmail email hash dependency"],
    [/^packages\/client-sdk\/(vite\.config(\.node)?|rollup\.dts\.config)\.mjs$/, ["bn254 poseidon libs"], "ZKEmail email hash bundling"],
    ["packages/client-sdk/scripts/report-node-externals.mjs", ["bn254 poseidon libs"], "ZKEmail email hash bundling"],
    // tied_hash is truncated to 248 bits so it fits the BN254 field of the (upstream) ZKEmail circuits.
    ["packages/crypto-rs/src/circuit_inputs.rs", ["bn254 name"], "ZKEmail field bound"],
    ["packages/zkp-circuits/circom-circuits/circuits/HashTie.circom", ["bn254 name"], "ZKEmail field bound"],
    // Rejects retired v1 (BN254) key files with a clear error.
    ["packages/groth16-ark/src/arkkey.rs", ["bn254 name"], "rejects retired key files"],
    ["packages/groth16-ark/src/lib.rs", ["bn254 name", "snarkjs toolchain"], "documents what it replaces"],
    ["packages/groth16-ark/src/r1cs.rs", ["snarkjs toolchain", "zkey/ptau artifacts"], "documents what it replaces"],
    ["packages/groth16-ark/src/solidity.rs", ["snarkjs toolchain"], "states it is not derived from snarkjs"],
    ["packages/zkp-circuits/circom-circuits/lib/schnorr.circom", ["eddsa-poseidon"], "documents what it replaces"],
    ["packages/zkp-circuits/src/witness/calculator.ts", ["bn254 name", "snarkjs toolchain"], "documents ABI compatibility"],
    // The test asserts that no GPL proving code is imported.
    ["packages/zkp-circuits/test/ark-backend.test.ts", ["snarkjs toolchain"], "guard test"],
    // Generated typechain for the ZKEmail verifier (upstream BN254 circuit).
    /^packages\/core\/src\/typechain-types\/.*(EmailSendVerifier|ZKEmailProof|ZKPassportProof|FormatBoundData|DKIMRegistry)/,
];

function allowed(file) {
    return ALLOW.some(a => (typeof a === "string" ? file.startsWith(a) : a.test(file)));
}

function allowedPattern(file, name) {
    return ALLOW_PATTERNS.some(entry => {
        if (entry instanceof RegExp) return entry.test(file); // whole file, every pattern
        const [where, names] = entry;
        const hit = typeof where === "string" ? file === where : where.test(file);
        return hit && names.includes(name);
    });
}

const files = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], { cwd: ROOT, encoding: "utf8" })
    .split("\0")
    .filter(Boolean)
    .filter(f => !allowed(f));

const findings = [];
for (const file of files) {
    let text;
    try {
        const buf = readFileSync(path.join(ROOT, file));
        if (buf.includes(0)) continue; // binary
        text = buf.toString("utf8");
    } catch {
        continue; // deleted in the working tree
    }
    const lines = text.split("\n");
    lines.forEach((line, i) => {
        for (const [name, re] of PATTERNS) {
            if (re.test(line) && !allowedPattern(file, name)) findings.push({ file, line: i + 1, name, text: line.trim().slice(0, 140) });
        }
    });
}

if (findings.length === 0) {
    console.log("check-legacy-crypto: clean");
    process.exit(0);
}

const byFile = new Map();
for (const f of findings) {
    if (!byFile.has(f.file)) byFile.set(f.file, []);
    byFile.get(f.file).push(f);
}
for (const [file, list] of byFile) {
    console.log(`${file} (${list.length})`);
    for (const f of list.slice(0, 5)) console.log(`  ${f.line}: [${f.name}] ${f.text}`);
    if (list.length > 5) console.log(`  ... ${list.length - 5} more`);
}
console.log(`\ncheck-legacy-crypto: ${findings.length} finding(s) in ${byFile.size} file(s)`);
process.exit(REPORT ? 0 : 1);
