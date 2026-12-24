#!/usr/bin/env node
// Guard against legacy crypto creeping back into the repo.
//
// 1. After the BN254/BabyJubJub -> BLS12-381/Bandersnatch migration: BabyJubJub, BN254 constants/curve
//    names, EdDSA-Poseidon, BN254 Poseidon libraries, and the snarkjs/circomkit proving toolchain
//    (proving is arkworks-only).
// 2. After the v0.5 -> v0.6 seal construction (one-time P-521 + ML-KEM-1024 keys, crate nihilium-seal):
//    the Groth16 opening-proof circuit and its verifier contract, exponential ElGamal ("HE") with the
//    dlog solver, Schnorr signatures and ECIES on Bandersnatch, the combinatorial threshold scheme
//    (FDT / dte_hard) and DLEQ attribution. The rules match the identifiers of the removed code, not
//    the words: prose may still say "Schnorr", and `opening_proof` stays a legal variable name for the
//    new keccak opening.
// 3. After the registry moved to the hybrid key id (a processor is a staked address plus a P-521 +
//    ML-DSA-87 verifying key; a datastream operator is its address): the Bandersnatch registry keys,
//    that is key derivation from a secret (crypto-rs `keys`), the registry proof of possession
//    (crypto-rs `pok`, `nihilium-cli registry-pok`), the TypeScript point and key wrappers, and the
//    env variables / config fields that carried the key secrets. Bandersnatch itself is not banned:
//    crypto-rs `curve` stays as the reference for lib/bandersnatch.circom, which the Groth16 smoke
//    circuit includes, and the domain tags "registry-pok" / "keyderiv" stay in params/ (they are in
//    generated constants that deployed contracts were compiled with).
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
    // The v0.5 seal construction, by the identifiers of the removed code.
    // `opening_proof` only as a circuit / contract / artifact name: quoted, as a file, as a Solidity or typechain
    // type, or as the argument of the circuit scripts.
    ["opening-proof circuit", /["'`]opening_proof["'`]|\bopening_proof\.(sol|circom|json|arkkey|arkvk|vk|r1cs|sym|wasm)\b|\bcontract\s+opening_proof\b|\bopening_proof__factory\b|\bopening_proof(_js|_final|_\d{4})\b|(build_circuit\.sh|upload_to_pinata\.js|upload:)\s*opening_proof\b|\bcircomOpeningProof\b|\bopeningProofInputs\b|\bopening_proof_inputs\b|\bOpeningProofRequest\b|\bNihiliumCore\b|\bnihilium_core\b/],
    ["elgamal he / dlog", /\bHE(Encrypt|Decrypt|Add|Rerandomize)\b|\bhe_(encrypt|decrypt_points|add|rerandomize|split|combine)\b|\bHomomorphicAdd\b|\bElGamalEncryptChunk\b|\bDlogSolver\b|\bDlogTable\b|\b(prepareDlogSolver|ciphertext(To|From)(Flat|Json)|splitLargeNumber|combineChunksWithCarry)\b/],
    ["bandersnatch schnorr", /\bschnorr(Sign|Verify)\b|\bschnorr_(sign|verify|harness)\b|\bSchnorrVerify\b|\bSchnorrSignature\b|\bschnorr\.circom\b|\bschnorr::(sign|verify|challenge|Signature)\b|\bSCHNORR_NONCE\b/],
    ["bandersnatch ecies", /\becies(Encrypt|Decrypt)(BigInt)?\b|\becies_(encrypt|decrypt)\b|\bEciesBlob\b|ECIES-BANDERSNATCH/],
    ["fdt threshold", /\bFDT(Encrypt|Decrypt|SealedPackage)\b|\bFdtSealedPackage\b|\bCombinationSeal\b|\bdte_hard\b|\bdte_(encrypt|decrypt)\b|\bdte::(encrypt|decrypt)\b/],
    ["dleq attribution", /\b(provePartialDecryption|attributePartialDecryption|attributeCombinedPartial|SerializedPartial)\b|\bdleq_(prove_partial|attribute|attribute_combined)\b|\bdleq::(prove_partial|attribute_partial|attribute_combined)\b/],
    // The Bandersnatch registry keys, by the identifiers of the removed code.
    ["bandersnatch key derivation", /\bderive(Keypair|HEPublicKey|SigningPublicKey)\b|\bderive_(keypair|he_keypair|signing_keypair)\b|\bkeypair(FromScalar|_from_scalar)\b|\bkeys::(derive_scalar|derive_keypair|secret_from_hex|Keypair)\b|\bkeyderiv\.json\b/],
    ["registry key secrets", /\b(PROCESSOR_HE_PRIVATE_KEYS|PROCESSOR_SIGNING_PRIVATE_KEYS|DATASTREAM_SIGNING_PRIVATE_KEYS)\b|\b(hePrivateKeys|signingPrivateKeys)\b/],
    ["registry proof of possession", /\bproveKeyPossession\b|\bKeyPossessionProof\b|\bREGISTRY_KEY_TYPE\b|\bpok_prove\b|\bpok::(prove|prove_with_nonce|verify|challenge|abi_encode_args|tag_hash|parse_address|Pok|PokContext)\b|\bPokContext\b|\bcmd_registry_pok\b|\bnihilium-cli registry-pok\b|\bpok\.json\b/],
    ["bandersnatch point wrappers", /\b(isValidPoint|assertValidPoint|mulPoint|addPoints|negPoint|pointToHex|pointFromHex|privateScalarToPubKey)\b|\bpoint_(is_valid|quarter|to_hex|from_hex)\b|\bscalar_mod_order\b/],
];

// Never read, whatever git says about them: the confidential whitepaper drafts in the repo root (gitignored).
const NEVER_SCAN = [/^nihilium_whitepaper_[^/]*\.md$/];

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
    // These assert that the Bandersnatch key / point / proof-of-possession exports are gone, by name.
    ["packages/zkp-circuits/test/crypto_tools.test.ts", ["bandersnatch key derivation", "registry proof of possession", "bandersnatch point wrappers"], "guard test"],
    ["packages/crypto-rs/scripts/smoke.mjs", ["bandersnatch key derivation", "registry proof of possession"], "guard test"],
    // A superseded env file of the old key model, tracked as it was left.
    ["apps/registry-manager/.env.old", ["registry key secrets"], "superseded env file"],
    // Deployment records of chains deployed before the v0.6 construction still carry the retired verifier's key.
    [/^packages\/core\/scripts\/deployed-contracts(-bytecode)?-\d+\.json$/, ["opening-proof circuit"], "deployment record of the retired verifier"],
    // The ceremony was run for opening_proof and hash_tie; its transcript and procedure name both circuits' files.
    ["ceremony/TRANSCRIPT.md", ["opening-proof circuit"], "ceremony record"],
    ["packages/groth16-ark/CEREMONY.md", ["opening-proof circuit"], "ceremony procedure, written with opening_proof as its example"],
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
    .filter(f => !NEVER_SCAN.some(re => re.test(f)))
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
