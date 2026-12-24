// Fails when legacy crypto reappears anywhere in the tracked tree: BN254 / BabyJubJub, EdDSA-Poseidon, BN254 Poseidon
// libraries and the snarkjs toolchain (outside the allowlisted ZKEmail / ZKPassport integrations), or the v0.5 seal
// construction (the Groth16 opening proof, ElGamal HE and the dlog solver, Schnorr and ECIES on Bandersnatch, the FDT
// threshold scheme, DLEQ attribution).
// The rules and the allowlist live in scripts/check-legacy-crypto.mjs at the repo root.
import { expect } from "chai";
import { spawnSync } from "child_process";
import * as path from "path";

describe("legacy crypto guard", function () {
    it("finds no BN254 / BabyJubJub / snarkjs remnants and nothing of the v0.5 seal construction", function () {
        const root = spawnSync("git", ["rev-parse", "--show-toplevel"], { encoding: "utf8" }).stdout.trim();
        const r = spawnSync(process.execPath, [path.join(root, "scripts/check-legacy-crypto.mjs")], { cwd: root, encoding: "utf8" });
        expect(r.status, r.stdout + r.stderr).to.equal(0);
    });
});
