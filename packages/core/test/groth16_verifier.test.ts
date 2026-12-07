// The generated BLS12-381 Groth16 verifier (EIP-2537) against arkworks: a native Rust proof verifies on-chain, and
// every malformed or invalid input returns false without reverting. The Rust verifier agrees on every case.
import { expect } from "chai";
import { ethers } from "hardhat";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { execFileSync } from "child_process";
import { WitnessCalculator } from "../../zkp-circuits/src/witness/calculator";

import { ROOT, BIN, rs, FIELD_MODULUS as R, toBytes32 } from "./helpers/rust";

const BUILD = path.join(ROOT, "packages/zkp-circuits/circom-circuits/build/groth16_smoke");

type ProofJson = { proof: string; publicSignals: string[] };

function arkVerify(p: ProofJson): boolean {
    const out = execFileSync(path.join(BIN, "ark-verify"), [path.join(BUILD, "groth16_smoke.arkvk"), "-"], {
        input: JSON.stringify(p),
        encoding: "utf8",
    });
    return out.trim() === "true";
}


describe("Groth16 verifier (BLS12-381, EIP-2537)", function () {
    this.timeout(600000);
    let verifier: any;
    let good: ProofJson;

    before(async () => {
        if (!fs.existsSync(path.join(BUILD, "groth16_smoke.arkkey"))) {
            execFileSync(path.join(ROOT, "packages/zkp-circuits/scripts/build_circuit.sh"), ["groth16_smoke"], { stdio: "inherit" });
        }
        const wc = await WitnessCalculator.instantiate(fs.readFileSync(path.join(BUILD, "groth16_smoke_js/groth16_smoke.wasm")));
        const sk = rs.random_scalar();
        const wtns = await wc.calculateWTNSBin({ secret: "123456789", sk, tag: "42" });
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), "g16-"));
        fs.writeFileSync(path.join(dir, "w.wtns"), wtns);
        good = JSON.parse(execFileSync(path.join(BIN, "ark-prove"), [path.join(BUILD, "groth16_smoke.arkkey"), path.join(dir, "w.wtns")], { encoding: "utf8" }));
        fs.rmSync(dir, { recursive: true, force: true });
        // public signals: digest, pk.x, pk.y, tag_out, tag
        expect(good.publicSignals[0]).to.equal(rs.poseidon2_hash("SEVERED_COMMIT", ["123456789"]));
        expect(good.publicSignals.slice(1, 3)).to.deep.equal(rs.base_mul(sk));
        expect(good.publicSignals.slice(3)).to.deep.equal(["42", "42"]);
        const F = await ethers.getContractFactory("Groth16SmokeVerifier");
        verifier = await F.deploy();
        await verifier.waitForDeployment();
    });

    const call = (proof: string, pubs: string[]) => verifier.verify(proof, pubs.map(toBytes32));

    it("verifies a Rust proof on-chain (and reports gas)", async () => {
        expect(arkVerify(good)).to.equal(true);
        expect(await call(good.proof, good.publicSignals)).to.equal(true);
        const gas = await verifier.verify.estimateGas(good.proof, good.publicSignals.map(toBytes32));
        console.log(`      Groth16 verify gas (5 public inputs): ${gas}`);
        expect(await verifier.INSECURE_DEV_SETUP()).to.equal(true);
        expect(await verifier.NUM_PUBLIC()).to.equal(5n);
    });

    function flip(hex: string, byteIndex: number): string {
        const b = Buffer.from(hex.slice(2), "hex");
        b[byteIndex] ^= 1;
        return "0x" + b.toString("hex");
    }

    it("returns false (no revert) for tampered proofs, and agrees with Rust", async () => {
        const b = Buffer.from(good.proof.slice(2), "hex");
        const swapped = Buffer.from(b);
        b.subarray(128, 192).copy(swapped, 192);
        b.subarray(192, 256).copy(swapped, 128);
        const padded = Buffer.from(b);
        padded[0] = 1; // non-zero padding of A.x
        const nonCanonical = Buffer.from(b);
        // A.x := A.x + p  (still 48 bytes: p < 2^381), i.e. non-canonical
        const p = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaabn;
        const ax = BigInt("0x" + b.subarray(16, 64).toString("hex"));
        if (ax + p < 1n << 384n) Buffer.from((ax + p).toString(16).padStart(96, "0"), "hex").copy(nonCanonical, 16);
        const cases: [string, string][] = [
            ["A.y bit", flip(good.proof, 127)],
            ["C.x bit", flip(good.proof, 400)],
            ["B c0/c1 swapped", "0x" + swapped.toString("hex")],
            ["A padding", "0x" + padded.toString("hex")],
            ["A.x non-canonical", "0x" + nonCanonical.toString("hex")],
            ["511 bytes", good.proof.slice(0, -2)],
            ["513 bytes", good.proof + "00"],
            ["A = C", "0x" + b.subarray(384, 512).toString("hex") + b.subarray(128, 384).toString("hex") + b.subarray(384, 512).toString("hex")],
        ];
        for (const [label, proof] of cases) {
            expect(await call(proof, good.publicSignals), label).to.equal(false);
            expect(arkVerify({ proof, publicSignals: good.publicSignals }), label).to.equal(false);
        }
    });

    it("returns false for wrong, out-of-range or miscounted public inputs", async () => {
        const plus1 = good.publicSignals.slice();
        plus1[0] = (BigInt(plus1[0]) + 1n).toString();
        const plusR = good.publicSignals.slice();
        plusR[3] = (BigInt(plusR[3]) + R).toString(); // same value mod r: must be rejected, not reduced
        for (const [label, pubs] of [
            ["pub + 1", plus1],
            ["pub + r", plusR],
            ["too few", good.publicSignals.slice(0, 4)],
            ["too many", [...good.publicSignals, "0"]],
        ] as [string, string[]][]) {
            expect(await call(good.proof, pubs), label).to.equal(false);
            expect(arkVerify({ proof: good.proof, publicSignals: pubs }), label).to.equal(false);
        }
    });

    it("a failing pairing call costs bounded gas", async () => {
        // An off-curve A makes the pairing precompile fail; the verifier caps what it forwards.
        const gas = await verifier.verify.estimateGas(flip(good.proof, 127), good.publicSignals.map(toBytes32));
        console.log(`      gas with an invalid point: ${gas}`);
        expect(gas < 400000n).to.equal(true);
    });
});
