// The TypeScript wrapper (src/utils/tools.ts) over crypto-rs: golden vectors of the sponge, the hash-tie digest,
// and one full hash_tie proof (digest -> arkworks wasm prover -> crypto-rs verifier) as the clients run it.
import * as fs from "fs";
import * as path from "path";
import { expect } from "chai";
import * as t from "../src/utils/tools";
import { hashTools } from "../src/utils/tools";
import { WrappedCircomCircuit } from "../src/circom-wrapper";
import { REPO_ROOT, PKG_DIR, Harness } from "./helpers/circuit";

const vec = (name: string) => JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "params/vectors", name), "utf8"));

describe("cryptoTools (crypto-rs wrapper)", function () {
    this.timeout(600000);

    it("exposes the active suite", () => {
        expect(t.SUITE_NAME).to.equal("NIH-BLS12381-BANDERSNATCH-P2T3-v1");
        expect(t.FIELD_MODULUS).to.equal(52435875175126190479447740508185965837690552500527637822603658699938581184513n);
    });

    it("no longer exposes Bandersnatch keys, points or the registry proof of possession", () => {
        const gone = [
            "deriveKeypair", "deriveHEPublicKey", "deriveSigningPublicKey", "generateKeypair", "keypairFromScalar",
            "proveKeyPossession", "REGISTRY_KEY_TYPE", "isValidPoint", "assertValidPoint", "mulBase", "mulPoint",
            "addPoints", "negPoint", "pointToHex", "pointFromHex", "privateScalarToPubKey", "randomScalar",
            "SUBGROUP_ORDER", "GENERATOR",
        ];
        for (const name of gone) expect(t, name).to.not.have.property(name);
    });

    it("the sponge matches the golden vectors", () => {
        for (const s of vec("poseidon2.json").sponge) {
            expect(hashTools.hash(String(s.domain), s.inputs).toString()).to.equal(s.output);
        }
    });

    it("hash helpers agree with the generic sponge", () => {
        const pre = t.generateRandom248BitNumber();
        expect(hashTools.hashTieDigest(pre)).to.equal(hashTools.hash("HASH_TIE", [pre]) & ((1n << 248n) - 1n));
        expect(() => hashTools.hash("HASH_TIE", [t.FIELD_MODULUS])).to.throw(); // non-canonical input
    });

    it("a hash_tie proof built from the digest helper proves and verifies", async () => {
        const preimage = t.generateRandom248BitNumber(), tied = t.generateRandom248BitNumber();
        await Harness.loadBuilt("hash_tie"); // builds the circuit and keys if needed
        const circuit = WrappedCircomCircuit.fromLocalDir(path.join(PKG_DIR, "circom-circuits/build/hash_tie"), "hash_tie");
        const proof = await circuit.generateProof({ input: { pre_image: preimage.toString(), tied_value_input: tied.toString() } });
        expect(proof.publicSignals.map(BigInt)).to.deep.equal([hashTools.hashTieDigest(preimage), tied]);
        expect(await circuit.verifyProof(proof)).to.equal(true);
    });
});
