// The TypeScript wrapper (src/utils/tools.ts) over crypto-rs: golden vectors, round trips, rejection of invalid
// points, and one full opening proof (Rust input builder -> arkworks wasm prover -> crypto-rs verifier) as the
// processor and client run it.
import * as fs from "fs";
import * as path from "path";
import { expect } from "chai";
import * as t from "../src/utils/tools";
import { hashTools } from "../src/utils/tools";
import { WrappedCircomCircuit } from "../src/circom-wrapper";
import { REPO_ROOT, PKG_DIR, Harness } from "./helpers/circuit";

const vec = (name: string) => JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "params/vectors", name), "utf8"));
const P = (p: string[]): t.Point => [BigInt(p[0]), BigInt(p[1])];

describe("cryptoTools (crypto-rs wrapper)", function () {
    this.timeout(600000);

    it("exposes the active suite", () => {
        expect(t.SUITE_NAME).to.equal("NIH-BLS12381-BANDERSNATCH-P2T3-v1");
        expect(t.FIELD_MODULUS).to.equal(52435875175126190479447740508185965837690552500527637822603658699938581184513n);
        expect(t.SUBGROUP_ORDER.toString(2).length).to.equal(253);
        expect(t.VALUE_BITS).to.equal(247);
        expect(t.isValidPoint(t.GENERATOR)).to.equal(true);
    });

    it("key derivation, sponge and Schnorr match the golden vectors", () => {
        for (const c of vec("keyderiv.json").cases) {
            expect(t.deriveKeypair(c.secret, "he")).to.deep.equal({ privKey: BigInt(c.he_sk), pubKey: P(c.he_pk) });
            expect(t.deriveSigningPublicKey(c.secret)).to.deep.equal(P(c.signing_pk));
        }
        for (const s of vec("poseidon2.json").sponge) {
            expect(hashTools.hash(String(s.domain), s.inputs).toString()).to.equal(s.output);
        }
        for (const c of vec("schnorr.json").cases) {
            const sig = { R: P(c.R), s: BigInt(c.s) };
            expect(t.schnorrVerify(P(c.pk), BigInt(c.m), sig)).to.equal(true);
            expect(t.schnorrVerify(P(c.pk), BigInt(c.m) + 1n, sig)).to.equal(false);
            expect(t.schnorrVerify(P(c.pk), BigInt(c.m), { ...sig, s: sig.s + t.SUBGROUP_ORDER })).to.equal(false);
        }
        expect(() => t.deriveKeypair("0x1234", "he")).to.throw(); // secrets need at least 16 bytes
    });

    it("HE: golden ciphertexts, homomorphic addition and decryption", () => {
        const v = vec("elgamal.json");
        for (const c of v.cases) {
            const ct = t.HEEncrypt(BigInt(c.message), P(v.pk), c.nonces.map(BigInt));
            expect(ct.encrypted_messages).to.deep.equal(c.encrypted_messages.map(P));
            expect(ct.ephemeral_keys).to.deep.equal(c.ephemeral_keys.map(P));
            expect(t.HEDecrypt(BigInt(v.sk), ct)).to.equal(BigInt(c.message));
        }
        const kp = t.generateKeypair();
        const a = (1n << 248n) - 1n, b = t.generateRandom248BitNumber();
        const sum = t.HEAdd(t.HEEncrypt(a, kp.pubKey), t.HEEncrypt(b, kp.pubKey));
        expect(t.HEDecrypt(kp.privKey, sum)).to.equal(a + b);
        expect(t.HEDecrypt(kp.privKey, t.HERerandomize(sum, kp.pubKey))).to.equal(a + b);
        expect(t.combineChunksWithCarry(t.splitLargeNumber(b))).to.equal(b);
        expect(() => t.HEEncrypt(1n << 248n, kp.pubKey)).to.throw();
        const flat = t.ciphertextToFlat(sum);
        expect(t.ciphertextFromFlat(flat.cyphertexts, flat.empheral_keys)).to.deep.equal(sum);
    });

    it("ECIES: golden blobs decrypt; tampering and the wrong key are refused", () => {
        const v = vec("ecies.json");
        for (const c of v.cases) {
            expect(Buffer.from(t.eciesDecrypt(BigInt(v.sk), c.blob)).toString("hex")).to.equal(c.plaintext);
        }
        const kp = t.generateKeypair();
        const secret = t.generateRandom248BitNumber();
        const blob = t.eciesEncryptBigInt(kp.pubKey, secret);
        expect(blob.alg).to.equal("ECIES-BANDERSNATCH-HKDF256-AES256GCM");
        expect(t.eciesDecryptBigInt(kp.privKey, blob)).to.equal(secret);
        expect(() => t.eciesDecryptBigInt(kp.privKey + 1n, blob)).to.throw();
        expect(() => t.eciesDecryptBigInt(kp.privKey, { ...blob, ct: blob.ct.slice(0, -2) + (blob.ct.endsWith("00") ? "01" : "00") })).to.throw();
    });

    it("refuses points outside the prime-order subgroup everywhere", () => {
        const c = vec("curve.json");
        const bad: t.Point[] = [...c.non_subgroup.map(P), P(c.off_curve)];
        for (const p of bad) {
            expect(t.isValidPoint(p)).to.equal(false);
            expect(() => t.HEEncrypt(5n, p)).to.throw();
            expect(() => t.eciesEncrypt(p, new Uint8Array([1]))).to.throw();
            expect(() => t.addPoints(p, t.GENERATOR)).to.throw();
        }
        expect(() => t.HEEncrypt(5n, [0n, 1n])).to.throw(); // identity HE key
    });

    it("hash helpers agree with the generic sponge", () => {
        const [pre, meta, root, rnd] = [1n, 2n, 3n, 4n].map(() => t.generateRandom248BitNumber());
        const c = hashTools.sealCommitments(pre, meta, root);
        expect(c.severed).to.equal(hashTools.hash("SEVERED_COMMIT", [pre]));
        expect(c.metadataCommit).to.equal(hashTools.hash("METADATA_COMMIT", [meta, pre]));
        expect(c.unsealRootCommit).to.equal(hashTools.hash("UNSEAL_ROOT_COMMIT", [root, c.severed]));
        expect(hashTools.revealValue(pre, rnd)).to.equal(hashTools.hash("REVEAL_VALUE", [pre, rnd]));
        expect(hashTools.metadataRootHash(meta)).to.equal(hashTools.hash("METADATA_ROOT", [meta]));
        expect(hashTools.hashTieDigest(pre)).to.equal(hashTools.hash("HASH_TIE", [pre]) & ((1n << 248n) - 1n));
        const ct = t.HEEncrypt(7n, t.generateKeypair().pubKey);
        const h = hashTools.hashCiphertext(ct);
        expect(h.points).to.equal(hashTools.hash("CT_POINTS", ct.encrypted_messages.flat()));
        expect(h.ephemeral).to.equal(hashTools.hash("CT_EPHEMERAL", ct.ephemeral_keys.flat()));
        expect(() => hashTools.hash("SEVERED_COMMIT", [t.FIELD_MODULUS])).to.throw(); // non-canonical input
    });

    it("an opening proof built from a processor seal response proves and verifies", async () => {
        // processor side
        const signing = t.generateKeypair(), he = t.generateKeypair();
        const share = t.generateRandom248BitNumber();
        const original = t.HEEncrypt(share, he.pubKey);
        const cpk = t.mulBase(share);
        const random = t.generateRandom248BitNumber();
        // client side commitments
        const preimage = t.generateRandom248BitNumber(), unsealRoot = t.generateRandom248BitNumber();
        const metadataRoot = t.shrinkToBits(t.generateRandom248BitNumber(), t.VALUE_BITS);
        const commitments = hashTools.sealCommitments(preimage, metadataRoot, unsealRoot);
        const signature = t.schnorrSign(signing.privKey, hashTools.sealMessage(original, cpk, commitments, random));
        // client: inputs, proof
        const inputAdd = t.shrinkToBits(t.generateRandom248BitNumber(), t.VALUE_BITS);
        const inputs = t.openingProofInputs({ signingKey: signing.pubKey, signature, heKey: he.pubKey, original, cpk, random, preimage, unsealRoot, metadataRoot, inputAdd });
        await Harness.loadBuilt("opening_proof"); // builds the circuit and keys if needed
        const circuit = WrappedCircomCircuit.fromLocalDir(path.join(PKG_DIR, "circom-circuits/build/opening_proof"), "opening_proof");
        const proof = await circuit.generateProof({ input: inputs.input });
        expect(proof.publicSignals.map(BigInt)).to.deep.equal(inputs.publicSignals);
        expect(await circuit.verifyProof(proof)).to.equal(true);
        // the processor's unseal checks: ciphertext hashes and its own keys in the public signals
        const h = hashTools.hashCiphertext(inputs.ciphertext);
        expect(BigInt(proof.publicSignals[4])).to.equal(h.points);
        expect(BigInt(proof.publicSignals[3])).to.equal(h.ephemeral);
        // unseal: the processor decrypts, the client removes the metadata root, and gets the combined key's scalar
        const composite = t.HEDecrypt(he.privKey, inputs.ciphertext) - metadataRoot;
        expect(t.mulBase(composite)).to.deep.equal(inputs.combinedKey);
        expect(inputs.combinedKey).to.deep.equal([BigInt(proof.publicSignals[9]), BigInt(proof.publicSignals[10])]);
    });
});
