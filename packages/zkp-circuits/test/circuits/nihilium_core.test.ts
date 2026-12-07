// opening_proof (NihiliumCore(31, 8)) and hash_tie against the Rust reference (crypto-rs `circuit_inputs`): the
// public signals of an honest witness equal the Rust ones exactly and satisfy the R1CS; every input the protocol
// must refuse makes witness generation fail; tampered witnesses fail r1cs-check.
import * as crypto from "crypto";
import { expect } from "chai";
import { Harness, rs, expectWitnessFailure, FIELD_MODULUS, SUBGROUP_ORDER } from "../helpers/circuit";

const neg = (v: string) => ((FIELD_MODULUS - BigInt(v)) % FIELD_MODULUS).toString();
const randBits = (bits: number) => (BigInt("0x" + crypto.randomBytes(Math.ceil(bits / 8)).toString("hex")) >> BigInt(Math.ceil(bits / 8) * 8 - bits)).toString();
const MAX_VALUE = ((1n << 247n) - 1n).toString();

type Keypair = { sk: string; pk: [string, string] };
const keypair = (): Keypair => JSON.parse(rs.generate_keypair());

/** A processor's seal response and the client's values, as the clients assemble them. */
function sealRequest(signing: Keypair, he: Keypair, over: { inputAdd?: string; metadataRoot?: string } = {}) {
    const share = randBits(248);
    const original = rs.he_encrypt(share, he.pk[0], he.pk[1], [], false);
    const cpk = rs.base_mul(rs.random_scalar());
    const random = rs.random_scalar(), preimage = rs.random_scalar(), unsealRoot = rs.random_scalar();
    const metadataRoot = over.metadataRoot ?? randBits(247);
    const inputAdd = over.inputAdd ?? randBits(247);
    const c = JSON.parse(rs.seal_commitments(preimage, metadataRoot, unsealRoot));
    const m = rs.seal_message(original, cpk[0], cpk[1], c.severed, c.metadataCommit, c.unsealRootCommit, random);
    const signature = JSON.parse(rs.schnorr_sign(signing.sk, m));
    const request = { signingKey: signing.pk, signature, heKey: he.pk, original: JSON.parse(original), cpk, random, preimage, unsealRoot, metadataRoot, inputAdd };
    return { request, share, message: m };
}

/** The seal message recomputed from a circom input with the generic sponge (independent of `seal_message`). */
function messageOf(input: any): string {
    const sev = rs.poseidon2_hash("SEVERED_COMMIT", [input.severed_commit_preimage]);
    return rs.poseidon2_hash("SEAL_MESSAGE", [
        rs.poseidon2_hash("CT_POINTS", input.point_org),
        rs.poseidon2_hash("CT_EPHEMERAL", input.ephemeralKey_org),
        input.corresponding_public_key[0],
        input.corresponding_public_key[1],
        sev,
        rs.poseidon2_hash("METADATA_COMMIT", [input.metadata_root, input.severed_commit_preimage]),
        rs.poseidon2_hash("UNSEAL_ROOT_COMMIT", [input.unseal_condition_root, sev]),
        input.severed_random_value,
    ]);
}

/** Re-sign a (modified) input with the processor key, so only the property under test can make it fail. */
function resign(input: any, sk: string): any {
    const sig = JSON.parse(rs.schnorr_sign(sk, messageOf(input)));
    return { ...input, S: sig.s, R8x: sig.R[0], R8y: sig.R[1] };
}

describe("circom opening_proof == Rust circuit_inputs::opening_proof", function () {
    this.timeout(1200000);
    let h: Harness;
    let signing: Keypair, he: Keypair;
    let honest: { input: any; publicSignals: string[]; ciphertext: any; combinedKey: string[] };
    let honestWitness: bigint[];

    before(async () => {
        h = await Harness.loadBuilt("opening_proof");
        signing = keypair();
        he = keypair();
        const { request, message } = sealRequest(signing, he);
        honest = JSON.parse(rs.opening_proof_inputs(JSON.stringify(request)));
        expect(messageOf(honest.input)).to.equal(message);
        honestWitness = await h.witness(honest.input);
    });

    it("produces exactly the Rust public signals (11, in protocol order) and satisfies the R1CS", async () => {
        expect(Harness.publicSignals(honestWitness, 11)).to.deep.equal(honest.publicSignals);
        expect(h.r1csCheck(honestWitness)).to.equal(true);
        const hashes = JSON.parse(rs.hash_ciphertext(JSON.stringify(honest.ciphertext)));
        expect(honest.publicSignals[3]).to.equal(hashes.ephemeral);
        expect(honest.publicSignals[4]).to.equal(hashes.points);
        expect(honest.publicSignals.slice(5, 7)).to.deep.equal(signing.pk);
        expect(honest.publicSignals.slice(7, 9)).to.deep.equal(he.pk);
        expect(honest.publicSignals.slice(9, 11)).to.deep.equal(honest.combinedKey);
        expect(honest.publicSignals[0]).to.equal(rs.reveal_value(honest.input.severed_commit_preimage, honest.input.severed_random_value));
        expect(honest.publicSignals[2]).to.equal(rs.metadata_root_hash(honest.input.metadata_root));
    });

    it("the processor decrypts share + input_add + metadata_root, also at the 247-bit maxima", async () => {
        const solver = new rs.DlogSolver(16, 32);
        for (const over of [{}, { inputAdd: MAX_VALUE, metadataRoot: MAX_VALUE }]) {
            const { request, share } = sealRequest(signing, he, over);
            const out = JSON.parse(rs.opening_proof_inputs(JSON.stringify(request)));
            const w = await h.witness(out.input);
            expect(Harness.publicSignals(w, 11)).to.deep.equal(out.publicSignals);
            expect(h.r1csCheck(w)).to.equal(true);
            const total = BigInt(solver.decrypt(he.sk, JSON.stringify(out.ciphertext)));
            expect(total).to.equal(BigInt(share) + BigInt(request.inputAdd) + BigInt(request.metadataRoot));
            // and the combined key is cpk + input_add·G
            expect(out.combinedKey).to.deep.equal(JSON.parse(JSON.stringify(rs.point_add(request.cpk[0], request.cpk[1], ...rs.base_mul(request.inputAdd)))));
        }
        solver.free();
    });

    it("rejects a signature that does not cover the inputs, another signing key, and S + r", async () => {
        const i = honest.input;
        await expectWitnessFailure(h, { ...i, severed_random_value: (BigInt(i.severed_random_value) + 1n).toString() });
        await expectWitnessFailure(h, { ...i, unseal_condition_root: (BigInt(i.unseal_condition_root) + 1n).toString() });
        await expectWitnessFailure(h, { ...i, metadata_root: (BigInt(i.metadata_root) + 1n).toString() });
        const pts = [...i.point_org];
        pts[0] = honest.ciphertext.encrypted_messages[0][0];
        pts[1] = honest.ciphertext.encrypted_messages[0][1];
        await expectWitnessFailure(h, { ...i, point_org: pts });
        const other = keypair();
        await expectWitnessFailure(h, { ...i, Ax: other.pk[0], Ay: other.pk[1] });
        await expectWitnessFailure(h, resign({ ...i, Ax: other.pk[0], Ay: other.pk[1] }, signing.sk));
        await expectWitnessFailure(h, { ...i, S: (BigInt(i.S) + SUBGROUP_ORDER).toString() });
        // the re-signing helper itself produces accepted inputs
        const ok = await h.witness(resign({ ...i, severed_random_value: "7" }, signing.sk));
        expect(h.r1csCheck(ok)).to.equal(true);
    });

    it("rejects points outside the subgroup and identity keys, even when correctly signed", async () => {
        const i = honest.input;
        const plusT = (xs: string[], k: number) => xs.map((v, j) => (j === 2 * k || j === 2 * k + 1 ? neg(v) : v));
        for (const k of [0, 7]) {
            await expectWitnessFailure(h, resign({ ...i, point_org: plusT(i.point_org, k) }, signing.sk));
            await expectWitnessFailure(h, resign({ ...i, ephemeralKey_org: plusT(i.ephemeralKey_org, k) }, signing.sk));
        }
        await expectWitnessFailure(h, resign({ ...i, corresponding_public_key: i.corresponding_public_key.map(neg) }, signing.sk));
        await expectWitnessFailure(h, { ...i, publicKey: i.publicKey.map(neg) });
        await expectWitnessFailure(h, { ...i, publicKey: ["0", "1"] });
        await expectWitnessFailure(h, { ...i, publicKey: ["0", neg("1")] });
        await expectWitnessFailure(h, { ...i, Ax: "0", Ay: "1" });
        await expectWitnessFailure(h, { ...i, R8x: neg(i.R8x), R8y: neg(i.R8y) });
    });

    it("rejects input_add or metadata_root of 2^247 or more", async () => {
        const i = honest.input;
        const big = (1n << 247n).toString();
        await expectWitnessFailure(h, { ...i, input_add: big });
        await expectWitnessFailure(h, resign({ ...i, metadata_root: big }, signing.sk));
        // a field-wrapped split of the same sum is refused as well
        const sum = BigInt(i.input_add) + BigInt(i.metadata_root);
        await expectWitnessFailure(h, resign({ ...i, input_add: (sum + 5n).toString(), metadata_root: ((FIELD_MODULUS - 5n) % FIELD_MODULUS).toString() }, signing.sk));
        expect(() => rs.opening_proof_inputs(JSON.stringify({ ...sealRequest(signing, he).request, inputAdd: big }))).to.throw(/input_add/);
    });

    it("rejects tampered intermediate and output wires (r1cs-check)", () => {
        const w = honestWitness;
        const flip = (sig: string) => h.tamper(w, sig, 1n - h.get(w, sig));
        expect(h.r1csCheck(flip("addBits.out[5]"))).to.equal(false);
        expect(h.r1csCheck(flip("he.bits.out[0]"))).to.equal(false);
        expect(h.r1csCheck(h.tamper(w, "heCheck.qx", h.get(w, "heCheck.qx") + 1n))).to.equal(false);
        expect(h.r1csCheck(h.tamper(w, "cpkCheck.qy", FIELD_MODULUS - h.get(w, "cpkCheck.qy")))).to.equal(false);
        for (const k of [1, 4, 5, 9, 10]) {
            const t = w.slice();
            t[k] = (t[k] + 1n) % FIELD_MODULUS;
            expect(h.r1csCheck(t), `public signal ${k - 1}`).to.equal(false);
        }
    });
});

describe("circom hash_tie == Rust circuit_inputs::hash_tie", function () {
    this.timeout(600000);
    let h: Harness;

    before(async () => {
        h = await Harness.loadBuilt("hash_tie");
    });

    it("tied_hash is the low 248 bits of Sponge(HASH_TIE; pre_image), tied_value passes through", async () => {
        for (const pre of [rs.random_scalar(), "0", (FIELD_MODULUS - 1n).toString()]) {
            const value = rs.random_scalar();
            const w = await h.witness({ pre_image: pre, tied_value_input: value });
            const digest = rs.hash_tie_digest(pre);
            expect(Harness.publicSignals(w, 2)).to.deep.equal([digest, value]);
            expect(BigInt(digest) < 1n << 248n).to.equal(true);
            const full = BigInt(rs.poseidon2_hash("HASH_TIE", [pre]));
            expect(BigInt(digest)).to.equal(full & ((1n << 248n) - 1n));
            expect(h.r1csCheck(w)).to.equal(true);
        }
    });

    it("the truncation is unique: an aliased bit decomposition or a forged digest fails r1cs-check", async () => {
        const w = await h.witness({ pre_image: "12345", tied_value_input: "1" });
        const t = w.slice();
        t[1] = (t[1] + 1n) % FIELD_MODULUS;
        expect(h.r1csCheck(t)).to.equal(false);
        // flipping a high (discarded) bit alone breaks the recomposition into the sponge output
        const highBit = "bits.out[250]";
        if (h.symbols.has(`main.${highBit}`)) {
            expect(h.r1csCheck(h.tamper(w, highBit, 1n - h.get(w, highBit)))).to.equal(false);
        }
    });
});
