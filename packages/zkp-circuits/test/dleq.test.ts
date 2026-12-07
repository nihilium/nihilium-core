import { expect } from "chai";
import { generateRandom248BitNumber, mulBase, mulPoint, addPoints, pointToHex, type Point } from "../src/utils/tools";
import { provePartialDecryption, attributePartialDecryption, attributeCombinedPartial, type SerializedPartial } from "../src/utils/dleq";

const rand = () => generateRandom248BitNumber();

describe("DLEQ partial-decryption attribution (crypto-rs)", () => {
    describe("single-key partial", () => {
        let sk: bigint, pk: Point, ek: Point, partial: SerializedPartial;

        beforeEach(() => {
            sk = rand();
            pk = mulBase(sk);
            ek = mulBase(rand()); // a ciphertext ephemeral r·G
            partial = provePartialDecryption(sk, ek);
        });

        it("attributes an honest partial to its public key, and D = sk·ek", () => {
            expect(attributePartialDecryption(pk, ek, partial)).to.equal(true);
            expect(partial.D).to.equal(pointToHex(mulPoint(ek, sk)));
        });

        it("rejects a wrong public key or a wrong ephemeral", () => {
            expect(attributePartialDecryption(mulBase(rand()), ek, partial)).to.equal(false);
            expect(attributePartialDecryption(pk, mulBase(rand()), partial)).to.equal(false);
        });

        it("rejects a tampered D, c or z, and malformed fields", () => {
            expect(attributePartialDecryption(pk, ek, { ...partial, D: pointToHex(mulPoint(ek, rand())) })).to.equal(false);
            expect(attributePartialDecryption(pk, ek, { ...partial, z: (BigInt(partial.z) + 1n).toString() })).to.equal(false);
            expect(attributePartialDecryption(pk, ek, { ...partial, c: (BigInt(partial.c) + 1n).toString() })).to.equal(false);
            expect(attributePartialDecryption(pk, ek, { ...partial, D: "0x1234" })).to.equal(false);
        });

        it("survives a JSON round trip", () => {
            expect(attributePartialDecryption(pk, ek, JSON.parse(JSON.stringify(partial)))).to.equal(true);
        });
    });

    describe('composite "4 and 1" partial (a lane combining 5 keys)', () => {
        let sks: bigint[], pks: Point[], ek: Point, S: Point, pk4: Point;
        let partial4: SerializedPartial, partial1: SerializedPartial;

        before(() => {
            sks = Array.from({ length: 5 }, rand);
            pks = sks.map(mulBase);
            const r = rand();
            ek = mulBase(r);
            S = mulPoint(pks.reduce(addPoints), r);
            pk4 = pks.slice(0, 4).reduce(addPoints);
            partial4 = provePartialDecryption(sks[0] + sks[1] + sks[2] + sks[3], ek);
            partial1 = provePartialDecryption(sks[4], ek);
        });

        it("attributes each partial to its key set, and not to the other", () => {
            expect(attributePartialDecryption(pk4, ek, partial4)).to.equal(true);
            expect(attributePartialDecryption(pks[4], ek, partial1)).to.equal(true);
            expect(attributePartialDecryption(pks[4], ek, partial4)).to.equal(false);
            expect(attributePartialDecryption(pk4, ek, partial1)).to.equal(false);
        });

        it("the two partials add up to the full shared secret", () => {
            const D4 = mulPoint(ek, sks[0] + sks[1] + sks[2] + sks[3]);
            expect(pointToHex(addPoints(D4, mulPoint(ek, sks[4])))).to.equal(pointToHex(S));
            expect(partial4.D).to.equal(pointToHex(D4));
        });
    });

    describe("recovering which subset produced a combined partial", () => {
        let sks: bigint[], pks: Point[], ek: Point;

        beforeEach(() => {
            sks = Array.from({ length: 5 }, rand);
            pks = sks.map(mulBase);
            ek = mulBase(rand());
        });

        it("recovers the exact subset", () => {
            const subset = [0, 2, 4];
            const partial = provePartialDecryption(subset.reduce((a, i) => a + sks[i], 0n), ek);
            expect(attributeCombinedPartial(pks, ek, partial)).to.deep.equal(subset);
        });

        it("attributes a single-key partial to one operator", () => {
            expect(attributeCombinedPartial(pks, ek, provePartialDecryption(sks[1], ek))).to.deep.equal([1]);
        });

        it("returns null for a partial masked with a non-registered key, and refuses too many candidates", () => {
            expect(attributeCombinedPartial(pks, ek, provePartialDecryption(sks[0] + sks[3] + rand(), ek))).to.equal(null);
            expect(() => attributeCombinedPartial(pks, ek, provePartialDecryption(sks[0], ek), 1, 4)).to.throw(/max_candidates/);
        });
    });
});
