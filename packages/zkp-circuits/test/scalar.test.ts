import { expect } from "chai";
import * as ff from "ffjavascript";
import { fromRprLE, leBuff2int, shr, stringifyBigInts, unstringifyBigInts } from "../src/utils/scalar";
import { deriveHEKeyScalar, deriveHEPublicKey, formatPrivKeyForBabyJub, genPubKey, bigInt2Buffer, createNobleBlakeHash, pruneBuffer } from "../src/utils/tools";

/**
 * The helpers in `src/utils/scalar.ts` replace GPL ffjavascript functions that derive
 * consensus-critical scalars. Every one of them is checked against the reference here, and the
 * derived BabyJub scalars/public keys are pinned to golden vectors so a future refactor cannot
 * silently rotate the HE keys that existing ciphertexts and registry entries depend on.
 */

function randomBytes(n: number): Buffer {
    const b = Buffer.alloc(n);
    for (let i = 0; i < n; i++) b[i] = Math.floor(Math.random() * 256);
    return b;
}

describe("scalar helpers (ffjavascript replacements)", function () {
    it("leBuff2int matches ff.utils.leBuff2int", function () {
        for (const len of [0, 1, 2, 3, 4, 5, 7, 8, 16, 31, 32, 64]) {
            const buff = randomBytes(len);
            expect(leBuff2int(buff)).to.equal(ff.utils.leBuff2int(buff), `length ${len}`);
        }
        expect(leBuff2int(Buffer.from([0x01, 0x02, 0x03, 0x04]))).to.equal(0x04030201n);
    });

    it("fromRprLE matches ff.Scalar.fromRprLE", function () {
        const buff = randomBytes(64);
        for (const [start, len] of [[0, 32], [0, 64], [4, 8], [8, 32], [16, 4]] as const) {
            expect(fromRprLE(buff, start, len)).to.equal((ff.Scalar as any).fromRprLE(buff, start, len), `start ${start} len ${len}`);
        }
    });

    it("shr matches ff.Scalar.shr", function () {
        for (let i = 0; i < 20; i++) {
            const v = BigInt("0x" + randomBytes(32).toString("hex"));
            const bits = i % 64;
            expect(shr(v, bits)).to.equal((ff.Scalar as any).shr(v, bits));
        }
    });

    it("stringifyBigInts matches ff.utils.stringifyBigInts", function () {
        const cases: any[] = [
            1n,
            [1n, 2n, "3", true].slice(0, 4),
            { a: 123456789012345678901234567890n, b: [1n, { c: 2n }], d: "text", e: false, f: 3.5 },
            new Uint8Array([1, 2, 3, 4]),
            "not a number",
            7,
        ];
        // The Uint8Array case returns a BigInt in both implementations, so the replacer is needed.
        const norm = (v: any) => JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? `b:${x}` : x));
        for (const c of cases) {
            expect(norm(stringifyBigInts(c))).to.equal(norm((ff.utils as any).stringifyBigInts(c)));
        }
    });

    it("unstringifyBigInts matches ff.utils.unstringifyBigInts", function () {
        const cases: any[] = [
            "123",
            "0xdeadbeef",
            "1.5",
            "abc",
            { a: "12", b: ["0xff", { c: "0" }], d: null, e: true },
            [null, "9"],
        ];
        const norm = (v: any) => JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? x.toString() : x));
        for (const c of cases) {
            expect(norm(unstringifyBigInts(c))).to.equal(norm((ff.utils as any).unstringifyBigInts(c)));
        }
    });

    it("null passes through stringifyBigInts instead of throwing (the one intended difference)", function () {
        expect(() => (ff.utils as any).stringifyBigInts(null)).to.throw();
        expect(stringifyBigInts(null)).to.equal(null);
    });
});

describe("BabyJub key derivation is unchanged by the ffjavascript removal", function () {
    // Reference derivation written directly against ffjavascript, i.e. exactly what this code did
    // before the migration.
    function refFormatPrivKeyForBabyJub(privKey: bigint): bigint {
        const sBuff = pruneBuffer(Buffer.from(createNobleBlakeHash(bigInt2Buffer(privKey)).slice(0, 32)));
        return ff.Scalar.shr(ff.utils.leBuff2int(sBuff), 3);
    }

    const keys = [
        "0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
        "0x0000000000000000000000000000000000000000000000000000000000000001",
        "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ];

    it("formatPrivKeyForBabyJub matches the ffjavascript derivation", function () {
        for (const hex of keys) {
            const priv = BigInt(hex);
            expect(formatPrivKeyForBabyJub(priv)).to.equal(refFormatPrivKeyForBabyJub(priv), hex);
            expect(deriveHEKeyScalar(hex)).to.equal(refFormatPrivKeyForBabyJub(priv), hex);
        }
    });

    it("derived scalars and public keys are pinned", function () {
        // Golden values captured from the pre-migration ffjavascript derivation. If these move,
        // existing ciphertexts, registry key commitments and Processor-side checks break.
        const golden: Record<string, { scalar: string; pub: [string, string] }> = {
            "0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20": {
                scalar: "5673654611509827982087722258930708183666944391627994544867583917716217234376",
                pub: ["16509151293532722556759982370374796942885057036945481998414731485065003654313",
                      "18384459618492578483340864536953421006423407416794060726448480781808010167257"],
            },
            "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80": {
                scalar: "4569518226116556699656555125725936402613588889527237183062319940359813840686",
                pub: ["3464296835585366933899903721563184660644618238121010980467840781208235176908",
                      "10656540207882227796523174349678130153594197591209002754242583074301126627606"],
            },
            "0x0000000000000000000000000000000000000000000000000000000000000001": {
                scalar: "5724262464889120682304983675913918460412664338866090405721021373973669823165",
                pub: ["13798272325923186701075457082535296995669048034964603849135743637114900322767",
                      "14272307495278746040487091598823742007196467013373283616962470235138931346640"],
            },
            "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": {
                scalar: "3753587738467354954126950621777809669418704263171149472684311703941094083479",
                pub: ["14175842613792608839887311486691282161452479261344697090792322852495383453199",
                      "8667072740518129218508855705164991685493149404906478938537035333896106152679"],
            },
        };
        for (const [hex, expected] of Object.entries(golden)) {
            expect(deriveHEKeyScalar(hex).toString(), hex).to.equal(expected.scalar);
            expect(deriveHEPublicKey(hex).map(String), hex).to.deep.equal(expected.pub);
            expect(genPubKey(BigInt(hex)).toAffine(), hex).to.deep.equal({ x: BigInt(expected.pub[0]), y: BigInt(expected.pub[1]) });
        }
    });
});
