import { expect } from "chai";
import { generateRandom248BitNumber, mulBase } from "../src/utils/tools";
import { FDTEncrypt, FDTDecrypt, type FDTSealedPackage } from "../src/utils/dte_hard";

const configs = [
    { n: 6, k: 3, m: 4 },
    { n: 5, k: 5, m: 3 },
    { n: 4, k: 3, m: 1 },
];

const shuffle = <T>(xs: T[]) => [...xs].sort(() => Math.random() - 0.5);

function binomial(n: number, k: number): number {
    let result = 1;
    for (let i = 0; i < k; i++) result = (result * (n - i)) / (i + 1);
    return Math.round(result);
}

describe("FDT combinatorial threshold, search width m (crypto-rs)", () => {
    for (const { n, k, m } of configs) {
        describe(`n=${n} k=${k} m=${m}`, () => {
            let privateKeys: bigint[];
            let message: bigint;
            let sealed: FDTSealedPackage;

            before(() => {
                privateKeys = Array.from({ length: n }, () => generateRandom248BitNumber());
                message = generateRandom248BitNumber();
                sealed = FDTEncrypt(message, privateKeys.map(mulBase), k, m);
            });

            it(`seals C(${n},${k}) combinations of m lanes per member`, () => {
                expect(Object.keys(sealed.combinations).length).to.equal(binomial(n, k));
                expect(sealed.m).to.equal(m);
                expect(sealed.threshold).to.equal(k);
                for (const seal of Object.values(sealed.combinations)) {
                    expect(seal.lanes.length).to.equal(k);
                    for (const lanes of seal.lanes) expect(lanes.length).to.equal(m);
                }
            });

            it("any qualifying k-subset recovers the message", () => {
                expect(FDTDecrypt(shuffle(privateKeys).slice(0, k), sealed)).to.equal(message.toString());
                expect(FDTDecrypt(shuffle(privateKeys).slice(0, k), sealed)).to.equal(message.toString());
            });

            it("rejects a below-threshold subset and a subset with an outside key", () => {
                const q = shuffle(privateKeys).slice(0, k);
                expect(() => FDTDecrypt(q.slice(0, k - 1), sealed)).to.throw();
                expect(() => FDTDecrypt([...q.slice(0, k - 1), generateRandom248BitNumber()], sealed)).to.throw();
            });

            it("a modified payload fails authentication instead of returning garbage", () => {
                const tampered: FDTSealedPackage = JSON.parse(JSON.stringify(sealed));
                for (const seal of Object.values(tampered.combinations)) {
                    const ct = seal.payload.ct;
                    seal.payload.ct = ct.slice(0, -2) + (ct.endsWith("00") ? "01" : "00");
                }
                expect(() => FDTDecrypt(shuffle(privateKeys).slice(0, k), tampered)).to.throw();
            });
        });
    }
});
