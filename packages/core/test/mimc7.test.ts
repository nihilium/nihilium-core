import { expect } from "chai";
import { mimc7Hash, FR_ORDER } from "../src/lib/mimc7";
import { ZERO, createMimcMerkelTree, treeHasher } from "../src/lib/utils";

/**
 * `src/lib/mimc7.ts` replaces circomlibjs's GPL `buildMimc7()`. The Merkle roots these hashes
 * produce are committed on-chain, so the replacement is checked against the reference on fixed
 * vectors and against the historical `ZERO` constant the existing trees are rooted in.
 *
 * Expected values were captured from `circomlibjs.buildMimc7()` before the migration.
 */
const VECTORS: Array<[string, string, string]> = [
    ["42", "42", "7507787612525723758659662260399184323980001748885802124580171315331567144978"],
    ["0", "0", "11730251359286723731141466095709901450170369094578288842486979042586033922425"],
    ["1", "2", "10594780656576967754230020536574539122676596303354946869887184401991294982664"],
    ["12345678901234567890", "987654321", "18924840239506719141780137383651384227902370925211058592740701179274922009198"],
    [
        "21888242871839275222246405745257275088548364400416034343698204186575808495616",
        "21888242871839275222246405745257275088548364400416034343698204186575808495616",
        "6971057850928595412720264305920297453281248441439098209626672841132304128698",
    ],
    [
        "21888242871839275222246405745257275088548364400416034343698204186575808495616",
        "0",
        "4664475646327377862961796881776103845487084034023211145221745907673012891407",
    ],
    [
        "0",
        "21888242871839275222246405745257275088548364400416034343698204186575808495616",
        "7975592137922624180488795752400120645308775741054248933365703142251535417900",
    ],
];

describe("mimc7", () => {
    it("matches circomlibjs on fixed vectors", () => {
        for (const [left, right, expected] of VECTORS) {
            expect(mimc7Hash(BigInt(left), BigInt(right)).toString(), `${left},${right}`).to.equal(expected);
        }
    });

    it("reproduces the ZERO constant the MiMC trees are rooted in", () => {
        expect(mimc7Hash(42n, 42n)).to.equal(ZERO);
    });

    it("reduces inputs into the scalar field", () => {
        expect(mimc7Hash(FR_ORDER, 0n)).to.equal(mimc7Hash(0n, 0n));
        expect(mimc7Hash(-1n, 5n)).to.equal(mimc7Hash(FR_ORDER - 1n, 5n));
        // chai's comparison assertions reject BigInt, so compare explicitly.
        for (const [, , out] of VECTORS) expect(BigInt(out) < FR_ORDER, `${out} >= r`).to.equal(true);
    });

    it("is not symmetric — the right input is the key, not a second coordinate", () => {
        expect(mimc7Hash(1n, 2n)).to.not.equal(mimc7Hash(2n, 1n));
    });

    it("createMimcMerkelTree roots and proves exactly as the circomlibjs-backed tree did", async () => {
        const leaves = ["1", "2", "3", "4"].map(l => mimc7Hash(BigInt(l), 0n).toString());
        const tree = await createMimcMerkelTree(4, leaves);
        // Root and witness captured from a fixed-merkle-tree built with circomlibjs's hasher and the
        // same ZERO padding element.
        expect(tree.root.toString()).to.equal("17798134011358385077923469941963110564194875062114801966264659896150243204780");
        expect(tree.path(2).pathElements.map(String)).to.deep.equal([
            "18872899160828725420417249575855635219596094273179620879807297096269006222192",
            "495903858022690516714282453544611554672953745148477403745638227218870367145",
            "427786412209092052989452374805399457088419572891170216628295933750658863658",
            "1645735553643686547983228162787527712480656796848918244528741269875781392641",
        ]);
        // `treeHasher` is exported and reassigned by createMimcMerkelTree; callers use it afterwards
        expect(BigInt(treeHasher(7n, 3n))).to.equal(mimc7Hash(7n, 3n));
    });
});
