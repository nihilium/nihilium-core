import { expect } from "chai";
import { ethers } from "hardhat";
import { EVMDataStreamDualMerkleNonZK } from "../src/lib/data_stream/EVMDataStreamDualMerkleNonZK";
import { DataStreamFilePersistence } from "../src/lib/persistence/DataStreamFilePersistence";
import { createKeccakMerkelTree, toPaddedHex } from "../src/lib/utils";

/**
 * Proofs against a real contract and file persistence, for values whose round is no longer the latest.
 * Both bugs below showed the same way on a live stream: isProvable true, getProof "Index out of bounds: -1".
 */
describe("EVMDataStreamDualMerkleNonZK proofs of earlier rounds", () => {

    async function newStream(name: string, address?: string) {
        const signers = await ethers.getSigners();
        address ??= await (await (await ethers.getContractFactory("EmpheralDualMerkleTreeKeccak")).deploy(signers[0], 24)).getAddress();
        const persistence = new DataStreamFilePersistence(`./test_data/${name}_${Date.now()}`, createKeccakMerkelTree);
        // Publishing interval 0: every publishing tick closes a non-empty tree.
        const stream = new EVMDataStreamDualMerkleNonZK(name, persistence, address, signers[0], 0, 24, 1000);
        await stream.initialize();
        return { stream, persistence };
    }

    /** What the publishing interval does, run until nothing is left to anchor. */
    async function anchorAll(stream: EVMDataStreamDualMerkleNonZK) {
        for (let i = 0; i < 5; i++) await (stream as any).processGlobalTreeInsert();
    }

    /**
     * Value-tree leaf 0 is the zero leaf, so round i is line i - 1 of global_value.txt. The proof used
     * line i, i.e. the next round's timestamp and block hash: a round stayed provable only until the
     * next one was anchored.
     */
    it("proves a value after later rounds are anchored", async function () {
        this.timeout(120000);
        const { stream } = await newStream("rounds");
        const values = [toPaddedHex(2001n), toPaddedHex(2002n), toPaddedHex(2003n)];
        const proofs = [];
        for (const value of values) {
            await stream.postData([value]);
            await anchorAll(stream);
            proofs.push(await stream.getProof(value));
        }

        for (const [i, value] of values.entries()) {
            const proof = await stream.getProof(value);
            expect(proof.globalIndex).to.equal(proofs[i].globalIndex);
            expect(proof.timestamp).to.equal(proofs[i].timestamp);
            // `from` filters on the same per-round timestamp.
            expect((await stream.getProof(value, Number(proof.timestamp))).globalIndex).to.equal(proof.globalIndex);
        }
    });

    /**
     * The unseal chain proves a round in two steps: TopLevelMerkleProof walks globalProof up to a value-tree
     * root, and that root is passed as the leaf of a MerkleTreeProof over the dual tree. The dual leaf of a
     * round is the value-tree root recorded when the round was anchored, so globalProof has to be the path in
     * the tree as it was then. It was taken from the current tree instead, so a round stayed provable only
     * while it was the latest: once another round was anchored, the processor rejected a valid opening at
     * the dual-tree step ("Panic due to ASSERT_FALSE(1)").
     */
    it("chains an earlier round's value-tree root into its dual-tree proof", async function () {
        this.timeout(120000);
        const signers = await ethers.getSigners();
        const address = await (await (await ethers.getContractFactory("EmpheralDualMerkleTreeKeccak")).deploy(signers[0], 24)).getAddress();
        const { stream } = await newStream("chain", address);
        const topLevel = await (await ethers.getContractFactory("TopLevelMerkleProof")).deploy();
        const merkle = await (await ethers.getContractFactory("MerkleTreeProof")).deploy();
        const dualTree = await ethers.getContractAt("EmpheralDualMerkleTreeKeccak", address);
        const pathBytes = (els: any[]) => ethers.concat(els.map((e) => toPaddedHex(BigInt(e.toString()))));

        const values = [toPaddedHex(3001n), toPaddedHex(3002n), toPaddedHex(3003n)];
        for (const value of values) {
            await stream.postData([value]);
            await anchorAll(stream);
        }

        // Rounds 0 and 1 are no longer the latest; round 2 is.
        for (const value of values) {
            const p = await stream.getProof(value);
            const valueRoot = toPaddedHex(BigInt(p.globalProof.pathRoot.toString()));
            expect(valueRoot).to.equal(p.dualLeafValue);
            expect(await topLevel.verify(pathBytes(p.globalProof.pathElements), [
                valueRoot, toPaddedHex(BigInt(p.timestamp)), toPaddedHex(BigInt(p.localProof.pathRoot.toString())),
                toPaddedHex(BigInt(p.globalIndex)), toPaddedHex(BigInt(p.blockHash)),
            ])).to.equal(true);
            const dualRoot = toPaddedHex(BigInt(p.dualProof.pathRoot.toString()));
            expect(await merkle.verify(pathBytes(p.dualProof.pathElements), [
                dualRoot, valueRoot, toPaddedHex(BigInt(p.globalIndex)),
            ])).to.equal(true);
            expect(await dualTree.isKnownDualRoot(dualRoot)).to.equal(true);
        }
    });

    /**
     * A postData that was mid-write when the publishing tick closed the tree appended its leaf to the
     * closed tree's file after that file had been read for the insert. The round was anchored without the
     * leaf while the file kept it, so no value of that round could be proven.
     */
    it("does not append to a local tree after it was closed for publishing", async function () {
        this.timeout(120000);
        const { stream, persistence } = await newStream("late_append");
        const early = toPaddedHex(1001n);
        const late = toPaddedHex(1002n);
        await stream.postData([early]);

        // Hold the next leaf write while the publishing tick runs.
        const originalStore = persistence.storeLocalTreeLeaf.bind(persistence);
        let releaseWrite!: () => void;
        let writeEntered!: () => void;
        const writeHeld = new Promise<void>((r) => (releaseWrite = r));
        const entered = new Promise<void>((r) => (writeEntered = r));
        persistence.storeLocalTreeLeaf = async (g, l, leaf) => {
            writeEntered();
            await writeHeld;
            return originalStore(g, l, leaf);
        };
        const posting = stream.postData([late]);
        await entered;

        const anchoring = (stream as any).processGlobalTreeInsert();
        await new Promise((r) => setTimeout(r, 500));
        releaseWrite();
        await posting;
        await anchoring;
        persistence.storeLocalTreeLeaf = originalStore;

        await stream.postData([toPaddedHex(1003n)]);
        await anchorAll(stream);

        for (const value of [early, late]) {
            expect(await stream.isProvable(value)).to.equal(true);
            expect((await stream.getProof(value)).globalIndex).to.be.a("number");
        }
    });

    /**
     * Starting without local data rebuilds the rounds from chain events, which moves the anchored count
     * after the filling tree index was first set. Posts then went to local_tree_1, 2, ... and were
     * anchored as the chain's next rounds, so none of them could be proven.
     */
    it("posts into the chain's next round when started without local data", async function () {
        this.timeout(120000);
        const { stream: first } = await newStream("first");
        await first.postData([toPaddedHex(4001n)]);
        await anchorAll(first);

        const { stream } = await newStream("fresh", first.getAddress());
        await anchorAll(stream);
        const value = toPaddedHex(4002n);
        const [treeIndex] = await stream.postData([value]);
        expect(treeIndex).to.equal(stream.getGlobalTreeIndex());

        await anchorAll(stream);
        expect((await stream.getProof(value)).globalIndex).to.equal(treeIndex);
    });

    /** Concurrent postData calls used to pass the old lock together and record the same leaf index. */
    it("gives concurrent posts distinct leaf indices", async function () {
        this.timeout(120000);
        const { stream } = await newStream("concurrent");
        const values = [3001n, 3002n, 3003n, 3004n].map((v) => toPaddedHex(v));
        const results = await Promise.all(values.map((v) => stream.postData([v])));
        expect(new Set(results.map(([, localIndex]) => localIndex)).size).to.equal(values.length);

        await anchorAll(stream);
        for (const [i, value] of values.entries()) {
            const proof = await stream.getProof(value);
            expect([proof.globalIndex, proof.localIndex]).to.deep.equal([results[i][0], results[i][1]]);
        }
    });
});
