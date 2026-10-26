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

    async function newStream(name: string) {
        const signers = await ethers.getSigners();
        const contract = await (await ethers.getContractFactory("EmpheralDualMerkleTreeKeccak")).deploy(signers[0], 24);
        const persistence = new DataStreamFilePersistence(`./test_data/${name}_${Date.now()}`, createKeccakMerkelTree);
        // Publishing interval 0: every publishing tick closes a non-empty tree.
        const stream = new EVMDataStreamDualMerkleNonZK(name, persistence, await contract.getAddress(), signers[0], 0, 24, 1000);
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
