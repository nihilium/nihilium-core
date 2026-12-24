import { HexString } from "../../types/protocol/common";
import { MerkleTree, ProofPath, Element } from 'fixed-merkle-tree'
import { IDualDataStream, DualProofResult, DualLatestGlobalLeafProofResult } from "./types";
import { toPaddedHex, keccakTreeHasher, createKeccakMerkelTree, signDataInsertRequestJWT, ZERO_KECCAK } from "../utils";

import { GlobalLeafEntry, IDataStreamPersistence, OnChainPublishingState } from "../persistence/types";
import { Signer } from "ethers";

import { cryptoTools } from "@nihilium-pq/zkp-circuits";
import { EmpheralDualMerkleTreeWrapper } from "../contract_wrappers/EmpheralDualMerkleTreeWrapper";


/**
 * Data stream backed by the dual Merkle tree contract.
 *
 * The value tree is identical to EVMDataStreamNonZK: each leaf is
 *   keccak(subtreeRoot, keccak(timestamp, blockHash))
 *
 * The dual tree accumulates value-tree roots as its leaves (raw, no extra
 * hashing). This lets callers prove a historical value-tree root was ever
 * a valid state using only the current dual root.
 *
 * getProof() returns [dualProof, globalProof, localProof, timestamp, globalIndex, localIndex, blockHash]
 */
export class EVMDataStreamDualMerkleNonZK implements IDualDataStream {
    private id: string;
    private merkleTree: MerkleTree;
    private globalValueTree: MerkleTree;
    private globalDualTree: MerkleTree;
    private globalLeafTimestamps: Map<string, number>;
    private globalLeafBlockHashes: Map<string, string>;
    // Same data as the two maps above, but positional: entry i is round i + 1 (round 0 is the zero leaf).
    // Needed to answer "when was round i anchored" for a specific occurrence of a value.
    private globalLeafEntries: GlobalLeafEntry[];
    private depth: number;
    private signer: Signer;
    private persistence: IDataStreamPersistence;
    private global_evm_merkle_tree: EmpheralDualMerkleTreeWrapper;
    private publishing_interval_in_seconds: number;

    private lastKnownTimestamp: number = 0;
    private max_local_tree_elements: number = 50;
    private global_tree_address: string;
    private forced_publication_interval_in_seconds: number = -1;
    private on_chain_publishing_state: OnChainPublishingState = {
        processing_local_tree: -1,
        local_trees_to_process: []
    }
    // Serializes everything that touches the tree postData is filling: postData itself, closing it and
    // reloading it. Without it a leaf could be appended to a tree that was already closed and read for its
    // insert, so the file no longer matched the anchored root and every proof of that round failed.
    private treeLock: Promise<void> = Promise.resolve();
    // Global index of the tree postData is filling. Kept explicitly rather than derived from the anchored
    // count plus the queue length, which is briefly one too high while a finished insert is being recorded.
    private fillingTreeIndex: number = 0;
    // Failed inserts are retried from the publishing interval with exponential backoff instead of in a loop.
    private insertInFlight: boolean = false;
    private insertFailures: number = 0;
    private nextInsertAttemptAt: number = 0;
    private static readonly MAX_INSERT_BACKOFF_MS = 5 * 60 * 1000;

    constructor(
        id: string,
        persistence: IDataStreamPersistence,
        global_tree_address: string,
        signer: Signer,
        publishing_interval_in_seconds: number = 10,
        depth: number = 24,
        max_local_tree_elements: number = -1,
        forced_publication_interval_in_seconds: number = -1
    ) {
        this.depth = depth
        this.id = id
        this.persistence = persistence
        this.merkleTree = new MerkleTree(depth, [])
        this.globalValueTree = new MerkleTree(depth, [])
        this.globalDualTree = new MerkleTree(depth, [])
        this.globalLeafTimestamps = new Map<string, number>()
        this.globalLeafBlockHashes = new Map<string, string>()
        this.globalLeafEntries = []
        this.max_local_tree_elements = max_local_tree_elements > 0 ? max_local_tree_elements : (2 ** depth - 1) - 1000
        this.signer = signer
        this.global_evm_merkle_tree = new EmpheralDualMerkleTreeWrapper(signer)
        this.global_tree_address = global_tree_address
        this.publishing_interval_in_seconds = publishing_interval_in_seconds
        this.forced_publication_interval_in_seconds = forced_publication_interval_in_seconds
    }

    hasDataStreamRoot: (root: string) => Promise<boolean> = async (root: string) => {
        return this.global_evm_merkle_tree.isKnownDualRoot(root)
    };

    getUrl(): string {
        return this.id
    }

    getAddress(): string {
        return this.global_tree_address
    }

    private async load_everything(): Promise<void> {
        // The wrapper is kept across reloads: it remembers the fees of a still-pending insert, which a retry
        // has to outbid.
        if (this.global_evm_merkle_tree.getAddress() != this.global_tree_address) {
            await this.global_evm_merkle_tree.attach(this.global_tree_address)
        }
        this.on_chain_publishing_state = await this.persistence.getOnChainPublishingState()
        this.globalValueTree = await this.persistence.getGlobalValueTree()
        this.globalDualTree = await this.persistence.getGlobalDualTree()
        await this.loadFillingTree()
        this.globalLeafTimestamps = await this.persistence.getGlobalLeafTimestamps()
        this.globalLeafBlockHashes = await this.persistence.getGlobalLeafBlockHashes()
        this.globalLeafEntries = await this.persistence.getGlobalLeafEntries()
    }

    private async loadFillingTree(): Promise<void> {
        await this.withTreeLock(async () => {
            // The tree postData is filling sits after the anchored trees and the ones queued for publishing.
            this.fillingTreeIndex = this.getGlobalTreeIndex() + this.on_chain_publishing_state.local_trees_to_process.length
            this.merkleTree = await this.persistence.getLocalTree(this.fillingTreeIndex)
        })
    }

    async initialize(): Promise<void> {
        await this.load_everything()
        await this.resyncGlobalTree()
        if (this.on_chain_publishing_state.local_trees_to_process.length > 0) {
            await this.processGlobalTreeInsert()
        }
        await this.postData([toPaddedHex(cryptoTools.generateRandom248BitNumber())])
        setInterval(async () => {
            await this.processGlobalTreeInsert()
        }, 3000)

        if (this.forced_publication_interval_in_seconds > 0) {
            setInterval(async () => {
                console.log("Forced publication")
                await this.postData([toPaddedHex(cryptoTools.generateRandom248BitNumber())])
            }, this.forced_publication_interval_in_seconds * 1000)
        }
    }

    private async resyncGlobalTree(force: boolean = false): Promise<void> {
        const currentContractGlobalRoot = await this.global_evm_merkle_tree.getLastMerkleRoot()
        console.log("Current contract global root", currentContractGlobalRoot)
        console.log("Current global root", this.globalValueTree.root)
        console.log("Current contract global tree index", await this.global_evm_merkle_tree.getCurrentIndex())
        console.log("Current global tree index", this.getGlobalTreeIndex())

        var hasher = keccakTreeHasher;

        if (force || currentContractGlobalRoot != this.globalValueTree.root) {
            try {
                const lastInsertEvent = await this.global_evm_merkle_tree.getLastInsertEvent()
                const localLeaf = hasher(
                    BigInt(lastInsertEvent.newValueRoot),
                    hasher(lastInsertEvent.timestamp, BigInt(lastInsertEvent.blockHash))
                )
                this.globalValueTree.insert(localLeaf)
                if (this.globalValueTree.root != currentContractGlobalRoot) {
                    console.log("Global tree root does not match", this.globalValueTree.root, currentContractGlobalRoot)
                    force = true
                } else {
                    await this.persistence.storeGlobalValueTreeLeaf(
                        lastInsertEvent.newValueRoot,
                        Number(lastInsertEvent.timestamp),
                        lastInsertEvent.blockHash
                    )
                    await this.persistence.storeGlobalDualTreeLeaf(lastInsertEvent.newMerkleRoot)
                    this.on_chain_publishing_state.processing_local_tree = -1
                    this.on_chain_publishing_state.local_trees_to_process.shift()
                    await this.persistence.setOnChainPublishingState(this.on_chain_publishing_state)
                    console.log("Recovered from last unseen", lastInsertEvent)
                }
            } catch (error) {
                console.error("Error getting last insert event", error)
                force = true
            }
        }

        const currentContractGlobalTreeIndex = await this.global_evm_merkle_tree.getCurrentIndex()
        if (force || currentContractGlobalTreeIndex > this.getGlobalTreeIndex()) {
            const events = await this.global_evm_merkle_tree.getTreeUpdateEvents()
            await this.persistence.resetContractTrees()
            await this.persistence.resetDualTree()
            for (const event of events) {
                await this.persistence.storeGlobalValueTreeLeaf(
                    toPaddedHex(event.value),
                    event.timestamp,
                    toPaddedHex(event.blockHash)
                )
                await this.persistence.storeGlobalDualTreeLeaf(toPaddedHex(event.newValueRoot))
            }
        }

        this.globalValueTree = await this.persistence.getGlobalValueTree()
        this.globalDualTree = await this.persistence.getGlobalDualTree()
        // A resync can rewrite global_value.txt wholesale, so the round/timestamp views loaded before it
        // ran are stale from here on.
        this.globalLeafTimestamps = await this.persistence.getGlobalLeafTimestamps()
        this.globalLeafBlockHashes = await this.persistence.getGlobalLeafBlockHashes()
        this.globalLeafEntries = await this.persistence.getGlobalLeafEntries()

        // Whatever is anchored on chain now is no longer waiting to be published. This drops the in-flight
        // tree when its insert was mined after all (e.g. a stuck transaction that eventually went through),
        // so it is never anchored twice.
        this.on_chain_publishing_state.local_trees_to_process =
            this.on_chain_publishing_state.local_trees_to_process.filter(i => i >= this.getGlobalTreeIndex())
        this.on_chain_publishing_state.processing_local_tree = -1
        await this.persistence.setOnChainPublishingState(this.on_chain_publishing_state)
        // Rebuilding from chain events can move the anchored count (e.g. starting without local data), and
        // the filling tree index must follow it or new posts land in files of long-anchored rounds.
        await this.loadFillingTree()
    }

    getGlobalTreeIndex(): number {
        return this.globalValueTree.elements.length
    }

    /**
     * Pick WHICH publication of a value a proof is built from. The same value can be posted any number
     * of times — by its owner or by anyone else — so occurrences are scanned in publication order and
     * the earliest one that is both anchored on chain and anchored at or after `from` wins.
     *
     * `from` defaults to 0, i.e. the earliest occurrence, which is what keeps an unpinned proof stable:
     * a later republication by a third party can never move it forward.
     */
    private async selectOccurrence(value: HexString, from: number = 0): Promise<{
        globalIndex: number, localIndex: number, entry: GlobalLeafEntry
    } | undefined> {
        const occurrences = await this.persistence.getIndexedLocalLeaf(keccakTreeHasher(BigInt(value), 0n))
        for (const [globalIndex, localIndex] of occurrences) {
            // Rounds at or beyond the current global index are posted but not yet anchored on chain.
            if (globalIndex >= this.getGlobalTreeIndex()) continue
            const localTree = await this.persistence.getLocalTree(globalIndex)
            if (!localTree) continue
            if (!localTree.elements[localIndex]) continue
            const entry = await this.leafEntryFor(globalIndex, localTree)
            // An unknown anchoring time (0) cannot be shown to satisfy a lower bound, so it is only
            // selectable unfiltered — which is exactly how this behaved before `from` existed.
            if (from > 0 && entry.timestamp < from) continue
            return { globalIndex, localIndex, entry }
        }
        return undefined
    }

    /**
     * When a round was anchored: the positional view first, then a reload (a resync rewrites
     * global_value.txt wholesale, so the cached array can lag the value tree), and finally the
     * root-keyed maps this used to be resolved from. The last fallback keeps the unfiltered selection
     * working even when the round data is missing, with the same 0 / "0x0" placeholders as before.
     */
    private async leafEntryFor(globalIndex: number, localTree: MerkleTree): Promise<GlobalLeafEntry> {
        // Value-tree leaf 0 is the contract's zero leaf, so round i (local_tree_i, value/dual leaf i) is
        // line i - 1 of global_value.txt.
        let entry = this.globalLeafEntries[globalIndex - 1]
        if (!entry) {
            this.globalLeafEntries = await this.persistence.getGlobalLeafEntries()
            entry = this.globalLeafEntries[globalIndex - 1]
        }
        if (entry) return entry
        const rootKey = toPaddedHex(BigInt(localTree.root))
        return {
            root: rootKey,
            timestamp: this.globalLeafTimestamps.get(rootKey) || 0,
            blockHash: this.globalLeafBlockHashes.get(rootKey) || "0x0",
        }
    }

    async isProvable(value: HexString, from: number = 0): Promise<boolean> {
        return (await this.selectOccurrence(value, from)) !== undefined
    }

    private async withTreeLock<T>(fn: () => Promise<T>): Promise<T> {
        const previous = this.treeLock
        let release!: () => void
        this.treeLock = new Promise<void>((resolve) => { release = resolve })
        await previous
        try {
            return await fn()
        } finally {
            release()
        }
    }

    private async closeLocalTree(force: boolean = false): Promise<void> {
        await this.withTreeLock(async () => {
            if (force || this.merkleTree.elements.length >= this.max_local_tree_elements || (
                (Date.now() - this.lastKnownTimestamp > this.publishing_interval_in_seconds * 1000)
                && this.merkleTree.elements.length > 1
                && this.on_chain_publishing_state.processing_local_tree == -1)
            ) {
                console.log("Closing local tree, elements length", this.merkleTree.elements.length)
                this.merkleTree = await createKeccakMerkelTree(this.depth, [])
                this.on_chain_publishing_state.local_trees_to_process.push(this.fillingTreeIndex)
                this.fillingTreeIndex++
                this.lastKnownTimestamp = Date.now()
                await this.persistence.setOnChainPublishingState(this.on_chain_publishing_state)
            }
        })
    }

    private async processGlobalTreeInsert(): Promise<void> {
        await this.closeLocalTree()
        // An insert can take minutes while its fees are escalated; interval ticks must not start a second one.
        if (this.insertInFlight || Date.now() < this.nextInsertAttemptAt) return
        this.insertInFlight = true
        try {
            await this.insertNextLocalTree()
        } finally {
            this.insertInFlight = false
        }
    }

    private async insertNextLocalTree(): Promise<void> {
        try {
            if (this.on_chain_publishing_state.local_trees_to_process.length > 0) {
                console.log("Processing dual global tree insert")
                this.on_chain_publishing_state.processing_local_tree = this.on_chain_publishing_state.local_trees_to_process[0]
                await this.persistence.setOnChainPublishingState(this.on_chain_publishing_state)

                var localTree = await this.persistence.getLocalTree(this.on_chain_publishing_state.processing_local_tree)
                var previousValueLeaf = this.globalValueTree.elements.at(-1)?.toString()
                var insert_value_proof = this.globalValueTree.path(this.globalValueTree.elements.length - 1).pathElements.map((element: any) => toPaddedHex(BigInt(element)))
                var newSubTreeRoot = toPaddedHex(BigInt(localTree.root))

                // Build the dual tree path for the previous dual leaf
                var previousDualLeaf = this.globalDualTree.elements.at(-1)?.toString() || ZERO_KECCAK
                var insert_dual_proof = this.globalDualTree.path(this.globalDualTree.elements.length - 1).pathElements.map((element: any) => toPaddedHex(BigInt(element)))

                console.log("Dual inserting", newSubTreeRoot, previousValueLeaf)
                var { index, timestamp, blockHash, newValueRoot, newDualRoot } = await this.global_evm_merkle_tree.insert(
                    previousValueLeaf || "",
                    newSubTreeRoot,
                    insert_value_proof,
                    previousDualLeaf,
                    insert_dual_proof
                )

                if (!timestamp) {
                    console.log("No timestamp found for local tree", newSubTreeRoot)
                }

                var localLeafHash = keccakTreeHasher(BigInt(newSubTreeRoot), keccakTreeHasher(BigInt(timestamp), BigInt(blockHash)))
                this.globalValueTree.insert(localLeafHash)
                if (toPaddedHex(BigInt(newValueRoot)) != toPaddedHex(BigInt(this.globalValueTree.root))) {
                    console.log("New value root does not match", toPaddedHex(BigInt(newSubTreeRoot)), toPaddedHex(BigInt(this.globalValueTree.root)))
                }

                // The dual tree leaf is the new value tree root
                this.globalDualTree.insert(toPaddedHex(BigInt(newValueRoot)))
                if (toPaddedHex(BigInt(newDualRoot)) != toPaddedHex(BigInt(this.globalDualTree.root))) {
                    console.log("New dual root does not match", toPaddedHex(BigInt(newDualRoot)), toPaddedHex(BigInt(this.globalDualTree.root)))
                }

                this.globalLeafTimestamps.set(newSubTreeRoot, timestamp)
                this.globalLeafBlockHashes.set(newSubTreeRoot, blockHash)
                this.globalLeafEntries.push({ root: newSubTreeRoot, timestamp, blockHash })
                await this.persistence.storeGlobalValueTreeLeaf(newSubTreeRoot.toString(), timestamp, blockHash)
                await this.persistence.storeGlobalDualTreeLeaf(toPaddedHex(BigInt(newValueRoot)))

                this.on_chain_publishing_state.processing_local_tree = -1
                this.on_chain_publishing_state.local_trees_to_process.shift()
                await this.persistence.setOnChainPublishingState(this.on_chain_publishing_state)
                this.insertFailures = 0
                this.nextInsertAttemptAt = 0
            }
        } catch (error: any) {
            const backoff = Math.min(3000 * 2 ** this.insertFailures, EVMDataStreamDualMerkleNonZK.MAX_INSERT_BACKOFF_MS)
            this.insertFailures++
            this.nextInsertAttemptAt = Date.now() + backoff
            console.error(`Error processing dual global tree insert (attempt ${this.insertFailures}, retrying in ${backoff / 1000}s):`,
                error?.code ?? error?.name, error?.shortMessage ?? error?.message)
            try {
                await this.load_everything()
                await this.resyncGlobalTree()
            } catch (resyncError: any) {
                console.error("Error resyncing after failed dual insert:", resyncError?.shortMessage ?? resyncError?.message)
            }
        }
    }

    async postData(data: HexString[]): Promise<[number, number, string]> {
        return this.withTreeLock(async () => {
            var hashedData = data.map(d => keccakTreeHasher(d, 0n))
            var treeIndex = this.fillingTreeIndex;
            var inserted_at = this.merkleTree.elements.length;
            for (const leaf of hashedData) {
                await this.persistence.storeLocalTreeLeaf(treeIndex, this.merkleTree.elements.length, leaf)
                this.merkleTree.insert(leaf)
            }
            var signature = await signDataInsertRequestJWT(data, treeIndex, inserted_at, this.signer)
            return [treeIndex, inserted_at, signature] as [number, number, string];
        })
    }

    async getLatestGlobalLeafProof(): Promise<DualLatestGlobalLeafProofResult> {
        const localTree = await this.persistence.getLocalTree(this.getGlobalTreeIndex() - 1)
        const rootKey = toPaddedHex(BigInt(localTree.root))
        const timestamp: number = this.globalLeafTimestamps.get(rootKey) || 0
        const blockHash: string = this.globalLeafBlockHashes.get(rootKey) || "0x0"
        const globalProof = this.globalValueTree.proof(
            keccakTreeHasher(BigInt(localTree.root), keccakTreeHasher(BigInt(timestamp), BigInt(blockHash)))
        )
        const valueTreeRoot = toPaddedHex(BigInt(this.globalValueTree.root))
        const dualProof = this.globalDualTree.proof(valueTreeRoot)
        return { dualProof, globalProof, leafRoot: rootKey, timestamp: timestamp.toString(), globalIndex: this.getGlobalTreeIndex() - 1, blockHash }
    }

    async getProof(value: HexString, from: number = 0): Promise<DualProofResult> {
        const occurrence = await this.selectOccurrence(value, from)
        if (!occurrence) {
            throw new Error(from > 0
                ? `Not provable: ${value} has no publication anchored at or after ${from}`
                : "Not provable")
        }
        const { globalIndex, localIndex, entry } = occurrence
        const localTree = await this.persistence.getLocalTree(globalIndex)
        const localProof = localTree.path(localIndex)
        // Timestamp and block hash come from the anchoring round itself, so they describe the
        // publication that was selected rather than whichever round happens to share its subtree root.
        const timestamp: string = entry.timestamp.toString()
        const blockHash: string = entry.blockHash

        const globalLeaf = keccakTreeHasher(BigInt(localTree.root), keccakTreeHasher(BigInt(timestamp), BigInt(blockHash)))
        // The dual leaf of a round is the value-tree root recorded when that round was anchored, and the
        // unseal chain feeds the root of globalProof into the dual-tree proof as its leaf. So globalProof must
        // be the path in the value tree *as it was then*, not in today's tree: proving against the current
        // tree only works while the round is still the latest one, and fails as soon as any later round is
        // anchored (the processor then rejects a valid opening at the dual-tree MerkleTreeProof).
        const globalProof = historicProof(this.globalValueTree.proof(globalLeaf), this.globalValueTree.zeros, globalLeaf)

        const dualLeafValue = this.globalDualTree.elements[globalIndex]
        if (BigInt(globalProof.pathRoot.toString()) !== BigInt(dualLeafValue.toString())) {
            throw new Error(`Inconsistent datastream state: the value-tree root at round ${globalIndex} is ` +
                `${toPaddedHex(BigInt(globalProof.pathRoot.toString()))} but its dual leaf is ` +
                `${toPaddedHex(BigInt(dualLeafValue.toString()))}`)
        }
        const dualProof = this.globalDualTree.proof(dualLeafValue)

        return {
            dualProof,
            globalProof,
            localProof,
            timestamp,
            globalIndex,
            localIndex,
            blockHash,
            dualLeafValue: toPaddedHex(BigInt(dualLeafValue.toString())),
        }
    }
}

/**
 * Turn a leaf's path in the current tree into its path in the tree as it was when that leaf was the last
 * one inserted (an append-only tree truncated after the leaf). Left siblings precede the leaf and are
 * unchanged; every right sibling lies after it, so in the truncated tree it is the empty subtree of its
 * level. The root is recomputed from the leaf.
 */
export function historicProof(current: ProofPath, zeros: Element[], leaf: Element): ProofPath {
    const pathElements = current.pathElements.map((element, level) =>
        current.pathIndices[level] === 1 ? element : zeros[level])
    let node: any = leaf
    pathElements.forEach((sibling, level) => {
        node = current.pathIndices[level] === 1 ? keccakTreeHasher(sibling, node) : keccakTreeHasher(node, sibling)
    })
    return { ...current, pathElements, pathRoot: node }
}
