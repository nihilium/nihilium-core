import { ACTION_CHAIN_PROOF_VERIFY, ACTION_PASS_SIGNAL, ACTION_PREPARE_NEXT_PROOF, ACTION_VALIDATE_DATA_ROOT, ChainedProof, ProvingState } from "../../ChainedProof";
import { TopLevelTreeProof } from "../../proofs/lib/002_top_level_tree_proof";
import { MerkleTreeProof } from "../../proofs/lib/001_merkle_proof";
import { ProofMode } from "../../proofs/zk_proofs/types";
import { CompiledChainedProofCollection, UnsealProofAction } from "../../types";
import { IDualDataStream } from "../../../data_stream/types";
import { ethers, Signer } from "ethers";
import { UnsealOpeningProof } from "../../proofs/lib/000_unseal_opening_proof";
import { KeccakTreeEntryProof } from "../../proofs/lib/003_keccak_tree_entry";
import { ProcessorEndpoint } from "../../../../types/protocol/common";
import { toPaddedHex, keccakTreeHasher } from "../../../utils";
import { hexToBytes } from "@noble/hashes/utils";
import { IOMap, ModuleEdge, ModuleEdgeInput, ModuleNode, ModuleProof, ProofProductionContext, UnsealConditionModule } from "../types";
import { UnsealConditionProof } from "../../proofs/types";
import { ProofLibraryType } from "../../proofs";
import { openingProof, openingPublicSignals } from "../../../seal/codec";




/**
 * Simplest possible proof collection.
 * Just proofs that a value is reference on chain.
 * 
 * NOTE: During collection creation we are not yet aware of the reveal value
 */

export class DefaultAnchoredOpeningProofModule extends UnsealConditionModule {

    override requires_unique_proof_per_processor: boolean = true;
    private opening_proof: UnsealConditionProof;
    private top_level_merkle_tree_proof: UnsealConditionProof;
    private sub_tree_merkle_tree_proof: UnsealConditionProof;
    private keccack_tree_hash_proof: UnsealConditionProof;
    private dual_tree_proof: UnsealConditionProof;

    constructor(
        proofLibrary: ProofLibraryType,
    ){
        super("UnsealOpeningModule",
            "Opening Module", proofLibrary);
            this.description = `
                This module is the starting module for all further unseal conditions.
                It opens the commitments of the seal package and sets the metadata, timestamp and merkle roots.
                It validates two trees: the top level value tree anchored on chain, and the dual
                accumulator tree which records successive value-tree roots as leaves.
            `;
        // No inputs. The metadata root is bound by the package's own commitment, which the opening
        // step checks, so it is not repeated as a static input of the path.
        this.inputs = {};

        this.opening_proof = proofLibrary.getProof("OpeningVerifier");
        this.top_level_merkle_tree_proof = proofLibrary.getProof("TopLevelMerkleProof");
        this.sub_tree_merkle_tree_proof = proofLibrary.getProof("MerkleTreeProof");
        this.keccack_tree_hash_proof = proofLibrary.getProof("KeccakTreeEntry");
        this.dual_tree_proof = proofLibrary.getProof("MerkleTreeProof");

        var opening_proof_id = this.addProof(this.opening_proof);
        var keccack_tree_hash_proof_id = this.addProof(this.keccack_tree_hash_proof);
        var sub_tree_merkle_tree_proof_id = this.addProof(this.sub_tree_merkle_tree_proof);
        var top_level_merkle_tree_proof_id = this.addProof(this.top_level_merkle_tree_proof);
        var dual_tree_proof_id = this.addProof(this.dual_tree_proof);

        this.addSignalEdge(opening_proof_id, keccack_tree_hash_proof_id, ["reveal_value", "plain_value"], ModuleEdgeInput.signal_pass);
        this.addSignalEdge(keccack_tree_hash_proof_id, sub_tree_merkle_tree_proof_id, ["tree_entry", "leaf_value"], ModuleEdgeInput.signal_pass);
        this.addSignalEdge(sub_tree_merkle_tree_proof_id, top_level_merkle_tree_proof_id, ["merkle_root", "subtree_root"], ModuleEdgeInput.signal_pass);
        this.addSignalEdge(top_level_merkle_tree_proof_id, dual_tree_proof_id, ["merkle_root", "leaf_value"], ModuleEdgeInput.signal_pass);

        this.outputs = {
            reveal_value: {
                name: "reveal_value",
                type_order: ["String"],
                proof_key: opening_proof_id,
                signal_key: "reveal_value",
                description: "The reveal value, this value is anchored on chain and is a signal that can be externally observed",
            },
            reveal_value_tree_hash: {
                name: "reveal_value_tree_hash",
                type_order: ["String"],
                proof_key: keccack_tree_hash_proof_id,
                signal_key: "tree_entry",
                description: "The reveal value tree hash, which is keccak(reveal_value, 0)",
            },
            top_level_merkle_root: {
                name: "top_level_merkle_root",
                type_order: ["String", "Randomness"],
                proof_key: top_level_merkle_tree_proof_id,
                signal_key: "merkle_root",
                description: "The top level merkle root, is used to validate against a datastream.",
            },
            sub_tree_merkle_root: {
                name: "sub_tree_merkle_root",
                type_order: ["String"],
                proof_key: sub_tree_merkle_tree_proof_id,
                signal_key: "merkle_root",
                description: "The merkle root of a tree that is constructed off chain",
            },
            dual_merkle_root: {
                name: "dual_merkle_root",
                type_order: ["String", "Randomness"],
                proof_key: dual_tree_proof_id,
                signal_key: "merkle_root",
                description: "Root of the dual accumulator tree, proving historical value-tree roots",
            },
            metadata_root_hash: {
                name: "metadata_root_hash",
                type_order: ["String"],
                proof_key: opening_proof_id,
                signal_key: "metadata_root_hash",
                description: "The metadata root hash",
                // One metadata root is chosen for the whole seal and every package carries its hash,
                // so a module bound to this can be produced once and shared even though this module
                // cannot. That is what lets a passport condition behind a HashTie cost one scan
                // rather than one per processor.
                per_processor: false,
            },
            timestamp: {
                name: "timestamp",
                type_order: ["Timestamp", "Number"],
                proof_key: top_level_merkle_tree_proof_id,
                signal_key: "block_timestamp",
                description: "The timestamp of the block that contains the reveal value",
                // Every processor proves against the same anchoring instant -- the unsealing client
                // resolves one and refuses to proceed if they disagree -- which is why ZKEmailModule
                // is shared today despite consuming it. ctx.timestamp exists for the same reason.
                per_processor: false,
            },
            requester_key_hash: {
                name: "requester_key_hash",
                type_order: ["String"],
                proof_key: opening_proof_id,
                signal_key: "requester_key_hash",
                description: "The hash of the key the requester wants the released keys encrypted to. Created per unseal request.",
                request_scoped: true,
                // One reply key per unseal session, so the same for every processor.
                per_processor: false,
            },
            bound_reveal_value: {
                name: "bound_reveal_value",
                type_order: ["String", "Randomness"],
                proof_key: opening_proof_id,
                signal_key: "bound_reveal_value",
                description: "The reveal value bound to the requester's key: names this package and this requester",
                request_scoped: true,
            },
            bound_metadata_root_hash: {
                name: "bound_metadata_root_hash",
                type_order: ["String", "Randomness"],
                proof_key: opening_proof_id,
                signal_key: "bound_metadata_root_hash",
                description: "The metadata root hash bound to the requester's key: names this seal and this requester",
                request_scoped: true,
                // One metadata root per seal and one reply key per session: a module tied to this is
                // produced once for all processors, like one tied to metadata_root_hash.
                per_processor: false,
            },
            sub_tree_index: {
                name: "sub_tree_index",
                type_order: ["Number"],
                proof_key: sub_tree_merkle_tree_proof_id,
                signal_key: "index",
                description: "The index of the leaf of the sub tree",
            },
        }
    }
    // getConstructorFields(): {[key:string]:any} {
    //     return {
    //         opening_proof_address: this.opening_proof_address,
    //         top_level_merkle_tree_address: this.top_level_merkle_tree_address,
    //         sub_tree_merkle_tree_address: this.sub_tree_merkle_tree_address,
    //     }
    // }
    // override getCollectionId(): string {
    //     return "reveal_only_normal_trees";
    // }


    /**
     * Regardless of the ordering, this function is itself responsible for producing
     * proofs in the correct order
     * @param dataStream 
     * @param processor 
     * @param opening_proof 
     * @param opening_public_inputs 
     * @returns 
     */
    async produce_proofs(dataStream: IDualDataStream, processor: ProcessorEndpoint, opening_proof: any, opening_public_inputs: any[], from_timestamp: number = 0): Promise<ModuleProof> {
        var return_proofs = [opening_proof];
        var return_public_inputs = [opening_public_inputs];
        var reveal_value = opening_public_inputs[this.opening_proof.getSignalIndex("reveal_value")[0]];

        const { dualProof, globalProof, localProof, timestamp, globalIndex, localIndex, blockHash, dualLeafValue }
            = await dataStream.getProof(reveal_value, from_timestamp);

        var reveal_value_hash = keccakTreeHasher(reveal_value, 0n);

        // Proof 1: KeccakTreeEntry (empty proof bytes — verified via public inputs only)
        return_proofs.push("0x");
        return_public_inputs.push([
            toPaddedHex(BigInt(reveal_value)),
            toPaddedHex(BigInt(reveal_value_hash)),
        ]);

        // Proof 2: Sub-tree (local) Merkle proof
        return_proofs.push("0x" + localProof.pathElements.map(e => toPaddedHex(BigInt(e.toString())).slice(2)).join(""));
        return_public_inputs.push([
            toPaddedHex(BigInt(localProof.pathRoot.toString())),
            toPaddedHex(BigInt(reveal_value_hash)),
            toPaddedHex(BigInt(localIndex)),
        ]);

        // Proof 3: Top-level (global value tree) Merkle proof
        return_proofs.push("0x" + globalProof.pathElements.map(e => toPaddedHex(BigInt(e.toString())).slice(2)).join(""));
        return_public_inputs.push([
            toPaddedHex(BigInt(globalProof.pathRoot.toString())),
            toPaddedHex(BigInt(timestamp)),
            toPaddedHex(BigInt(localProof.pathRoot.toString())),
            toPaddedHex(BigInt(globalIndex)),
            toPaddedHex(BigInt(blockHash)),
        ]);

        // Proof 4: Dual accumulator tree Merkle proof (013_dual_tree_proof semantics via MerkleTreeProof contract)
        return_proofs.push("0x" + dualProof.pathElements.map(e => toPaddedHex(BigInt(e.toString())).slice(2)).join(""));
        return_public_inputs.push([
            toPaddedHex(BigInt(dualProof.pathRoot.toString())),
            toPaddedHex(BigInt(dualLeafValue)),
            toPaddedHex(BigInt(globalIndex)),
        ]);

        return {
            proofs: return_proofs,
            public_inputs: return_public_inputs,
            outputs: this.obtain_outputs(return_public_inputs),
        };
    }

    /**
     * Context-driven: the opening module needs no application input. It builds the opening step
     * from the seal's openings and the reply key of this unseal session, and resolves the merkle
     * proofs against the datastream, so the driver can run it with an empty resolver.
     *
     * The opening step depends on the reply key: its last three public signals are the hash of
     * that key and the values bound to it. They cannot be stored at sealing.
     */
    override async produce(ctx: ProofProductionContext): Promise<ModuleProof> {
        if (ctx.reply_key === undefined) {
            throw new Error("The opening step needs the reply key of the unseal request (ProofProductionContext.reply_key)");
        }
        const pp = ctx.seal.private_package;
        return this.produce_proofs(
            ctx.dataStreams[0],
            ctx.processor,
            openingProof(pp.openings),
            openingPublicSignals(pp.openings, pp.package.body, ctx.reply_key),
            ctx.from_timestamp,
        );
    }
}