import { getAddress } from "ethers";

import {
    ACTION_CHAIN_PROOF_VERIFY, ACTION_PASS_SIGNAL, ACTION_PREPARE_NEXT_PROOF, ACTION_STATIC_INPUT, ACTION_VALIDATE_DATA_ROOT,
} from "../unseal_conditions/ChainedProofV2";
import { MerkleTreeProof } from "../unseal_conditions/proofs/lib/001_merkle_proof";
import { TopLevelTreeProof } from "../unseal_conditions/proofs/lib/002_top_level_tree_proof";
import { KeccakTreeEntryProof } from "../unseal_conditions/proofs/lib/003_keccak_tree_entry";
import { UnsealProofAction } from "../unseal_conditions/types";

/** The verifier contracts whose steps, chained, prove that a value was published in a data stream. */
export type AnchorVerifiers = {
    opening_verifier: string,
    keccak_tree_entry: string,
    merkle_tree_proof: string,
    top_level_merkle_proof: string,
};

// What a signal is known to be, given the steps that produced it.
type Label = undefined
    | "reveal_value"   // the reveal value of the package (output 0 of the opening step)
    | "entry"          // its leaf in a publication round's tree
    | "round_root"     // the root of that round's tree
    | "value_root"     // a root of the data stream's value tree that contains the round
    | "dual_root";     // a root of the data stream's accumulator that contains that value root

const signal = (proof: { getSignalIndex(name: string): [number, number] }, name: string) => proof.getSignalIndex(name)[0];

/**
 * The data streams in which a condition path proves the package's reveal value to be published.
 *
 * Follows the path's actions without evaluating them and tracks where each signal comes from. A
 * data stream counts only if the root checked against it is derived from the reveal value through
 * the pinned verifiers, each required to hold: entry hash, round tree, value tree, accumulator.
 * Anything else (another value, a verifier allowed to fail, an input overwritten on the way) does
 * not count.
 *
 * @param actions the path, in the form the chained proof replays (flat output indices)
 * @param signalCounts the number of public signals of each proof of the path, in order
 * @throws on an action this function does not know, since it could not say what the path proves
 */
export function anchoredDataStreams(actions: UnsealProofAction[], signalCounts: number[], verifiers: AnchorVerifiers): string[] {
    const opening = getAddress(verifiers.opening_verifier);
    const entry = getAddress(verifiers.keccak_tree_entry);
    const tree = getAddress(verifiers.merkle_tree_proof);
    const top = getAddress(verifiers.top_level_merkle_proof);

    let outputs: Label[] = [];
    let prepared: { verifier: string, holds: boolean, inputs: Label[] } | undefined;
    let step = -1;
    const streams: string[] = [];

    const needPrepared = (action: string) => {
        if (!prepared) throw new Error(`Condition path: ${action} without a prepared proof`);
        return prepared;
    };

    for (const { action, params } of actions) {
        if (action === ACTION_PREPARE_NEXT_PROOF) {
            step += 1;
            if (signalCounts[step] === undefined) throw new Error("Condition path: more proofs than public signal lists");
            prepared = {
                verifier: getAddress(params.verifier_address),
                holds: params.verifier_must_be_true === true,
                inputs: new Array<Label>(signalCounts[step]).fill(undefined),
            };
        } else if (action === ACTION_STATIC_INPUT) {
            needPrepared(action).inputs[Number(params.public_input_index)] = undefined;
        } else if (action === ACTION_PASS_SIGNAL) {
            const p = needPrepared(action);
            const [inputStart, count] = params.public_input_indexes.map(Number);
            const outputStart = Number(params.output_signal_indexes[0]);
            for (let i = 0; i < count; i++) {
                p.inputs[inputStart + i] = outputs[outputStart + i];
            }
        } else if (action === ACTION_CHAIN_PROOF_VERIFY) {
            const p = needPrepared(action);
            const produced = new Array<Label>(p.inputs.length).fill(undefined);
            if (p.holds) {
                if (step === 0 && p.verifier === opening) {
                    produced[0] = "reveal_value";
                } else if (p.verifier === entry && p.inputs[signal(KeccakTreeEntryProof, "plain_value")] === "reveal_value") {
                    produced[signal(KeccakTreeEntryProof, "tree_entry")] = "entry";
                } else if (p.verifier === tree) {
                    const leaf = p.inputs[signal(MerkleTreeProof, "leaf_value")];
                    const root = signal(MerkleTreeProof, "merkle_root");
                    if (leaf === "entry") produced[root] = "round_root";
                    if (leaf === "value_root") produced[root] = "dual_root";
                } else if (p.verifier === top && p.inputs[signal(TopLevelTreeProof, "subtree_root")] === "round_root") {
                    produced[signal(TopLevelTreeProof, "merkle_root")] = "value_root";
                }
            }
            const mask = BigInt(params.mask);
            outputs = [...outputs, ...produced].filter((_, i) => (mask >> BigInt(i)) & 1n);
            prepared = undefined;
        } else if (action === ACTION_VALIDATE_DATA_ROOT) {
            if (outputs[Number(params.output_signal_index)] === "dual_root") {
                streams.push(getAddress(params.address));
            }
        } else {
            throw new Error(`Condition path: unknown action "${action}"`);
        }
    }
    return streams;
}
