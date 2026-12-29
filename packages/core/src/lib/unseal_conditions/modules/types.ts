import { toPaddedHex } from "../../utils";
import { ACTION_PASS_SIGNAL, ACTION_STATIC_INPUT, ACTION_STATIC_INPUT_FROM_USER } from "../ChainedProof";
import { AddressMap } from "../collections/types";
import { ProofLibraryType } from "../proofs";
import { UnsealConditionProof } from "../proofs/types";
import { UnsealProofAction } from "../types";
import type { IDualDataStream } from "../../data_stream/types";
import type { ProcessorEndpoint, SingleSealStoragePackage } from "../../../types/protocol/common";


export type IOType = "Timestamp" | "BigInt" | "Number" | "String" | "HexString" | "Randomness" | "Other" | "Boolean" | IOType[];
/**
 * The values of the opening step that exist only once an unseal request is built: the hash of the
 * key the requester wants the released keys encrypted to, and that hash bound to this package's
 * reveal value or to the seal's metadata root (see OpeningVerifier.sol, inputs 7 to 9).
 */
export type RequestInput = "requester_key_hash" | "bound_reveal_value" | "bound_metadata_root_hash";
export const REQUEST_INPUTS: RequestInput[] = ["requester_key_hash", "bound_reveal_value", "bound_metadata_root_hash"];

export type IO = {
    type_order: IOType[];
    user_input: boolean;
    description: string;
    required: boolean;
    /**
     * A request-scoped input: not supplied by the user and not fixed at sealing, but created per
     * unseal request. When a collection leaves this input unwired, it is wired to the named output
     * of the path's opening module (`UnsealConditionCollection.wireRequestInputs`). An explicit
     * edge to this input wins. Only meaningful with `user_input: false`.
     */
    request_input?: RequestInput;
}
export type ModuleOutput = {
    type_order: IOType[];
    name: string;
    description: string;
    proof_key: string;
    signal_key: string; //[Start index, length]
    /**
     * Whether this output's value differs per processor. Defaults to the producing module's own
     * requires_unique_proof_per_processor.
     *
     * Set false for an output that is the same for every processor even though the module producing
     * it is not -- the opening module is per-processor because its proof binds that processor's
     * reveal_value, but its metadata_root_hash is one value chosen once for the whole seal. A
     * consumer bound to such an output can still be produced once and shared, which is the
     * difference between one ZK proof per seal and one per processor.
     */
    per_processor?: boolean;
    /**
     * This output carries a request-scoped value (see `RequestInput`): it is known only when an
     * unseal request is built. Set on the opening module's three requester outputs.
     */
    request_scoped?: boolean;
}

/**
 * How a module relates to the requester's key, which decides whether a condition path can be
 * replayed by someone who has seen a request (a relay, or the operator in front of an enclave).
 *
 * - `none`: a pure function of public data. Anyone can redo it for another key.
 * - `authenticates`: the proof needs a secret or a credential that is not in the request (an email
 *   from the owner, a passport, a private key), and it is bound to the listed `inputs`. Such a
 *   module protects a path when one of those inputs is fed by a request-scoped value. `fixed_inputs`
 *   are inputs that say *who* is authenticated (a signer address): they must be fixed at sealing,
 *   or anyone could authenticate as themselves.
 * - `transfers`: the requester proves knowledge of a secret and so binds `inputs` to `outputs` (a
 *   hash tie: `tied_value` to `tied_hash`). Alone it protects nothing, because anyone can make a
 *   fresh one; it carries the binding to an `authenticates` module that consumes one of `outputs`.
 *
 * This is a declaration by the module's author, not something the protocol checks.
 */
export type ReplayProtection =
    | { kind: "none" }
    | { kind: "authenticates"; inputs: string[]; fixed_inputs?: string[] }
    | { kind: "transfers"; inputs: string[]; outputs: string[] };

export type IOMap = {
    [key: string]: IO;
}

export type ModuleOutputMap = {
    [key: string]: ModuleOutput;
}

export type CompiledModule = {
    module_id: string;
    module_name: string; //Used for proving function lookup
    new_depth: number;
    actions: UnsealProofAction[];
    outputs: {
        [key: string]: {
            output_proof_index: number;
            output_signal_index: [number, number];
        }
    };
}



export class ModuleNode {
    node_id: string;
    proof: UnsealConditionProof;
    public_inputs: any[];
    constructor(node_id: string, proof: UnsealConditionProof, public_inputs: any[]) {
        this.node_id = node_id;
        this.proof = proof;
        this.public_inputs = public_inputs;
    }

    get_outputs(): { [key: string]: [number, number] } {
        return this.proof.getPublicSignals();
    }

    get_output_keys(): string[] {
        return Object.keys(this.get_outputs());
    }
    // get_input_keys(): string[] {
    //     return this.proof.getProofInputSignalKeys();
    // }

    // validate_input_mapping(input_mapping: {[key: string]: any}): boolean {
    //     return this.proof.getProofInputSignalKeys().every(key => input_mapping[key] !== undefined);
    // }
}

export enum ModuleEdgeInput {
    external_input = "external_input",
    link = "link",//Simple link to define ordering
    signal_pass = "signal_pass",
    static_input = "static_input",
    user_input = "user_input"//becomes a static input during compilation
}

export class WrappedProof {
    proof: UnsealConditionProof;
    id: string;
    index: number;
    constructor(proof: UnsealConditionProof, id: string, index: number) {
        this.proof = proof;
        this.id = id;
        this.index = index;
    }

    get_outputs(): { [key: string]: [number, number] } {
        return this.proof.getPublicSignals();
    }

    get_output_keys(): string[] {
        return Object.keys(this.get_outputs());
    }


    // validate_input_mapping(input_mapping: {[key: string]: any}): boolean {
    //     return this.proof.getProofInputSignalKeys().every(key => input_mapping[key] !== undefined);
    // }
}


export class SignalEdge {
    edge_id: string;
    from: WrappedProof | undefined;
    to: WrappedProof;
    mapping: [string, string | any]; //Key is the from node output key, the value node to input key
    input_type: ModuleEdgeInput;
    constructor(from: WrappedProof | undefined, to: WrappedProof, mapping: [string, any], input_type: ModuleEdgeInput, edge_id: string = "") {
        this.edge_id = edge_id;

        this.from = from;
        this.to = to;
        this.mapping = mapping;
        if (edge_id == "") {
            this.edge_id = this.from?.id + "_" + this.to.id + "_" + this.mapping[0] + "_" + this.mapping[1];
        }
        this.input_type = input_type;
        if (this.from !== undefined && this.from.index >= this.to.index) {
            throw new Error("From index must be less than to index");
        }
        if (!this.validate_inputs()) {
            throw new Error("Invalid module edge");
        }
    }

    validate_inputs(): boolean {
        if (this.mapping[0] === undefined || this.mapping[1] === undefined) {
            return false;
        }
        if (this.input_type === ModuleEdgeInput.signal_pass) {
            if (this.from === undefined) {
                console.log("From is undefined");
                return false;
            }
            if (!this.from.get_output_keys().includes(this.mapping[0])) {
                console.log("From output key not found");
                return false;
            }
            if (!this.to.get_output_keys().includes(this.mapping[1])) {
                console.log("To input key not found");
                return false;
            }
            return true;
        }
        if (this.input_type === ModuleEdgeInput.static_input) {
            if (this.from !== undefined) {
                console.log("From is not undefined");
                return false;
            }
            if (!this.to.get_output_keys().includes(this.mapping[1])) {
                console.log("To input key not found");
                return false;
            }
            return true;
        }
        if (this.input_type === ModuleEdgeInput.user_input) {
            if (this.from !== undefined) {
                console.log("From is not undefined");
                return false;
            }
            if (!this.to.get_output_keys().includes(this.mapping[1])) {
                console.log("To input key not found");
                return false;
            }
            return true;
        }
        if (this.input_type === ModuleEdgeInput.external_input) {
            if (this.from !== undefined) {
                console.log("From is not undefined");
                return false;
            }
            if (!this.to.get_output_keys().includes(this.mapping[1])) {
                console.log("To input key not found");
                return false;
            }
            return true;
        }
        
        return false;
    }


}


export class ModuleEdge {
    edge_id: string;
    from: ModuleNode | undefined;
    to: ModuleNode;
    mapping: [string, string | any]; //Key is the from node output key, the value node to input key
    input_type: ModuleEdgeInput;
    constructor(from: ModuleNode | undefined, to: ModuleNode, mapping: [string, any], input_type: ModuleEdgeInput, edge_id: string = "") {
        this.edge_id = edge_id;

        this.from = from;
        this.to = to;
        this.mapping = mapping;
        if (edge_id == "") {
            this.edge_id = this.from?.node_id + "_" + this.to.node_id + "_" + this.mapping[0] + "_" + this.mapping[1];
        }
        this.input_type = input_type;
        if (!this.validate_inputs()) {
            throw new Error("Invalid module edge");
        }
    }

    validate_inputs(): boolean {
        if (this.mapping[0] === undefined || this.mapping[1] === undefined) {
            return false;
        }
        if (this.input_type === "signal_pass") {
            if (this.from === undefined) {
                console.log("From is undefined");
                return false;
            }
            if (!this.from.get_output_keys().includes(this.mapping[0])) {
                console.log("From output key not found");
                return false;
            }
            if (!this.to.get_output_keys().includes(this.mapping[1])) {
                console.log("To input key not found");
                return false;
            }
            return true;
        }
        if (this.input_type === "static_input") {
            if (this.from !== undefined) {
                console.log("From is not undefined");
                return false;
            }
            if (!this.to.get_output_keys().includes(this.mapping[1])) {
                console.log("To input key not found");
                return false;
            }
            return true;
        }
        if (this.input_type === "user_input") {
            if (this.from !== undefined) {
                console.log("From is not undefined");
                return false;
            }
            if (!this.to.get_output_keys().includes(this.mapping[1])) {
                console.log("To input key not found");
                return false;
            }
            return true;
        }
        if (this.input_type === "external_input") {
            if (this.from !== undefined) {
                console.log("From is not undefined");
                return false;
            }
            if (!this.to.get_output_keys().includes(this.mapping[1])) {
                console.log("To input key not found");
                return false;
            }
            return true;
        }
        if (this.input_type === "link") {
            // Link edges require a from node to define ordering
            if (this.from === undefined) {
                console.log("From is undefined for link edge");
                return false;
            }
            if (this.to === undefined) {
                console.log("To is undefined for link edge");
                return false;
            }
            return true;
        }
        return false;
    }


}

/**
 * 
 */




export type ModuleProof = {
    proofs: any[];
    public_inputs: any[][];
    outputs: {
        [key: string]: string;
    }
}

/**
 * Protocol-supplied context handed to every module during unseal proof production.
 * The driver (ClientSingleShareUnsealingProcess.runPath) assembles this so modules can
 * pull what they need from the seal / datastreams / upstream module outputs, and only ask
 * the application for the truly external inputs declared by `productionInputs()`.
 */
export type ProofProductionContext = {
    dataStreams: IDualDataStream[];
    processor: ProcessorEndpoint;
    seal: SingleSealStoragePackage;
    // outputs of modules already produced earlier in this path, keyed by CompiledModule.module_id
    upstream: { [module_id: string]: ModuleProof };
    /**
     * "Now" from a proving perspective: the block timestamp anchoring the opening proof's reveal
     * value. Every timestamp a module puts in a public signal has to be this one, because the chain
     * substitutes the opening module's timestamp output into those signals at verify time.
     * Supplied here rather than read from `upstream` because the opening module is per-processor
     * while most timestamp consumers are shared, and the producer's guard (rightly) refuses to let a
     * shared module read a per-processor output.
     */
    timestamp?: number;
    /**
     * Which publication of the reveal value to build the opening proof from — a lower bound on its
     * anchoring timestamp. Unset means the earliest publication.
     */
    from_timestamp?: number;
    /** Contract addresses a module needs at production time, e.g. a verifier named in a public signal. */
    address_map?: AddressMap;
    /**
     * The key the released keys are to be encrypted to (hex, 1701 bytes), the same for every
     * processor of one unseal session; "0x" asks for a release in the clear. The opening module
     * puts its hash into the opening step. Required by the opening module.
     */
    reply_key?: string;
    /** The hash of `reply_key` as the opening step carries it (`requesterKeyHash`), for modules that want it while producing. */
    requester_key_hash?: string;
    /**
     * The values the chain will substitute into this module's `user_input: false` inputs at verify
     * time, keyed by the module's own input name.
     *
     * A module declares such an input, the collection binds it to an upstream module's output with a
     * signal_pass edge, and the verifier overwrites that public-input slot with the upstream value
     * before checking the proof. A module that proves over some other value therefore produces a
     * proof that cannot verify -- so the producer resolves these from the compiled graph and hands
     * them over, and the module never has to know which node feeds it.
     *
     * A binding is absent when the collection leaves the input unbound, or when this module is
     * produced once and shared but the value would come from a per-processor output. Modules
     * therefore read it as `ctx.bound_inputs?.<name> ?? <their own default>`.
     */
    bound_inputs?: { [input_name: string]: any };
}

export abstract class UnsealConditionModule {
    /**
     * A signal for the proving system if this module must be executed for each processor separately
     * or not. It defaults to false because most modules can be directly re-used. A notable example
     * is the default anchored opening module, which must be executed for each processor separately
     * because each processor has a different reveal value
     */    
    public requires_unique_proof_per_processor: boolean = false;
    /** How this module relates to the requester's key; see `ReplayProtection`. */
    public replay_protection: ReplayProtection = { kind: "none" };
    public name: string = "";
    public short_description: string = "";
    public description: string = "";
    protected inputs: IOMap = {};
    protected forkingProof: string | undefined = undefined;
    protected dataStreamOutputFields: string[] = [];
    protected outputs: ModuleOutputMap = {};
    protected proofLibrary: ProofLibraryType;
    
    protected proofs: { [key: string]: WrappedProof } = {};
    protected proofList: string[] = []
    protected edges: { [key: string]: SignalEdge } = {};
    constructor(name: string, short_description: string, proofLibrary: ProofLibraryType) {
        this.name = name;
        this.short_description = short_description;

        this.proofLibrary = proofLibrary;
    }

    getProofByIndex(proof_index: number): WrappedProof {
        return this.proofs[this.proofList[proof_index]];
    }
    getUserInputs(): IOMap {

        return this.inputs;
    }
    getOutputs(): ModuleOutputMap {
        return this.outputs;
    }
    canFork(): boolean {
        return this.forkingProof !== undefined;
    }

    addProof(proof: UnsealConditionProof, easyId: boolean = true): string {
        var id = this.generateProofId(proof, easyId);
        this.proofs[id] = new WrappedProof(proof, id, this.proofList.length);
        this.proofList.push(id);
        return id;
    }

    addSignalEdge(from: string | undefined, to: string, mapping: [string, any], input_type: ModuleEdgeInput): void {
        this.edges[from + "_" + to + "_" + mapping[0] + "_" + mapping[1]] = 
          new SignalEdge(from ? this.proofs[from] : undefined, this.proofs[to], mapping, input_type);
    }

    private generateProofId(proof: UnsealConditionProof, easyId: boolean): string {

        var proofCounter = 0
        while (this.proofs[proof.data.name + (easyId ? "" : "_" + proof.data.version) + "_" + proofCounter.toString()] !== undefined) {
            proofCounter++;
        }
        //if (proofCounter > 0) {
        //    console.log("Proof id already exists, adding counter", proof.data.name + (easyId ? "" : "_" + proof.data.version) + "_" + proofCounter.toString());
         //   return proof.data.name + (easyId ? "" : "_" + proof.data.version) + "_" + proofCounter.toString();
        //}
       // console.log("Proof id created", proof.data.name + (easyId ? "" : "_" + proof.data.version) + "_" + proofCounter.toString());
        return proof.data.name + (easyId ? "" : "_" + proof.data.version) + "_" + proofCounter.toString();

    }

    validateInputs(inputs: IOMap): boolean {
        //var nodes = this.sortedNodes();
        var edges = Object.keys(this.edges);
        return true;
    }

   

    getInputEdgesForProof(proof_id: string): SignalEdge[] {
        return Object.values(this.edges).filter(edge => edge.to.id === proof_id);
    }

    obtain_outputs(public_signals: any[][]): { [key: string]: any } {
        var toReturn: { [key: string]: any } = {};
        
        for (var output_key of Object.keys(this.outputs)) {
            var output = this.outputs[output_key];
            var proof = this.proofs[output.proof_key];
            toReturn[output_key] = public_signals[this.proofList.indexOf(this.outputs[output_key].proof_key)][
                proof.proof.getSignalIndex(output.signal_key)[0]];
        }
        return toReturn;
    }

    /**
     * Produces the proofs for the module
     * @param args
     */
    async produce_proofs(...args: any[]): Promise<ModuleProof> {
        throw new Error("Not implemented");
    }

    /**
     * The external inputs the application must supply for this module's proof production,
     * beyond what the protocol context (seal/datastreams/upstream) already provides.
     * Empty means the module is fully context-driven and needs no resolver.
     * The unseal driver reads this to decide whether a resolver is required; codegen reads
     * it to emit typed resolver stubs.
     */
    productionInputs(): IOMap {
        return {};
    }

    /**
     * Uniform producer entrypoint used by the fork driver. Maps the protocol context and
     * the application-supplied external inputs onto this module's `produce_proofs(...)`.
     * The base throws with guidance so a module without produce() fails loudly; each
     * standard module that participates in the driver overrides this.
     */
    async produce(_ctx: ProofProductionContext, _inputs: { [key: string]: any } = {}): Promise<ModuleProof> {
        throw new Error(
            `Module "${this.name}" does not implement produce(ctx, inputs); ` +
            `override it (mapping ctx/inputs to produce_proofs) or call produce_proofs directly.`
        );
    }

    /**
     * Prepares the module for proving, this can be publishing a value onto the 
     * data stream or call external functions that might take longer to complete.
     
     * @param args 
     */
    async prepare_for_proving(...args: any[]): Promise<any> {
        throw new Error("Not implemented");
    }

    /**
     * Checks if the module is eligible to prove
     * @param args 
     */
    async eligible_to_prove(...args: any[]): Promise<boolean> {
        throw new Error("Not implemented");
    }

    async transform_user_inputs(input_mapping: { [key: string]: any }): Promise<{ [key: string]: any }> {

        return input_mapping;
    }

    compile(external_node_id: string, address_map: AddressMap, input_mapping: {
        [key: string]: {
            output_proof_index: number;
            output_signal_indexes: number[];
        }
    }, current_proof_depth: number, fork: boolean = false): CompiledModule {
        //Check if all inputs are mapped
        for (var input of Object.keys(this.inputs)) {
            if (this.inputs[input].user_input === false) {
                if (input_mapping[input] === undefined) {
                    throw new Error("Failed to compile module " + this.name + ": Input mapping not found for input " + input);
                } else {

                    if (input_mapping[input].output_signal_indexes.length !== 2) {
                        throw new Error("Failed to compile module " + this.name + ": Input mapping for input " + input + " has " + input_mapping[input].output_signal_indexes.length + " output signal indexes, expected 1");
                    }
                }
            } else if (input_mapping[input] !== undefined) {
                if (input_mapping[input].output_signal_indexes.length !== 2) {
                    throw new Error("Failed to compile module " + this.name + ": Input mapping for input " + input + " has " + input_mapping[input].output_signal_indexes.length + " output signal indexes, expected 1");
                }
            }
        }
        var nodes = this.proofList;

        var return_actions: UnsealProofAction[] = [];
        //Used for user inputs to offset
        var new_node_index = 0;
        for (var node_id of nodes) {

            var node = this.proofs[node_id];
            var compiled_node = node.proof.compile(address_map);
            if(fork && this.forkingProof === node_id) {
                compiled_node.prepare_action.params.verifier_must_be_true = false;
            }

            if (compiled_node.prepare_action !== undefined) {
                return_actions.push(compiled_node.prepare_action);
            }


            var input_edges = this.getInputEdgesForProof(node_id);
            for (var input_edge of input_edges) {
                var module_input_key = input_edge.mapping[0];
                var module_to_input_key = input_edge.mapping[1];
                if (input_edge.from?.get_output_keys().includes(module_input_key) === false && input_edge.input_type !== ModuleEdgeInput.link) {
                    throw new Error("Failed to compile module " + this.name + ": Input key not found for input " + module_input_key);
                }
                var public_input_index = node.proof.getPublicSignals()[module_to_input_key];
                if(public_input_index === undefined) {
                    throw new Error("Failed to compile module " + this.name + ": Public input index not found for input " + module_input_key + " for proof " + node.proof.data.name);
                }
                if (input_edge.input_type === ModuleEdgeInput.user_input) {
                    if (input_mapping[module_input_key] !== undefined) {
                        return_actions.push({
                            action: ACTION_PASS_SIGNAL,
                            params: {
                                public_input_indexes: node.proof.getSignalIndex(input_edge.mapping[1]),
                                output_proof_index: input_mapping[module_input_key].output_proof_index,
                                output_signal_indexes: input_mapping[module_input_key].output_signal_indexes,
                            }
                        });
                    } else {
                        return_actions.push({
                            action: ACTION_STATIC_INPUT_FROM_USER,
                            params: {
                                module_input_key: module_input_key,
                                output_proof_index: current_proof_depth + new_node_index,
                                public_input_index: public_input_index,
                            }
                        });
                    }
                }
                if (input_edge.input_type === ModuleEdgeInput.static_input) {
                    return_actions.push({
                        action: ACTION_STATIC_INPUT,
                        params: {
                            public_input_index: public_input_index,
                            value: toPaddedHex(BigInt(input_edge.mapping[0]), 32),
                        }
                    });
                }
                //External signal passing, use the input_mapping
                if (input_edge.input_type === ModuleEdgeInput.external_input) {
                    return_actions.push({
                        action: ACTION_PASS_SIGNAL,
                        params: {
                            public_input_indexes: node.proof.getSignalIndex(input_edge.mapping[1]),
                            output_proof_index: input_mapping[input_edge.mapping[0]].output_proof_index,
                            output_signal_indexes: input_mapping[input_edge.mapping[0]].output_signal_indexes,
                        }
                    });
                }
                //Internal signal passing, use the depth
                if (input_edge.input_type === ModuleEdgeInput.signal_pass) {
                    return_actions.push({
                        action: ACTION_PASS_SIGNAL,
                        params: {
                            public_input_indexes: node.proof.getSignalIndex(input_edge.mapping[1]),
                            output_proof_index: current_proof_depth + (nodes.indexOf(input_edge.from?.id || "")), //Length 1 for default, TODO make this dynamic
                            output_signal_indexes: input_edge.from?.get_outputs()[input_edge.mapping[0]],
                        }
                    });
                }
                if (input_edge.input_type === ModuleEdgeInput.link) {
                    //Do nothing, just to define ordering
                }

            }
            new_node_index++;

            //Close it off
            if (compiled_node.validate_action !== undefined) {
                return_actions.push(compiled_node.validate_action);
            }


        }
        var output_map: {
            [key: string]: {
                output_proof_index: number;
                output_signal_index: [number, number];
            }
        } = {};
        for (var output_key of Object.keys(this.outputs)) {
            //don't care about links
            if (output_key !== "link") {
                output_map[output_key] = {
                    output_proof_index: current_proof_depth + nodes.indexOf(this.outputs[output_key].proof_key),
                    output_signal_index: this.proofs[this.outputs[output_key].proof_key].get_outputs()[this.outputs[output_key].signal_key],
                };
            }
        }


        //TODO implement
        return {
            module_id: external_node_id,
            module_name: this.name,
            new_depth: current_proof_depth + nodes.length,
            actions: return_actions,
            outputs: output_map,
        };
    }

    
}





