import { toPaddedHex } from "../../../utils";
import { IOMap, ModuleEdgeInput, ModuleProof, ProofProductionContext, UnsealConditionModule } from "../types";
import { ProofLibraryType } from "../../proofs";

/** What the application supplies when a VerifyECDSAModule proof is produced. */
export type VerifyECDSAProductionInputs = {
    /**
     * Signs the 32-byte message hash with the key of the signer fixed at sealing and returns the
     * 65-byte signature `r || s || v` as hex. The hash is signed as it is, without any prefix
     * (for an ethers key: `signingKey.sign(message_hash).serialized`).
     */
    sign: (message_hash: string) => Promise<string> | string;
    /** The signer's address. Only used to fill this module's `signer_address` output. */
    signer_address?: string;
}

/**
 * A secp256k1 signature by a signer fixed at sealing, over a value of the condition path
 * (VerifyECDSA.sol).
 *
 * Left unwired, the signed value is the opening module's `bound_reveal_value`: this package's
 * reveal value bound to the requester's reply key. The signer then approves one unseal request
 * of one requester, and nobody who sees that request can reuse the signature with a reply key of
 * their own. Wired to anything that is not request-scoped, the signature is replayable.
 */
export class VerifyECDSAModule extends UnsealConditionModule {

    constructor(
        proofLibrary: ProofLibraryType,
    ){
        super("VerifyECDSAModule",
            "Verify ECDSA Signature", proofLibrary);
        this.description = `
                This module requires a secp256k1 (ECDSA) signature by an address chosen at sealing.
                By default the signature is over a value bound to the key of whoever requests the
                unseal, so it approves that one request only.
            `;
        this.inputs = {
            signer_address: {
                type_order: ["String"],
                user_input: true,
                description: "The address whose signature is required",
                required: true
            },
            message_hash: {
                type_order: ["String"],
                user_input: false,
                description: "The 32-byte value that must be signed",
                required: true,
                request_input: "bound_reveal_value",
            },
        }

        // Only the holder of the signer's key can make the signature, and it is over `message_hash`.
        // That authenticates a request only if the signer is fixed at sealing: otherwise anyone
        // signs with a key of their own.
        this.replay_protection = { kind: "authenticates", inputs: ["message_hash"], fixed_inputs: ["signer_address"] };

        var verify_ecdsa_proof = proofLibrary.getProof("VerifyECDSA");

        var verify_ecdsa_proof_id = this.addProof(verify_ecdsa_proof);
        this.addSignalEdge(undefined, verify_ecdsa_proof_id, ["signer_address", "signer_address"], ModuleEdgeInput.user_input);
        this.addSignalEdge(undefined, verify_ecdsa_proof_id, ["message_hash", "message_hash"], ModuleEdgeInput.external_input);

        this.outputs = {
            signer_address: {
                type_order: ["String"],
                name: "signer_address",
                description: "The address of the signer",
                proof_key: verify_ecdsa_proof_id,
                signal_key: "signer_address",
                per_processor: false,
            },
            message_hash: {
                type_order: ["String"],
                name: "message_hash",
                description: "The message hash being signed",
                proof_key: verify_ecdsa_proof_id,
                signal_key: "message_hash",
            }
        }
    }

    /**
     * @param signature 65 bytes, `r || s || v`, hex
     * @param message_hash the value the chain substitutes into the proof's `message_hash` signal
     * @param signer_address the signer; the chain substitutes the address fixed at sealing
     */
    async produce_proofs(signature: string, message_hash: string, signer_address: string = "0x0"): Promise<ModuleProof> {
        const public_inputs = [[toPaddedHex(BigInt(signer_address)), toPaddedHex(BigInt(message_hash))]];
        return { proofs: [signature], public_inputs, outputs: this.obtain_outputs(public_inputs) };
    }

    override productionInputs(): IOMap {
        return {
            sign: { type_order: ["Other"], user_input: true, required: true,
                description: "Signs the 32-byte message hash with the signer's key; returns r || s || v (hex)" },
        };
    }

    /**
     * The value to sign is whatever the collection binds `message_hash` to, read from the graph:
     * the chain substitutes that value into the proof, so a signature over anything else cannot
     * verify.
     */
    override async produce(ctx: ProofProductionContext, inputs: VerifyECDSAProductionInputs): Promise<ModuleProof> {
        const message_hash = ctx.bound_inputs?.message_hash;
        if (message_hash === undefined) {
            throw new Error("VerifyECDSAModule: nothing is bound to message_hash. Wire it to an output of the opening module "
                + "(bound_reveal_value).");
        }
        const hash = toPaddedHex(BigInt(message_hash));
        return this.produce_proofs(await inputs.sign(hash), hash, inputs.signer_address);
    }
}
