// The operator service with its keys in an enclave: what EnclaveKeyBackend sends to the key
// service of apps/tee-verifier, and what the operator service does with the answers.
//
// The enclave here is a stand-in inside this process. It checks every request against the
// schema the Rust service parses (field names, hex quantities, one entry per action) and holds
// its keys through the same crate. It does NOT evaluate the condition path: that is the
// enclave's own job, covered by apps/tee-verifier/tests/integration/tests/key_release.rs.
import { expect } from "chai";
import chai from "chai";
import chaiAsPromised from "chai-as-promised";
import axios from "axios";
import hre from "hardhat";
import * as seal from "@nihilium-pq/seal-crypto";

import { NihiliumSealingClient } from "../src/lib/client/sealing_client";
import { NihiliumUnsealingClient } from "../src/lib/client/unsealing_client";
import { InMemorySealingStateStore, InMemoryUnsealingStateStore } from "../src/lib/client/types";
import { EnclaveError, EnclaveKeyBackend } from "../src/lib/processor/key_backend";
import { Processor } from "../src/lib/processor/processor";
import { createRevealOnlyCollection } from "../src/lib/unseal_conditions/templates/reveal_only_template";
import { vaultPublicKeyFor } from "../src/lib/vault/vault_crypto";
import { NETWORK_IDS } from "../src/static_contracts";
import { openingProof, openingPublicSignals, requesterKeyHash } from "../src/lib/seal/codec";
import { randomWord, routeTo, SealEnvironment, setupSealEnvironment } from "./helpers/seal_env";

chai.use(chaiAsPromised);
const { ethers } = hre;
const ENCLAVE = "http://enclave.test";
const isHex = (v: any, bytes?: number) => typeof v === "string" && /^0x([0-9a-fA-F]{2})*$/.test(v) && (bytes === undefined || v.length === 2 + 2 * bytes);
const isQuantity = (v: any) => typeof v === "string" && /^0x(0|[1-9a-f][0-9a-f]*)$/.test(v);

describe("EnclaveKeyBackend (operator service in front of an enclave key service)", function () {
    this.timeout(600_000);

    let env: SealEnvironment;
    let keys: seal.ProcessorKeys;
    let originalGet: any, originalPost: any;
    let releases: any[] = [];
    // What the stand-in answers a release with, when it should refuse.
    let refuse: { status: number, code: string, message: string } | undefined;

    const envelope = (payload: any) => ({ payload, payload_abi: "0x", signer: ethers.ZeroAddress });

    before(async () => {
        env = await setupSealEnvironment();
        keys = new seal.ProcessorKeys(ethers.getBytes(randomWord()), ethers.getBytes(randomWord()));
        originalGet = axios.get;
        originalPost = axios.post;
        (axios as any).get = async (url: string) => {
            if (url !== ENCLAVE + "/key/identity") return originalGet.call(axios, url);
            const key = keys.verifyingKey();
            return { status: 200, data: envelope({ hybridVerifyingKey: ethers.hexlify(key), hybridKeyId: ethers.hexlify(seal.verifyingKeyId(key)) }) };
        };
    });
    after(() => {
        (axios as any).get = originalGet;
        (axios as any).post = originalPost;
    });

    /** The stand-in enclave's two POST routes; anything else goes to the processors of `routes`. */
    function installEnclave(next: (url: string, body: any) => Promise<any>) {
        (axios as any).post = async (url: string, body: any) => {
            if (url === ENCLAVE + "/key/package") {
                expect(Object.keys(body).sort()).to.deep.equal(["commitments", "processor_id"]);
                expect(isHex(body.commitments, 96)).to.equal(true);
                expect(ethers.getAddress(body.processor_id)).to.equal(body.processor_id);
                const pkg = keys.createPackage(env.chainId, ethers.getBytes(body.processor_id), ethers.getBytes(body.commitments));
                return { status: 200, data: envelope({ body: ethers.hexlify(pkg.body), wrapped: ethers.hexlify(pkg.wrapped), hybridSignature: ethers.hexlify(pkg.signature) }) };
            }
            if (url === ENCLAVE + "/key/release") {
                // exactly the fields the Rust service parses
                expect(Object.keys(body).sort()).to.deep.equal(["body", "openings", "path_proof", "reply_key", "request_hash", "steps", "wrapped"]);
                expect(Object.keys(body.openings).sort()).to.deep.equal(["metadata_root", "rv_pre", "unseal_root"]);
                expect(isHex(body.request_hash, 32) && isHex(body.reply_key, 1701) && isHex(body.body, 1915) && isHex(body.wrapped, 146)).to.equal(true);
                expect(isQuantity(body.path_proof.index)).to.equal(true);
                for (const e of body.path_proof.elements) expect(isHex(e, 32)).to.equal(true);
                for (const step of body.steps) {
                    switch (step.action) {
                        case "prepare_next_proof":
                            expect(Object.keys(step).sort()).to.deep.equal(["action", "must_be_true", "proof", "public_inputs", "verifier"]);
                            expect(step.must_be_true).to.be.a("boolean");
                            expect(isHex(step.proof)).to.equal(true);
                            for (const v of step.public_inputs) expect(isHex(v, 32)).to.equal(true);
                            break;
                        case "pass_signal":
                            expect(step.public_input_indexes).to.have.length(2);
                            expect(step.output_signal_indexes).to.have.length(2);
                            for (const v of [...step.public_input_indexes, ...step.output_signal_indexes]) expect(isQuantity(v)).to.equal(true);
                            break;
                        case "chain_proof_verify":
                            expect(isQuantity(step.mask)).to.equal(true);
                            break;
                        case "validate_data_root":
                            expect(ethers.getAddress(step.datastream)).to.equal(step.datastream);
                            expect(isQuantity(step.output_signal_index)).to.equal(true);
                            break;
                        case "static_input":
                            expect(isQuantity(step.public_input_index) && isHex(step.value, 32)).to.equal(true);
                            break;
                        default:
                            throw new Error("unknown action " + step.action);
                    }
                }
                releases.push(body);
                if (refuse) return { status: refuse.status, data: envelope({ status: refuse.status, code: refuse.code, message: refuse.message }) };
                const o = body.openings;
                const opened = keys.openRequest(ethers.getBytes(body.body), ethers.getBytes(body.wrapped),
                    ethers.getBytes(o.rv_pre), ethers.getBytes(o.unseal_root), ethers.getBytes(o.metadata_root));
                const packageHash = ethers.hexlify(opened.packageHash);
                const released = opened.release(ethers.getBytes(body.reply_key), ethers.getBytes(body.request_hash));
                return { status: 200, data: envelope({ reply: ethers.hexlify(released.reply), clear: released.clear, keysHash: ethers.hexlify(released.keysHash),
                    packageHash, requestHash: body.request_hash, blockNumber: 1, blockHash: ethers.ZeroHash }) };
            }
            return next(url, body);
        };
    }

    it("seals and unseals with the keys behind the enclave interface", async () => {
        const backend = new EnclaveKeyBackend(ENCLAVE + "/");
        const { processor, endpoint } = await env.newProcessor(env.signers[1], "http://operator.test", backend);
        expect(endpoint.hybrid_verifying_key).to.equal(ethers.hexlify(keys.verifyingKey()));

        // the operator service is reached by the client; it reaches the enclave
        const restore = routeTo({ [endpoint.url]: processor });
        const toProcessors = (axios as any).post;
        installEnclave(toProcessors);
        try {
            const sealing = new NihiliumSealingClient([endpoint], [env.data_stream], createRevealOnlyCollection(NETWORK_IDS.CUSTOM).template, 1, { chainId: env.chainId });
            sealing.set_state_store(new InMemorySealingStateStore());
            const sealed = await sealing.start_sealing(BigInt(randomWord()));
            // the package names the operator's staked identity, and the enclave's key signed it
            expect(sealed.packages[0].public_package.processor_id).to.equal(env.signers[1].address);

            const unsealing = new NihiliumUnsealingClient(sealed, [endpoint], [env.data_stream], { store: new InMemoryUnsealingStateStore() });
            const seed = await unsealing.start_unsealing([0]);
            expect(vaultPublicKeyFor(seed)).to.equal(sealed.vault_public_key);

            // what the enclave was asked: the default path, opening step first
            expect(releases).to.have.length(1);
            const sent = releases[0];
            expect(sent.steps[0].action).to.equal("prepare_next_proof");
            expect(sent.steps[0].verifier).to.equal(ethers.getAddress(env.config.opening_verifier));
            expect(sent.steps[0].must_be_true).to.equal(true);
            // the opening step names the reply key of the request: the enclave releases to that key only
            const pp = sealed.packages[0].private_package;
            expect(sent.steps[0].public_inputs).to.deep.equal(openingPublicSignals(pp.openings, pp.package.body, sent.reply_key));
            expect(sent.steps[0].public_inputs).to.have.length(10);
            expect(sent.steps[0].public_inputs[7]).to.equal(requesterKeyHash(sent.reply_key));
            expect(sent.steps[0].proof).to.equal(openingProof(pp.openings));
            expect(sent.steps[1].action).to.equal("chain_proof_verify");
            expect(sent.steps[sent.steps.length - 1].action).to.equal("validate_data_root");
            expect(sent.steps.filter((s: any) => s.action === "prepare_next_proof")).to.have.length(5);
            // the path is the first of the committed tree: position 1 (position 0 is the tree's fixed leaf)
            expect(sent.path_proof.index).to.equal("0x1");
            expect(sent.path_proof.elements).to.have.length(20);

            // An enclave refusal reaches the caller with the enclave's reason.
            refuse = { status: 409, code: "condition_does_not_hold", message: "the path is not under the unseal root" };
            const again = new NihiliumUnsealingClient(sealed, [endpoint], [env.data_stream], { store: new InMemoryUnsealingStateStore() });
            const failure = await again.start_unsealing([0]).then(() => undefined, (e) => e);
            expect(failure).to.be.instanceOf(EnclaveError);
            expect(failure.code).to.equal("condition_does_not_hold");
            expect(failure.status).to.equal(409);
        } finally {
            refuse = undefined;
            restore();
        }
    });

    it("refuses a package the enclave made for another chain", async () => {
        const backend = new EnclaveKeyBackend(ENCLAVE);
        (axios as any).post = async () => {
            const pkg = keys.createPackage(1n, ethers.getBytes(env.signers[1].address), ethers.randomBytes(96));
            return { status: 200, data: envelope({ body: ethers.hexlify(pkg.body), wrapped: ethers.hexlify(pkg.wrapped), hybridSignature: ethers.hexlify(pkg.signature) }) };
        };
        await expect(backend.createPackage(env.chainId, env.signers[1].address, ethers.hexlify(ethers.randomBytes(96))))
            .to.be.rejectedWith(/packages for chain 1/);
    });
});
