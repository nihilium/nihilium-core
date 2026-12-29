// The core end-to-end gate: processors and a client on Hardhat, with real contracts and no circuits.
//
//   seal: commitments -> package of one-time P-521 + ML-KEM-1024 keys, signed twice -> seal ciphertext
//   unseal: publish the reveal value -> condition path through ChainedProofV2 (opening step, data
//           stream inclusion) -> the processor releases the one-time private keys -> vault seed
//
// plus the ways each party must refuse: tampered openings and proofs, an altered package, the wrong
// processor, a path that does not publish the reveal value, forged seal responses, a processor
// that releases keys which are not those of its package, and a second party that resends a request
// with a reply key of its own.
import { expect } from "chai";
import chai from "chai";
import chaiAsPromised from "chai-as-promised";
import hre from "hardhat";
import axios from "axios";
import * as seal from "@nihilium-pq/seal-crypto";

import { ClientSingleShareSealingProcess } from "../src/lib/client/client_single_share_sealing";
import { ClientSingleShareUnsealingProcess, WrongReleaseError } from "../src/lib/client/client_single_share_unsealing";
import { NihiliumSealingClient } from "../src/lib/client/sealing_client";
import { NihiliumUnsealingClient } from "../src/lib/client/unsealing_client";
import { InMemorySealingStateStore, InMemoryUnsealingStateStore } from "../src/lib/client/types";
import { KeyBackend, LocalKeyBackend } from "../src/lib/processor/key_backend";
import { Processor, ProcessorConfig } from "../src/lib/processor/processor";
import { IDualDataStream } from "../src/lib/data_stream/types";
import { EVMDataStreamDualMerkleNonZK } from "../src/lib/data_stream/EVMDataStreamDualMerkleNonZK";
import { UnsealPathProducer } from "../src/lib/unseal_conditions/UnsealPathProducer";
import {
    ClientProcessorSealingPhase, NihiliumSeal, ProcessorEndpoint, SealRequest, SealResponse, SingleSealStoragePackage,
    UnsealRequest, UnsealResponse,
} from "../src/types/protocol/common";
import { DataStreamFilePersistence } from "../src/lib/persistence/DataStreamFilePersistence";
import { from_json, UnsealConditionTemplate } from "../src/lib/unseal_conditions/collections/UnsealConditionTemplate";
import { createRevealOnlyCollection } from "../src/lib/unseal_conditions/templates/reveal_only_template";
import { UnsealConditionCollection } from "../src/lib/unseal_conditions/collections/UnsealConditionCollection";
import { ACTION_CHAIN_PROOF_VERIFY, ACTION_PREPARE_NEXT_PROOF, ChainedProofV2 } from "../src/lib/unseal_conditions/ChainedProofV2";
import { createKeccakMerkelTree } from "../src/lib/utils";
import { NETWORK_IDS, deployedProtocolContracts } from "../src/static_contracts";
import { StandardModuleLibrary } from "../src/lib/unseal_conditions/modules";
import { StandardProofLibrary } from "../src/lib/unseal_conditions/proofs";
import {
    openingProof, openingPublicSignals, PUBLIC_REPLY_KEY, RELEASE_RECEIPT_TYPES, requesterKeyHash, requesterPublic, SEAL_PACKAGE_TYPES,
    sealDomain, unsealRequestHash,
} from "../src/lib/seal/codec";
import { UnsealResolvers } from "../src/lib/unseal_conditions/UnsealPathProducer";
import { DefaultAnchoredOpeningProofModule } from "../src/lib/unseal_conditions/modules/standard_modules/default_anchored_opening_module";
import { VerifyECDSAModule } from "../src/lib/unseal_conditions/modules/standard_modules/verify_ecdsa";
import { toAddressMap } from "../src/static_contracts";
import { recoverVaultSeed, sealEncrypt } from "../src/lib/seal/access";
import { decryptFromVaultToString, encryptForVault, generateVaultSeed, vaultPublicKeyFor } from "../src/lib/vault/vault_crypto";

chai.use(chaiAsPromised);
// Works whether Node loads this file as CommonJS or as an ES module.
const { ethers } = hre;

const randomWord = () => ethers.hexlify(ethers.randomBytes(32));
const flipByte = (hex: string, i: number) => {
    const b = ethers.getBytes(hex);
    b[i] ^= 0x01;
    return ethers.hexlify(b);
};

async function deploy(name: string, ...args: any[]) {
    const factory = await ethers.getContractFactory(name);
    const contract: any = await factory.deploy(...args);
    deployedProtocolContracts[NETWORK_IDS.CUSTOM][name] = {
        address: await contract.getAddress(),
        bytecode: factory.bytecode,
        abi: factory.interface.fragments.map((fragment: any) => fragment),
    };
    return contract;
}

/** Calls go to in-process processors instead of over HTTP. */
function routeTo(processors: { [url: string]: Processor }) {
    const original = axios.post;
    // Bodies and answers cross the wire as JSON, as they do over HTTP.
    const wire = (v: any) => JSON.parse(JSON.stringify(v));
    (axios as any).post = async (url: string, sent: any) => {
        const body = wire(sent);
        for (const [base, processor] of Object.entries(processors)) {
            if (url === base + "/request_seal") return { status: 200, data: wire(await processor.process_seal_request(body)) };
            if (url === base + "/request_unseal") return { status: 200, data: wire(await processor.process_unseal_request(body)) };
        }
        throw new Error(`no processor at ${url}`);
    };
    return () => { (axios as any).post = original; };
}

describe("Processor-Client interaction (one-time P-521 + ML-KEM-1024 keys)", function () {
    this.timeout(600_000);

    let signers: any[];
    let chainId: bigint;
    let config: ProcessorConfig;
    let processor: Processor;
    let processor_endpoint: ProcessorEndpoint;
    let data_stream: IDualDataStream;
    let openingVerifier: any;
    let revealOnly: { collection: UnsealConditionCollection; template: UnsealConditionTemplate };

    const metadataRoot = BigInt(randomWord());
    const vault = generateVaultSeed();

    // set by the happy path, reused by the negative cases
    let single_seal: SingleSealStoragePackage;
    let unseal_request: UnsealRequest;

    async function newProcessor(signer: any, backend: KeyBackend = new LocalKeyBackend(randomWord(), randomWord()), url = "https://localhost:3000") {
        const p = new Processor(backend, signer, config);
        const identity = await p.identity();
        const endpoint: ProcessorEndpoint = {
            url, is_tor: false, server_address: identity.processor_id, hybrid_verifying_key: identity.hybrid_verifying_key,
        };
        return { processor: p, endpoint };
    }

    before(async () => {
        signers = await ethers.getSigners();
        chainId = (await ethers.provider.getNetwork()).chainId;
        openingVerifier = await deploy("OpeningVerifier");
        const top = await deploy("TopLevelMerkleProof");
        const merkle = await deploy("MerkleTreeProof");
        const entry = await deploy("KeccakTreeEntry");
        await deploy("VerifyECDSA");
        const openingAddress = await openingVerifier.getAddress();
        const chained = await deploy("ChainedProofV2", openingAddress, openingAddress);

        const tree: any = await (await ethers.getContractFactory("EmpheralDualMerkleTreeKeccak")).deploy(signers[0], 24);
        const persistence = new DataStreamFilePersistence("./test_data/" + Date.now().toString(), createKeccakMerkelTree);
        data_stream = new EVMDataStreamDualMerkleNonZK("test", persistence, await tree.getAddress(), signers[0], 0, 20, 10);
        await data_stream.initialize();

        config = {
            chained_proof: await chained.getAddress(),
            opening_verifier: openingAddress,
            anchor: {
                keccak_tree_entry: await entry.getAddress(),
                merkle_tree_proof: await merkle.getAddress(),
                top_level_merkle_proof: await top.getAddress(),
            },
        };
        ({ processor, endpoint: processor_endpoint } = await newProcessor(signers[1]));
    });

    /** A client with a fresh (uncompiled) reveal-only template; `revealOnly` keeps the latest one. */
    async function newClient(endpoint: ProcessorEndpoint = processor_endpoint): Promise<ClientSingleShareSealingProcess> {
        revealOnly = createRevealOnlyCollection(NETWORK_IDS.CUSTOM);
        const client = new ClientSingleShareSealingProcess(endpoint, [data_stream], revealOnly.template, chainId);
        await client.initialize(metadataRoot, {}, { "datastream": data_stream.getAddress() });
        return client;
    }

    /**
     * Publishes the reveal value of a package and builds the request for its first condition path,
     * proven for a fresh reply key, or for a release in the clear with `inClear`.
     */
    async function unsealRequestFor(pkg: SingleSealStoragePackage, endpoint: ProcessorEndpoint = processor_endpoint,
        opts: { inClear?: boolean, resolvers?: UnsealResolvers } = {}) {
        const template = from_json(pkg.private_package.unseal_template!, new StandardProofLibrary(), new StandardModuleLibrary());
        const unsealing = await ClientSingleShareUnsealingProcess.create({
            processor: endpoint, template, dataStreams: [data_stream], seal: pkg,
        });
        await unsealing.publish_reveal_value(data_stream.getAddress());
        while (!(await unsealing.reveal_value_published())) {
            await new Promise(resolve => setTimeout(resolve, 50));
        }
        const keys = seal.replyKeygen();
        const reply = opts.inClear
            ? { reply_key: PUBLIC_REPLY_KEY }
            : { reply_key: ethers.hexlify(keys.slice(130)), reply_secret: ethers.hexlify(keys.slice(0, 130)) };
        const { proofs, public_inputs } = await new UnsealPathProducer(template).produce(0, {
            dataStreams: [data_stream], processor: endpoint, seal: pkg, upstream: {}, reply_key: reply.reply_key,
        }, opts.resolvers ?? {});
        return { unsealing, request: await unsealing.get_unseal_request(0, proofs, public_inputs, reply), reply };
    }

    /** What a second party that has seen `request` sends: the same proofs, for a reply key of its own. */
    function resentFor(request: UnsealRequest, reply_key: string): UnsealRequest {
        const copy: UnsealRequest = JSON.parse(JSON.stringify(request));
        copy.reply_key = reply_key;
        // The opening step is a pure function of the openings, which the request carries: anyone
        // can compute it for another key. Every other proof is resent as it is.
        copy.public_signals[0] = openingPublicSignals(copy.openings, copy.body, reply_key);
        return copy;
    }

    it("seals, verifies the opening on-chain, unseals through ChainedProofV2 and recovers the secret", async () => {
        const client = await newClient();
        const request = await client.request_commitment();
        expect(ethers.getBytes(request.commitments)).to.have.length(96);
        const response = await processor.process_seal_request(request);
        single_seal = await client.process_seal_response(response);
        expect(client.get_phase()).to.equal(ClientProcessorSealingPhase.DONE);

        // the package: fixed sizes, and it names this processor, this chain and our commitments
        const pp = single_seal.private_package;
        expect(ethers.getBytes(pp.package.body)).to.have.length(1915);
        expect(ethers.getBytes(pp.package.wrapped)).to.have.length(146);
        expect(ethers.getBytes(pp.package.hybrid_signature)).to.have.length(4759);
        const fields = new seal.PackageFields(ethers.getBytes(pp.package.body));
        expect(fields.chainId).to.equal(chainId);
        expect(ethers.getAddress(ethers.hexlify(fields.processorId))).to.equal(signers[1].address);
        expect(ethers.hexlify(fields.commitments)).to.equal(request.commitments);
        expect(single_seal.public_package.package_hash).to.equal(ethers.hexlify(fields.hash));

        // the seal: the vault seed encrypted to the package's one-time keys, for the one subset {0}
        const ciphertext = sealEncrypt([pp.package.body], [[0]], vault.seed);
        const blob = await encryptForVault(vault.publicKey, "attack at dawn");

        const { unsealing, request: req } = await unsealRequestFor(single_seal);
        unseal_request = req;

        // the opening step: 96 proof bytes, 10 public signals, accepted by the Solidity verifier.
        // It is built per request, because it names the reply key of that request.
        const [openingBytes, openingSignals] = [req.proofs[0], req.public_signals[0]];
        expect(openingBytes).to.equal(openingProof(pp.openings));
        expect(ethers.getBytes(openingBytes)).to.have.length(96);
        expect(openingSignals).to.have.length(10);
        expect(openingSignals).to.deep.equal(openingPublicSignals(pp.openings, pp.package.body, req.reply_key));
        expect(await openingVerifier.verify(openingBytes, openingSignals)).to.equal(true);
        console.log(`      OpeningVerifier.verify gas: ${await openingVerifier.verify.estimateGas(openingBytes, openingSignals)}`);
        expect(BigInt(openingSignals[0]).toString()).to.equal(single_seal.public_package.reveal_value);
        expect(BigInt(openingSignals[0]) < 1n << 248n).to.equal(true);
        expect(openingSignals[1]).to.equal(pp.unseal_condition_root);
        expect(openingSignals[6]).to.equal(ethers.hexlify(fields.nonce));
        expect(openingSignals[7]).to.equal(requesterKeyHash(req.reply_key));
        const unseal_response = await processor.process_unseal_request(JSON.parse(JSON.stringify(unseal_request)));
        const released = await unsealing.process_unseal_response(unseal_response);
        expect(seal.checkReleased(ethers.getBytes(released), ethers.getBytes(pp.package.body))).to.equal(3);

        const recovered = recoverVaultSeed(ciphertext, [pp.package.body], [0], [released]);
        expect(recovered).to.equal(vault.seed);
        expect(vaultPublicKeyFor(recovered)).to.equal(vault.publicKey);
        expect(await decryptFromVaultToString(recovered, blob)).to.equal("attack at dawn");
    });

    it("the release receipt is signed by the staked identity over the package, the keys and the request", async () => {
        const { unsealing, request } = await unsealRequestFor(single_seal);
        const response = await processor.process_unseal_request(request);
        const requestHash = unsealRequestHash(request);
        const signer = ethers.verifyTypedData(sealDomain(chainId), RELEASE_RECEIPT_TYPES,
            { packageHash: single_seal.public_package.package_hash, keysHash: response.keys_hash, requestHash }, response.receipt_signature);
        expect(signer).to.equal(signers[1].address);
        // a response to another request does not open: the reply is bound to the request hash
        expect(() => unsealing.recover_released_keys({ ...response, reply: flipByte(response.reply, 300) })).to.throw(/does not open/);
        const { request: other } = await unsealRequestFor(single_seal);
        const otherResponse = await processor.process_unseal_request(other);
        // `unsealing` now holds the reply key of an older request than the one `otherResponse` answers
        expect(() => unsealing.recover_released_keys(otherResponse)).to.throw(/does not open/);
    });

    it("rejects tampered openings on-chain and tampered proofs at the processor", async () => {
        const pp = { proof: unseal_request.proofs[0], public_signals: unseal_request.public_signals[0] };
        for (const i of [0, 40, 95]) {
            expect(await openingVerifier.verify(flipByte(pp.proof, i), pp.public_signals)).to.equal(false);
        }
        const signals = [...pp.public_signals];
        signals[0] = randomWord();
        expect(await openingVerifier.verify(pp.proof, signals)).to.equal(false);
        expect(await openingVerifier.verify(pp.proof, pp.public_signals.slice(0, 6))).to.equal(false);
        expect(await openingVerifier.verify(pp.proof.slice(0, -2), pp.public_signals)).to.equal(false);

        // a data stream Merkle proof that does not verify
        const tampered = { ...unseal_request, proofs: [...unseal_request.proofs] };
        tampered.proofs[2] = flipByte(tampered.proofs[2], 5);
        await expect(processor.process_unseal_request(tampered)).to.be.rejectedWith(/Assertion error/);
        // openings that are not the package's
        const otherOpenings = { ...unseal_request.openings, rv_pre: randomWord() };
        await expect(processor.process_unseal_request({ ...unseal_request, openings: otherOpenings }))
            .to.be.rejectedWith(/not on the openings of this package|does not carry the openings/);
    });

    it("refuses a request whose package was altered", async () => {
        // a body with another commitment: the signals of the opening step are not this body's any more,
        // and with the body's own signals the opening step fails on-chain, before any key is touched
        const body = flipByte(unseal_request.body, 1800);
        await expect(processor.process_unseal_request({ ...unseal_request, body })).to.be.rejectedWith(/not on the openings of this package/);
        const signals = [openingPublicSignals(unseal_request.openings, body, unseal_request.reply_key), ...unseal_request.public_signals.slice(1)];
        await expect(processor.verify_unseal_request({ ...unseal_request, body, public_signals: signals })).to.be.rejectedWith(/Assertion error/);
        // the wrapped keys of another package of the same processor
        const other = await processor.process_seal_request(await (await newClient()).request_commitment());
        await expect(processor.process_unseal_request({ ...unseal_request, wrapped: other.wrapped })).to.be.rejectedWith(/storage key|package/);
        await expect(processor.process_unseal_request({ ...unseal_request, wrapped: flipByte(unseal_request.wrapped, 20) }))
            .to.be.rejectedWith(/do not match the hash in the package/);
    });

    it("another processor refuses the request: another identity, or another key service", async () => {
        const { processor: stranger } = await newProcessor(signers[2]);
        await expect(stranger.process_unseal_request(unseal_request)).to.be.rejectedWith(/not from this processor/);
        const { processor: sameIdentityOtherKeys } = await newProcessor(signers[1]);
        await expect(sameIdentityOtherKeys.process_unseal_request(unseal_request)).to.be.rejectedWith(/storage key/);
    });

    it("refuses a condition path that does not publish the reveal value, or publishes it elsewhere", async () => {
        // A package bound to a path that is the opening step alone. It replays and is under the
        // committed root, but nothing shows the reveal value in a data stream.
        const path = [
            { action: ACTION_PREPARE_NEXT_PROOF, params: { verifier_address: config.opening_verifier, verifier_must_be_true: true } },
            { action: ACTION_CHAIN_PROOF_VERIFY, params: { mask: 0n } },
        ];
        const tree = await createKeccakMerkelTree(20, []);
        tree.insert(await ChainedProofV2.calculateUnsealRoot(path));
        const openings = { rv_pre: randomWord(), unseal_root: ethers.toBeHex(BigInt(tree.root), 32), metadata_root: randomWord() };
        const c = seal.commitments(ethers.getBytes(openings.rv_pre), ethers.getBytes(openings.unseal_root), ethers.getBytes(openings.metadata_root));
        const pkg = await processor.process_seal_request({ version: 1, commitments: ethers.hexlify(c) });
        const proof = tree.path(1);
        const replyKey = ethers.hexlify(seal.replyKeygen().slice(130));
        const request: UnsealRequest = {
            body: pkg.body, wrapped: pkg.wrapped, openings, reply_key: replyKey,
            unseal_proof_actions: path, proofs: [openingProof(openings)], public_signals: [openingPublicSignals(openings, pkg.body, replyKey)],
            unseal_root_proof: { path_elements: proof.pathElements.map((e: any) => ethers.toBeHex(BigInt(e), 32)), path_indices: proof.pathIndices },
        };
        await expect(processor.process_unseal_request(request)).to.be.rejectedWith(/does not prove the reveal value published/);
        // the same request is fine for a processor that does not require publication
        const lax = new Processor(new LocalKeyBackend(randomWord(), randomWord()), signers[1], { ...config, anchor: undefined });
        await expect(lax.verify_unseal_request(request)).to.be.fulfilled;

        // A processor that only accepts other data streams refuses the valid request of the happy path.
        const picky = new Processor(new LocalKeyBackend(randomWord(), randomWord()), signers[1], { ...config, data_streams: [signers[5].address] });
        await expect(picky.verify_unseal_request(unseal_request)).to.be.rejectedWith(/data stream this processor does not accept/);
        const accepting = new Processor(new LocalKeyBackend(randomWord(), randomWord()), signers[1], { ...config, data_streams: [data_stream.getAddress()] });
        await expect(accepting.verify_unseal_request(unseal_request)).to.be.fulfilled;
    });

    describe("a second party resends a request with a reply key of its own", () => {
        // Mallory is anyone who sees a request: a relay between the client and the processor, or
        // the operator in front of an enclave. She wants the keys encrypted to a key of hers.
        const mallory = seal.replyKeygen();
        const malloryKey = ethers.hexlify(mallory.slice(130));
        const opensFor = (secret: Uint8Array, request: UnsealRequest, response: UnsealResponse) =>
            seal.checkReleased(seal.openReply(secret, ethers.getBytes(request.body), ethers.getBytes(unsealRequestHash(request)),
                ethers.getBytes(response.reply)), ethers.getBytes(request.body));

        it("the same request with another reply key is refused: the path was proven for the requester's key", async () => {
            await expect(processor.process_unseal_request({ ...unseal_request, reply_key: malloryKey }))
                .to.be.rejectedWith(/not proven for the reply key of this request/);
            await expect(processor.release_for_chain({ ...unseal_request, reply_key: PUBLIC_REPLY_KEY }))
                .to.be.rejectedWith(/not proven for the reply key of this request/);
        });

        it("a path of public steps only can be redone for another key: it is not protected", async () => {
            // The reveal-only path: opening step and data stream inclusion. Every step is a function
            // of public data and of the openings, which the request carries. This is the accepted
            // limit, and what the replay protection report of a template says about such a path.
            const template = from_json(single_seal.private_package.unseal_template!, new StandardProofLibrary(), new StandardModuleLibrary());
            expect(template.allPathsReplayProtected()).to.equal(false);
            expect(template.replayProtection()[0].reason).to.match(/can be redone by anyone/);

            const resent = resentFor(unseal_request, malloryKey);
            const response = await processor.process_unseal_request(resent);
            expect(opensFor(mallory.slice(0, 130), resent, response)).to.equal(3);
        });

        describe("a path with a signature over the bound reveal value", () => {
            const approver = ethers.Wallet.createRandom();
            const sign = (hash: string) => approver.signingKey.sign(hash).serialized;
            const resolvers: UnsealResolvers = { VerifyECDSAModule: () => ({ sign, signer_address: approver.address }) };
            let signed: SingleSealStoragePackage;
            let template: UnsealConditionTemplate;

            /** Opening step, data stream inclusion, then a signature by `approver`. Nothing is wired by hand. */
            function signedTemplate(): UnsealConditionTemplate {
                const proofLibrary = new StandardProofLibrary();
                const collection = new UnsealConditionCollection("Signed", "test", proofLibrary, new StandardModuleLibrary(), () => { /* noop */ });
                const opening = collection.add_node(new DefaultAnchoredOpeningProofModule(proofLibrary));
                collection.add_data_stream("datastream", opening, "dual_merkle_root");
                collection.add_node(new VerifyECDSAModule(proofLibrary));
                return collection.createTemplate(toAddressMap(NETWORK_IDS.CUSTOM));
            }

            before(async () => {
                template = signedTemplate();
                const client = new ClientSingleShareSealingProcess(processor_endpoint, [data_stream], template, chainId);
                await client.initialize(metadataRoot, { signer_address: BigInt(approver.address) }, { "datastream": data_stream.getAddress() });
                signed = await client.process_seal_response(await processor.process_seal_request(await client.request_commitment()));
            });

            it("the template reports the path as protected", async () => {
                expect(template.allPathsReplayProtected()).to.equal(true);
                const stored = from_json(signed.private_package.unseal_template!, new StandardProofLibrary(), new StandardModuleLibrary());
                expect(stored.replayProtection().map((p) => p.protected)).to.deep.equal([true]);
            });

            it("the requester is served, and the signature is over a value that names her reply key", async () => {
                const { unsealing, request, reply } = await unsealRequestFor(signed, processor_endpoint, { resolvers });
                const signature = request.proofs[request.proofs.length - 1];
                const [signer, message] = request.public_signals[request.public_signals.length - 1];
                expect(BigInt(signer)).to.equal(BigInt(approver.address));
                expect(message).to.equal(request.public_signals[0][8]);
                expect(ethers.recoverAddress(message, signature)).to.equal(approver.address);
                // another reply key gives another value to sign
                expect(openingPublicSignals(request.openings, request.body, malloryKey)[8]).to.not.equal(message);

                const response = await processor.process_unseal_request(JSON.parse(JSON.stringify(request)));
                const released = await unsealing.process_unseal_response(response);
                expect(seal.checkReleased(ethers.getBytes(released), ethers.getBytes(signed.private_package.package.body))).to.equal(3);
                expect(reply.reply_key).to.equal(request.reply_key);
            });

            it("the same proofs are refused for another reply key, however the request is rebuilt", async () => {
                const { request } = await unsealRequestFor(signed, processor_endpoint, { resolvers });
                // as it is, with her key
                await expect(processor.process_unseal_request({ ...request, reply_key: malloryKey }))
                    .to.be.rejectedWith(/not proven for the reply key of this request/);
                // with the opening step redone for her key: the approver's signature is over the
                // requester's bound value, and the chain now feeds the signature step Mallory's
                const resent = resentFor(request, malloryKey);
                await expect(processor.process_unseal_request(resent)).to.be.rejected;
                await expect(processor.verify_unseal_request(resent)).to.be.rejectedWith(/Assertion error|Invalid chained proof/);
                // also carrying her bound value into the signature step's own signals does not help
                const patched: UnsealRequest = JSON.parse(JSON.stringify(resent));
                patched.public_signals[patched.public_signals.length - 1][1] = resent.public_signals[0][8];
                await expect(processor.verify_unseal_request(patched)).to.be.rejectedWith(/Assertion error|Invalid chained proof/);
                // signing that value herself does not help either: the signer was fixed at sealing
                const own = ethers.Wallet.createRandom();
                patched.proofs[patched.proofs.length - 1] = own.signingKey.sign(resent.public_signals[0][8]).serialized;
                await expect(processor.verify_unseal_request(patched)).to.be.rejectedWith(/Assertion error|Invalid chained proof/);
                // and naming herself as the signer contradicts the address the path was sealed with
                patched.public_signals[patched.public_signals.length - 1][0] = ethers.zeroPadValue(own.address.toLowerCase(), 32);
                await expect(processor.verify_unseal_request(patched)).to.be.rejectedWith(/Assertion error|Invalid chained proof|hash mismatch/);
                // nor can she turn the request into a release in the clear
                const inClear = resentFor(request, PUBLIC_REPLY_KEY);
                expect(inClear.public_signals[0][7]).to.equal(requesterPublic());
                await expect(processor.release_for_chain(inClear)).to.be.rejectedWith(/Assertion error|Invalid chained proof/);

                // the untouched request still works
                await expect(processor.verify_unseal_request(request)).to.be.fulfilled;
            });

            it("a release in the clear needs a path proven for that, with the approver's signature over it", async () => {
                const { request } = await unsealRequestFor(signed, processor_endpoint, { resolvers, inClear: true });
                expect(request.reply_key).to.equal(PUBLIC_REPLY_KEY);
                expect(request.public_signals[0][7]).to.equal(requesterPublic());
                await expect(processor.process_unseal_request(request)).to.be.rejectedWith(/answered on-chain/);
                const keys = await processor.release_for_chain(request);
                expect(seal.checkReleased(ethers.getBytes(keys), ethers.getBytes(signed.private_package.package.body))).to.equal(3);
                // and it cannot be turned into a private release for someone else
                await expect(processor.verify_unseal_request(resentFor(request, malloryKey))).to.be.rejectedWith(/Assertion error|Invalid chained proof/);
            });
        });
    });

    it("the client refuses a forged or foreign seal response", async () => {
        const forge = async (mutate: (r: SealResponse, request: SealRequest) => Promise<SealResponse | void> | SealResponse | void, error: RegExp) => {
            const client = await newClient();
            const request = await client.request_commitment();
            let response = await processor.process_seal_request(request);
            response = (await mutate(response, request)) ?? response;
            await expect(client.process_seal_response(response)).to.be.rejectedWith(error);
            expect(client.get_phase()).to.equal(ClientProcessorSealingPhase.ERROR);
        };
        // the hybrid signature: one byte in the ECDSA half, one in the ML-DSA half
        await forge(r => { r.hybrid_signature = flipByte(r.hybrid_signature, 10); }, /Invalid processor signature/);
        await forge(r => { r.hybrid_signature = flipByte(r.hybrid_signature, 4000); }, /Invalid processor signature/);
        // a one-time key swapped after signing
        await forge(r => { r.body = flipByte(r.body, 400); }, /Malformed seal package|Invalid processor signature/);
        // a package for other commitments
        await forge(async () => processor.process_seal_request({ version: 1, commitments: ethers.hexlify(ethers.randomBytes(96)) }),
            /echo the requested commitments/);
        // a package of another processor: its own keys and identity, both signatures valid
        const { processor: other } = await newProcessor(signers[2]);
        await forge(async (_r, request) => other.process_seal_request(request), /names another processor/);
        // the right identity with the wrong key service
        const { processor: impostor } = await newProcessor(signers[1]);
        await forge(async (_r, request) => impostor.process_seal_request(request), /Invalid processor signature/);
        // a commitment signature by a key that is not the staked identity
        await forge(async (r) => {
            const packageHash = ethers.hexlify(new seal.PackageFields(ethers.getBytes(r.body)).hash);
            r.commitment_signature = await signers[3].signTypedData(sealDomain(chainId), SEAL_PACKAGE_TYPES, { packageHash });
        }, /Invalid commitment signature/);
        // a client that expects another chain
        const client = new ClientSingleShareSealingProcess(processor_endpoint, [data_stream], createRevealOnlyCollection(NETWORK_IDS.CUSTOM).template, 1n);
        await client.initialize(metadataRoot, {}, { "datastream": data_stream.getAddress() });
        const response = await processor.process_seal_request(await client.request_commitment());
        await expect(client.process_seal_response(response)).to.be.rejectedWith(/is for chain/);
    });

    it("a processor that releases keys which are not its package's is caught, with evidence", async () => {
        // A key service that answers every release with other key material.
        class WrongKeys implements KeyBackend {
            inner: KeyBackend;
            constructor(inner: KeyBackend) { this.inner = inner; }
            verifyingKey() { return this.inner.verifyingKey(); }
            createPackage(c: bigint, id: string, commitments: string) { return this.inner.createPackage(c, id, commitments); }
            async release(request: UnsealRequest, requestHash: string) {
                const keys = new Uint8Array(130);
                keys.set(ethers.randomBytes(129), 1); // a P-521 scalar below the group order, then a random seed
                const packageHash = new seal.PackageFields(ethers.getBytes(request.body)).hash;
                const reply = seal.encryptReply(ethers.getBytes(request.reply_key), packageHash, ethers.getBytes(requestHash), keys);
                return { reply: ethers.hexlify(reply), keys_hash: ethers.hexlify(seal.keysHash(keys)) };
            }
        }
        const { processor: cheat, endpoint } = await newProcessor(signers[4], new WrongKeys(new LocalKeyBackend(randomWord(), randomWord())));
        const client = await newClient(endpoint);
        const pkg = await client.process_seal_response(await cheat.process_seal_request(await client.request_commitment()));
        const { unsealing, request } = await unsealRequestFor(pkg, endpoint);
        const response: UnsealResponse = await cheat.process_unseal_request(request);

        let caught: WrongReleaseError | undefined;
        try { await unsealing.process_unseal_response(response); } catch (e) { caught = e as WrongReleaseError; }
        expect(caught).to.be.instanceOf(WrongReleaseError);
        const ev = caught!.evidence;
        expect(ev.key_check).to.equal(0);
        expect(ev.processor_id).to.equal(signers[4].address);

        // What a slashing contract will check: the processor committed to the package, signed a
        // receipt for these keys, and the keys do not match the package's public keys.
        const packageHash = ethers.keccak256(ev.package_body);
        expect(ethers.verifyTypedData(sealDomain(chainId), SEAL_PACKAGE_TYPES, { packageHash }, ev.commitment_signature)).to.equal(ev.processor_id);
        expect(ethers.verifyTypedData(sealDomain(chainId), RELEASE_RECEIPT_TYPES,
            { packageHash, keysHash: ev.keys_hash, requestHash: ev.request_hash }, ev.receipt_signature)).to.equal(ev.processor_id);
        expect(ethers.keccak256(ev.released_keys)).to.equal(ev.keys_hash);
        expect(seal.checkReleased(ethers.getBytes(ev.released_keys), ethers.getBytes(ev.package_body))).to.equal(0);
    });

    describe("several processors", function () {
        let endpoints: ProcessorEndpoint[];
        let restore: () => void;

        before(async () => {
            const made = await Promise.all([6, 7, 8].map((s, i) => newProcessor(signers[s], undefined, `https://processor-${i}.test`)));
            endpoints = made.map((m) => m.endpoint);
            restore = routeTo(Object.fromEntries(made.map((m) => [m.endpoint.url, m.processor])));
        });
        after(() => restore());

        const sealingClient = (access: number | { subsets: number[][] }) => {
            const client = new NihiliumSealingClient(endpoints, [data_stream], createRevealOnlyCollection(NETWORK_IDS.CUSTOM).template, access, { chainId });
            client.set_state_store(new InMemorySealingStateStore());
            return client;
        };
        const unsealingClient = (s: NihiliumSeal) => new NihiliumUnsealingClient(s, endpoints, [data_stream], { store: new InMemoryUnsealingStateStore() });

        it("2-of-3: any two processors open the seal, one does not, and the vault key decrypts", async () => {
            const sealing = sealingClient(2);
            const s = await sealing.start_sealing(metadataRoot);
            expect(s.packages).to.have.length(3);
            expect(s.access.subsets).to.deep.equal([[0, 1], [0, 2], [1, 2]]);
            // 133 + 3 * 1568 bytes of key encapsulation, then 3 subsets of 48 bytes plus their member lists
            console.log(`      2-of-3 seal ciphertext: ${ethers.getBytes(s.ciphertext).length} bytes`);
            const blob = await encryptForVault(s.vault_public_key!, "three may keep a secret");
            // each package has its own reveal value and its own one-time keys
            expect(new Set(s.packages.map((p) => p.public_package.reveal_value)).size).to.equal(3);

            const seeds: string[] = [];
            for (const subset of [[0, 1], [1, 2], [0, 2]]) {
                const unsealing = unsealingClient(JSON.parse(JSON.stringify(s)));
                const seed = await unsealing.start_unsealing(subset);
                seeds.push(seed);
                expect(await unsealing.decrypt_vault_blob_to_string(blob)).to.equal("three may keep a secret");
            }
            expect(new Set(seeds).size).to.equal(1);
            expect(vaultPublicKeyFor(seeds[0])).to.equal(s.vault_public_key);
            await expect(unsealingClient(s).start_unsealing([1])).to.be.rejectedWith(/do not cover a qualifying subset/);
        });

        it("a structure that is not a threshold: {0} alone, or {1,2} together", async () => {
            const s = await sealingClient({ subsets: [[2, 1], [0]] }).start_sealing(metadataRoot);
            expect(s.access.subsets).to.deep.equal([[0], [1, 2]]);
            expect(await unsealingClient(s).start_unsealing([0])).to.have.length(66);
            const seed = await unsealingClient(s).start_unsealing([1, 2]);
            expect(vaultPublicKeyFor(seed)).to.equal(s.vault_public_key);
            await expect(unsealingClient(s).start_unsealing([1])).to.be.rejectedWith(/do not cover a qualifying subset/);
            await expect(unsealingClient(s).start_unsealing([2])).to.be.rejectedWith(/do not cover a qualifying subset/);
            // the default choice is the first qualifying subset
            expect(await unsealingClient(s).start_unsealing()).to.equal(seed);
        });

        it("a seal whose ciphertext was swapped for another seal's does not open", async () => {
            const a = await sealingClient(2).start_sealing(metadataRoot);
            const b = await sealingClient(2).start_sealing(metadataRoot + 1n);
            await expect(unsealingClient({ ...a, ciphertext: b.ciphertext }).start_unsealing([0, 1])).to.be.rejectedWith(/cannot be opened/);
        });

        it("refuses access structures that are empty, redundant or out of range", async () => {
            expect(() => sealingClient(4)).to.throw(/greater than the number of processors/);
            expect(() => sealingClient(0)).to.throw(/less than 1/);
            expect(() => sealingClient({ subsets: [] })).to.throw(/at least one qualifying subset/);
            expect(() => sealingClient({ subsets: [[0, 3]] })).to.throw(/out of range/);
            expect(() => sealingClient({ subsets: [[0, 0]] })).to.throw(/repeated/);
            expect(() => sealingClient({ subsets: [[0], [0, 1]] })).to.throw(/already qualifies/);
            expect(() => sealingClient({ subsets: [[0, 1], [1, 0]] })).to.throw(/listed twice/);
            expect(() => new NihiliumSealingClient(endpoints, [data_stream], createRevealOnlyCollection(NETWORK_IDS.CUSTOM).template, 2,
                { chainId, maxSubsets: 2 })).to.throw(/more than the limit/);
        });
    });
});
