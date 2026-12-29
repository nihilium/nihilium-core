import { assert } from "chai";
import hre from "hardhat";
import * as seal from "@nihilium-pq/seal-crypto";

import { LocalKeyBackend } from "../src/lib/processor/key_backend";
import { Processor } from "../src/lib/processor/processor";
import {
    isPublicRequest, openingProof, openingPublicSignals, PUBLIC_REPLY_KEY, RELEASE_RECEIPT_TYPES, requesterKeyHash, requesterPublic,
    SEAL_PACKAGE_TYPES, sealDomain, unsealRequestHash,
} from "../src/lib/seal/codec";
import { Openings, SealResponse, UnsealRequest } from "../src/lib/seal/types";
import { ACTION_CHAIN_PROOF_VERIFY, ACTION_PREPARE_NEXT_PROOF, ChainedProofV2 } from "../src/lib/unseal_conditions/ChainedProofV2";
import { UnsealProofAction } from "../src/lib/unseal_conditions/types";
import { createKeccakMerkelTree } from "../src/lib/utils";

// Works whether Node loads this file as CommonJS or as an ES module (see opening_verifier.test.ts).
const { ethers } = hre;

/**
 * The operator service with keys held locally, against real contracts: what it signs at sealing,
 * and what it requires before it releases a key.
 *
 * The package is bound to two condition paths. Path A is the opening step alone; path B adds a
 * second step. Requests use one path and prove that it is under the committed root.
 */
describe("Processor: signing and release rules", function () {
    this.timeout(120_000);

    let processor: Processor;
    let signer: any;
    let chainId: bigint;
    let opening: string, alwaysTrue: string, alwaysFalse: string, chained: string;
    let pathA: UnsealProofAction[], pathB: UnsealProofAction[];
    let openings: Openings;
    let pkg: SealResponse;
    let verifyingKey: string;
    let tree: any;

    const step = (verifier: string, mustBeTrue = true): UnsealProofAction[] => [
        { action: ACTION_PREPARE_NEXT_PROOF, params: { verifier_address: verifier, verifier_must_be_true: mustBeTrue } },
        { action: ACTION_CHAIN_PROOF_VERIFY, params: { mask: 0n } },
    ];
    const randomWord = () => ethers.hexlify(ethers.randomBytes(32));

    /** A valid request along `path`, which sits at `index` in the committed tree. */
    function request(path: UnsealProofAction[], index: number, replyPublic: Uint8Array): UnsealRequest {
        const proof = tree.path(index + 1);
        const extra = path.length / 2 - 1;
        return {
            body: pkg.body,
            wrapped: pkg.wrapped,
            openings,
            reply_key: ethers.hexlify(replyPublic),
            unseal_proof_actions: path,
            proofs: [openingProof(openings), ...Array(extra).fill("0x")],
            // ChainedProofV2 requires every proof to have at least one public signal
            public_signals: [openingPublicSignals(openings, pkg.body, ethers.hexlify(replyPublic)), ...Array(extra).fill([ethers.ZeroHash])],
            unseal_root_proof: {
                path_elements: proof.pathElements.map((e: any) => ethers.toBeHex(BigInt(e), 32)),
                path_indices: proof.pathIndices,
            },
        };
    }

    async function refused(req: UnsealRequest, reason: RegExp) {
        try {
            await processor.process_unseal_request(req);
        } catch (e: any) {
            assert.match(String(e.message), reason);
            return;
        }
        assert.fail(`the request was served; expected a refusal matching ${reason}`);
    }

    before(async () => {
        [signer] = await ethers.getSigners();
        chainId = (await ethers.provider.getNetwork()).chainId;
        const deploy = async (name: string, ...args: any[]) =>
            await (await (await ethers.getContractFactory(name)).deploy(...args)).getAddress();
        opening = await deploy("OpeningVerifier");
        alwaysTrue = await deploy("TestVerifyAlwaysTrue");
        alwaysFalse = await deploy("TestVerifyAlwaysFalse");
        chained = await deploy("ChainedProofV2", opening, opening);

        pathA = step(opening);
        pathB = [...step(opening), ...step(alwaysTrue)];
        // index 0 of the tree is its fixed first leaf; committed paths follow
        tree = await createKeccakMerkelTree(20, []);
        tree.insert(await ChainedProofV2.calculateUnsealRoot(pathA));
        tree.insert(await ChainedProofV2.calculateUnsealRoot(pathB));
        openings = { rv_pre: randomWord(), unseal_root: ethers.toBeHex(BigInt(tree.root), 32), metadata_root: randomWord() };

        const backend = new LocalKeyBackend(randomWord(), randomWord());
        verifyingKey = await backend.verifyingKey();
        processor = new Processor(backend, signer, { chained_proof: chained, opening_verifier: opening });
        const c = seal.commitments(ethers.getBytes(openings.rv_pre), ethers.getBytes(openings.unseal_root), ethers.getBytes(openings.metadata_root));
        pkg = await processor.process_seal_request({ version: 1, commitments: ethers.hexlify(c) });
    });

    it("returns a package with a valid hybrid signature and a commitment signature by the staked identity", async () => {
        seal.verifyPackage(ethers.getBytes(verifyingKey), ethers.getBytes(pkg.body), ethers.getBytes(pkg.hybrid_signature));
        const fields = new seal.PackageFields(ethers.getBytes(pkg.body));
        assert.equal(ethers.getAddress(ethers.hexlify(fields.processorId)), signer.address);
        assert.equal(fields.chainId, chainId);
        const packageHash = ethers.hexlify(fields.hash);
        const recovered = ethers.verifyTypedData(sealDomain(chainId), SEAL_PACKAGE_TYPES, { packageHash }, pkg.commitment_signature);
        assert.equal(recovered, signer.address);
        // the digest is the one the Rust crate computes, which is the one a contract will check
        assert.equal(ethers.TypedDataEncoder.hash(sealDomain(chainId), SEAL_PACKAGE_TYPES, { packageHash }),
            ethers.hexlify(seal.packageDigest(chainId, fields.hash)));
        assert.deepEqual((await processor.identity()), {
            processor_id: signer.address,
            hybrid_verifying_key: verifyingKey,
            hybrid_key_id: ethers.keccak256(verifyingKey),
        });
    });

    for (const [name, index] of [["the first", 0], ["the second", 1]] as [string, number][]) {
        it(`releases keys that match the package along ${name} committed path, with a receipt`, async () => {
            const reply = seal.replyKeygen();
            const req = request(index === 0 ? pathA : pathB, index, reply.slice(130));
            const res = await processor.process_unseal_request(req);
            const requestHash = unsealRequestHash(req);
            const keys = seal.openReply(reply.slice(0, 130), ethers.getBytes(pkg.body), ethers.getBytes(requestHash), ethers.getBytes(res.reply));
            assert.equal(seal.checkReleased(keys, ethers.getBytes(pkg.body)), 3);
            assert.equal(ethers.hexlify(seal.keysHash(keys)), res.keys_hash);
            const packageHash = ethers.hexlify(new seal.PackageFields(ethers.getBytes(pkg.body)).hash);
            const recovered = ethers.verifyTypedData(sealDomain(chainId), RELEASE_RECEIPT_TYPES,
                { packageHash, keysHash: res.keys_hash, requestHash }, res.receipt_signature);
            assert.equal(recovered, signer.address);
        });
    }

    it("refuses a path that is not under the committed root, even if it replays correctly", async () => {
        // Starts with the opening step on the right openings and every step verifies, but the
        // package was never bound to it. This is the check the previous processor did not make.
        const rogue = [...step(opening), ...step(alwaysTrue), ...step(alwaysTrue)];
        const req = request(rogue, 0, seal.replyKeygen().slice(130));
        await refused(req, /not under the committed unseal root/);
    });

    it("refuses a committed path presented with the Merkle proof of another", async () => {
        await refused(request(pathB, 0, seal.replyKeygen().slice(130)), /not under the committed unseal root/);
    });

    it("refuses a path whose first step is not the opening step", async () => {
        await refused(request(step(alwaysTrue), 0, seal.replyKeygen().slice(130)), /does not start with the opening step/);
        await refused(request([...step(alwaysTrue), ...step(opening)], 0, seal.replyKeygen().slice(130)), /does not start with the opening step/);
    });

    it("refuses an opening step that expects the verifier to fail", async () => {
        await refused(request(step(opening, false), 0, seal.replyKeygen().slice(130)), /does not start with the opening step/);
    });

    it("refuses openings that are not those of the package", async () => {
        const req = request(pathA, 0, seal.replyKeygen().slice(130));
        req.openings = { ...openings, rv_pre: randomWord() };
        req.proofs[0] = openingProof(req.openings);
        req.public_signals[0] = openingPublicSignals(req.openings, pkg.body, req.reply_key);
        // the opening step now fails on-chain: the commitments in the signals are not the package's
        await refused(req, /./);
        // signals of the true openings with a proof of other openings
        const mixed = request(pathA, 0, seal.replyKeygen().slice(130));
        mixed.proofs[0] = openingProof({ ...openings, metadata_root: randomWord() });
        await refused(mixed, /does not carry the openings of this request/);
        // signals that are not those of this package
        const foreign = request(pathA, 0, seal.replyKeygen().slice(130));
        foreign.public_signals[0] = [...foreign.public_signals[0]];
        foreign.public_signals[0][3] = randomWord();
        await refused(foreign, /not on the openings of this package/);
    });

    it("releases only to the reply key the path was proven for", async () => {
        const alice = seal.replyKeygen();
        const mallory = ethers.hexlify(seal.replyKeygen().slice(130));
        const req = request(pathB, 1, alice.slice(130));
        // the opening step names the hash of the reply key
        assert.equal(req.public_signals[0][7], requesterKeyHash(req.reply_key));
        assert.lengthOf(req.public_signals[0], 10);

        // Alice's proofs with another reply key, or as a request for a release in the clear
        await refused({ ...req, reply_key: mallory }, /not proven for the reply key of this request/);
        await refused({ ...req, reply_key: PUBLIC_REPLY_KEY }, /answered on-chain|not proven for the reply key/);
        try {
            await processor.release_for_chain({ ...req, reply_key: PUBLIC_REPLY_KEY });
            assert.fail("a path proven for a reply key was released in the clear");
        } catch (e: any) {
            assert.match(String(e.message), /not proven for the reply key of this request/);
        }
        // a reply key that is not a key at all
        await refused({ ...req, reply_key: "0x04" + "00".repeat(40) }, /./);

        // Alice herself is served, and only her key opens the answer
        const res = await processor.process_unseal_request(req);
        const requestHash = ethers.getBytes(unsealRequestHash(req));
        const body = ethers.getBytes(pkg.body);
        assert.equal(seal.checkReleased(seal.openReply(alice.slice(0, 130), body, requestHash, ethers.getBytes(res.reply)), body), 3);
    });

    it("releases in the clear only for a request that was proven for exactly that", async () => {
        const req = request(pathB, 1, new Uint8Array(0));
        assert.isTrue(isPublicRequest(req));
        assert.equal(req.public_signals[0][7], requesterPublic());
        // not over HTTP: a release in the clear is for posting on-chain
        await refused(req, /answered on-chain/);
        const keys = await processor.release_for_chain(req);
        assert.equal(seal.checkReleased(ethers.getBytes(keys), ethers.getBytes(pkg.body)), 3);

        // a request with a reply key is never answered in the clear
        const withKey = request(pathB, 1, seal.replyKeygen().slice(130));
        try {
            await processor.release_for_chain(withKey);
            assert.fail("a request with a reply key was released in the clear");
        } catch (e: any) {
            assert.match(String(e.message), /Only a request for a release in the clear/);
        }
        // a path proven for a release in the clear does not get an encrypted reply
        await refused({ ...req, reply_key: withKey.reply_key }, /not proven for the reply key of this request/);
    });

    it("refuses a path with a step that does not verify", async () => {
        const failing = [...step(opening), ...step(alwaysFalse)];
        const t = await createKeccakMerkelTree(20, []);
        t.insert(await ChainedProofV2.calculateUnsealRoot(failing));
        // Even a package bound to this path cannot be unsealed: the step returns false.
        const o = { rv_pre: randomWord(), unseal_root: ethers.toBeHex(BigInt(t.root), 32), metadata_root: randomWord() };
        const c = seal.commitments(ethers.getBytes(o.rv_pre), ethers.getBytes(o.unseal_root), ethers.getBytes(o.metadata_root));
        const p = await processor.process_seal_request({ version: 1, commitments: ethers.hexlify(c) });
        const proof = t.path(1);
        const replyKey = ethers.hexlify(seal.replyKeygen().slice(130));
        const req: UnsealRequest = {
            body: p.body, wrapped: p.wrapped, openings: o, reply_key: replyKey,
            unseal_proof_actions: failing,
            proofs: [openingProof(o), "0x"], public_signals: [openingPublicSignals(o, p.body, replyKey), [ethers.ZeroHash]],
            unseal_root_proof: { path_elements: proof.pathElements.map((e: any) => ethers.toBeHex(BigInt(e), 32)), path_indices: proof.pathIndices },
        };
        await refused(req, /./);
    });

    it("refuses a package of another processor or another chain", async () => {
        const other = new Processor(new LocalKeyBackend(randomWord(), randomWord()), (await ethers.getSigners())[1], { chained_proof: chained, opening_verifier: opening });
        await (async () => {
            try { await other.process_unseal_request(request(pathA, 0, seal.replyKeygen().slice(130))); }
            catch (e: any) { assert.match(String(e.message), /not from this processor/); return; }
            assert.fail("another processor served the request");
        })();
        // same identity, other key service: the wrapped keys do not open
        const sameIdentity = new Processor(new LocalKeyBackend(randomWord(), randomWord()), signer, { chained_proof: chained, opening_verifier: opening });
        try {
            await sameIdentity.process_unseal_request(request(pathA, 0, seal.replyKeygen().slice(130)));
            assert.fail("a key service without the storage key released keys");
        } catch (e: any) {
            assert.match(String(e.message), /storage key/);
        }
    });
});
