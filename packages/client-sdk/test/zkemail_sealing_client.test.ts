import { expect } from "chai";
import chai from "chai";
import chaiAsPromised from "chai-as-promised";
chai.use(chaiAsPromised);

import * as nhsdk from "@nihilium-pq/core";
import { ZKEmailSealingClient } from "../src/scenarios/zkemail/zkemail_sealing_client";
import { hashEmailAddress } from "../src/scenarios/zkemail/email_hash";

// ZK-free wiring tests for the ZKEmail seal scenario: the collection it compiles from
// zk-email-full.json, the email hash it feeds that collection, and the hints it puts on the seal.
describe("ZKEmailSealingClient wiring", () => {

    // Wiring only, so no real deployment is needed: the CUSTOM network gets a placeholder address for every
    // contract the template can reference, including the externally deployed ZKEmail verifiers.
    const NETWORK = nhsdk.NETWORK_IDS.CUSTOM;
    const CONTRACTS = [
        "TopLevelMerkleProof", "MerkleTreeProof", "KeccakTreeEntry", "GreaterOrEqualThen", "SmallerThan",
        "TimeDelayProof", "VerifyEDDSA", "VerifyECDSA", "AdditionProof", "ManualChoice", "ValueInjection",
        "Poseidon2Verifier", "OpeningVerifier", "hash_tie", "ChainedProofV2", "EmpheralDualMerkleTreeKeccak",
        "ZKEmailProof", "zk_email_proof_1024", "zk_email_proof_2048", "zk_email_registry",
    ];
    let saved: any;
    before(() => {
        saved = (nhsdk.deployedProtocolContracts as any)[NETWORK];
        (nhsdk.deployedProtocolContracts as any)[NETWORK] = Object.fromEntries(
            CONTRACTS.map((name, i) => [name, { address: "0x" + (i + 1).toString(16).padStart(40, "0") }]));
    });
    after(() => {
        (nhsdk.deployedProtocolContracts as any)[NETWORK] = saved;
    });

    describe("hashEmailAddress", () => {
        it("is deterministic and returns a padded field element", () => {
            const hash = hashEmailAddress("user@example.com");
            expect(hash).to.match(/^0x[0-9a-f]{64}$/);
            expect(hashEmailAddress("user@example.com")).to.equal(hash);
        });

        // Reference values from the circuit's own prover: nihilium-zk-email `zk address-hash --address <a>`.
        it("matches the zk-email circuit's address hash", () => {
            expect(hashEmailAddress("alice@example.com"))
                .to.equal("0x3360f6f4d2da2ab6a2ea753a1b4b17820cef7c472659bfcf2eaa845307eaf86d");
            // The longest address the circuit packs: all 9 limbs full.
            expect(hashEmailAddress("a".repeat(267) + "@example.com"))
                .to.equal("0x50ad3ee35053f95e2234bea384dc44d660fa4d8a703716aaa3707b090d2c5e76");
        });

        it("lowercases like the circuit does, so a mixed-case seal still opens", () => {
            const expected = "0x17538808923a6b4dabb91eff2fa0db73d82eca8f33ff5183ce2d80656abd1661";
            expect(hashEmailAddress("Alice.Smith@Example.COM")).to.equal(expected);
            expect(hashEmailAddress("alice.smith@example.com")).to.equal(expected);
        });

        it("distinguishes near-miss addresses", () => {
            const base = hashEmailAddress("user@example.com");
            expect(hashEmailAddress("user@example.co")).to.not.equal(base);
            expect(hashEmailAddress("")).to.not.equal(base);
        });

        it("packs 31 bytes per limb — a 32nd byte must land in the next limb", () => {
            // If the packing width were wrong, these two would collide or wrap incorrectly.
            const a = hashEmailAddress("a".repeat(31));
            const b = hashEmailAddress("a".repeat(32));
            expect(a).to.not.equal(b);
        });

        it("rejects an address longer than the circuit can pack", () => {
            // Silently truncating would produce a hash the circuit never reproduces, and the failure
            // would only surface much later as a proof that will not verify.
            expect(() => hashEmailAddress("a".repeat(268) + "@example.com")).to.throw(/at most 279/);
        });
    });

    describe("buildTemplate", () => {
        it("compiles the [opening -> HashTie -> ZKEmail] collection from the JSON", () => {
            const template = ZKEmailSealingClient.buildTemplate({ network: NETWORK });
            const moduleNames = template.compiled_collection.compiled_modules[0].map((m: any) => m.module_name);
            expect(moduleNames).to.deep.equal(["UnsealOpeningModule", "HashTieModule", "ZKEmailModule"]);
        });

        it("is protected against replay: the email approves a hash that is tied to the requester's reply key", () => {
            // A relay or a processor's operator that sees an unseal request must not be able to
            // resend it with a reply key of its own. Here that takes the hash-tie preimage.
            const template = ZKEmailSealingClient.buildTemplate({ network: NETWORK });
            const tie = template.compiled_collection.collection_export.edges
                .find((e: any) => e.to_node_id === "HashTieModule_1");
            expect(tie.mapping).to.deep.equal(["bound_reveal_value", "tied_value"]);
            expect(template.allPathsReplayProtected()).to.equal(true);
            expect(template.replayProtection()).to.have.length(1);
            expect(template.replayProtection()[0].by).to.deep.equal(["ZKEmailModule_2"]);
            // what a user interface reads from a stored seal
            const stored = JSON.parse(JSON.stringify(template.export_compiled_to_json()));
            expect(nhsdk.allPathsReplayProtected(stored)).to.equal(true);
        });

        it("registers the datastream the opening proof is validated against", () => {
            // The editor export carries no data stream; without one the compiled template declares no
            // datastream input and unsealing later dereferences a stream that was never mapped.
            const template = ZKEmailSealingClient.buildTemplate({ network: NETWORK });
            const declared = (template.data_streams ?? []).flat().map((d: any) => d.datastream_id);
            expect(declared).to.deep.equal(["datastream"]);
        });

        it("requires the email hash as the only user input", () => {
            const template = ZKEmailSealingClient.buildTemplate({ network: NETWORK });
            // The metadata root is bound by each package's own commitment, not by an input of the path.
            expect(template.getExpectedInputs()).to.have.members([
                "ZKEmailModule_2:email_address_hash",
            ]);
        });

        it("compiles with the email hash and the datastream mapped", () => {
            const template = ZKEmailSealingClient.buildTemplate({ network: NETWORK });
            // The key the sealing client uses must be the key the template asks for.
            const address = "0x00000000000000000000000000000000000000ff";
            expect(() => template.compile(
                { "ZKEmailModule_2:email_address_hash": BigInt(hashEmailAddress("user@example.com")) },
                { datastream: address },
            )).to.not.throw();
            expect(template.isCompiled()).to.equal(true);
            // Compiling emits the data-root validation, which is what the unseal path needs to exist.
            expect(template.getAllDataStreams()).to.deep.equal([address]);
        });

        it("starts every path with the opening step alone, as a processor requires", () => {
            const template = ZKEmailSealingClient.buildTemplate({ network: NETWORK });
            template.compile(
                { "ZKEmailModule_2:email_address_hash": BigInt(hashEmailAddress("user@example.com")) },
                { datastream: "0x00000000000000000000000000000000000000ff" },
            );
            const [first, second] = template.unsealProofActions[0];
            expect(first.action).to.equal("prepare_next_proof");
            expect(first.params.verifier_address).to.equal((nhsdk.deployedProtocolContracts as any)[NETWORK].OpeningVerifier.address);
            expect(first.params.verifier_must_be_true).to.equal(true);
            expect(second.action).to.equal("chain_proof_verify");
        });
    });

    describe("proving hints", () => {
        // Exposes the protected hooks the base client calls while assembling the seal.
        class TestSealing extends ZKEmailSealingClient {
            static build(
                email: string, encrypted_value?: any, emailServiceUrl?: string, dsAddress: string = "0xds",
            ) {
                const template = ZKEmailSealingClient.buildTemplate({ network: NETWORK });
                const client = new (TestSealing as any)(
                    [{ server_address: "0x1" }], [{ getAddress: () => dsAddress }], template,
                    { email, threshold: 1, network: NETWORK, emailServiceUrl },
                ) as TestSealing;
                (client as any).state = { scenario_state: encrypted_value ? { encrypted_value } : {} };
                return client;
            }
            hints() { return (this as any).buildProvingHints(); }
            sharedHints() { return (this as any).buildSharedProvingHints(); }
        }

        it("puts the recovery email on each package so an unseal can find it", () => {
            expect(TestSealing.build("user@example.com").hints()).to.deep.equal({ email: "user@example.com" });
        });

        it("puts the email and the vault-encrypted value on the seal", () => {
            const blob = { alg: nhsdk.VAULT_BLOB_ALG, ct: "0x04" };
            expect(TestSealing.build("user@example.com", blob).sharedHints())
                .to.deep.equal({ email: "user@example.com", encrypted_value: blob, email_service_url: undefined });
        });

        it("refuses to seal against an uninitialized data stream", async () => {
            // A DataStreamClient only learns its address in initialize(). Sealing without that compiles
            // an empty data-root address, which surfaces far away as "invalid address" from the
            // chained-proof verifier — so fail here, where the cause is obvious.
            await expect(TestSealing.build("user@example.com", undefined, undefined, "").seal("secret"))
                .to.be.rejectedWith(/Data stream has no address/);
        });

        it("records the recovery service on the seal, without a trailing slash", () => {
            // Recording it is what lets an unseal work from the .nh file alone.
            const hints = TestSealing.build("user@example.com", undefined, "https://zkemail.test/").sharedHints();
            expect(hints.email_service_url).to.equal("https://zkemail.test");
        });
    });

    // The scenario forwards the core's events so a caller can show progress, and derives the
    // human-readable line from the same events rather than narrating separately (which is how the
    // two drift apart).
    describe("progress forwarding", () => {
        function clientWith(opts: { onProgress?: (m: string) => void; onSealProgress?: (e: any) => void }) {
            const template = ZKEmailSealingClient.buildTemplate({ network: NETWORK });
            return new (ZKEmailSealingClient as any)(
                [{ server_address: "0x1" }, { server_address: "0x2" }, { server_address: "0x3" }],
                [{ getAddress: () => "0xds" }], template,
                { email: "user@example.com", threshold: 2, network: NETWORK, ...opts },
            ) as ZKEmailSealingClient;
        }

        it("forwards the structured event untouched", () => {
            const events: any[] = [];
            const client = clientWith({ onSealProgress: (e) => events.push(e) });
            (client as any).state = { per_processor: [] };

            (client as any).emitProgress(nhsdk.SealProgressStage.CheckingPackage, { processor_index: 1 });

            expect(events.length).to.equal(1);
            expect(events[0].stage).to.equal(nhsdk.SealProgressStage.CheckingPackage);
            expect(events[0].processor_index).to.equal(1);
            expect(events[0].processor_count).to.equal(3);
            expect(events[0].total).to.equal(8);
        });

        it("describes processors 1-based, so the first is 'processor 1 of 3'", () => {
            const messages: string[] = [];
            const client = clientWith({ onProgress: (m) => messages.push(m) });
            (client as any).state = { per_processor: [] };

            (client as any).emitProgress(nhsdk.SealProgressStage.RequestingCommitment, { processor_index: 0 });
            (client as any).emitProgress(nhsdk.SealProgressStage.CheckingPackage, { processor_index: 0 });
            (client as any).emitProgress(nhsdk.SealProgressStage.Encrypting, { subsets: 3 });

            expect(messages).to.deep.equal([
                "Requesting keys from processor 1 of 3...",
                "Checking the package of processor 1 of 3...",
                "Encrypting the vault seed (3 qualifying groups)...",
            ]);
        });

        it("says nothing for stages the caller reports itself", () => {
            const messages: string[] = [];
            const client = clientWith({ onProgress: (m) => messages.push(m) });
            (client as any).state = { per_processor: [] };

            (client as any).emitProgress(nhsdk.SealProgressStage.ShareSealed, { processor_index: 0 });
            (client as any).emitProgress(nhsdk.SealProgressStage.Sealed);

            expect(messages).to.deep.equal([]);
        });
    });
});
