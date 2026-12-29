// The sealing and unsealing clients against in-process processors on Hardhat: what they persist,
// how they resume after a crash without paying twice, what they do with a processor that releases
// wrong keys, and seals whose processors have different conditions.
import { expect } from "chai";
import chai from "chai";
import chaiAsPromised from "chai-as-promised";
import hre from "hardhat";
import * as sealCrypto from "@nihilium-pq/seal-crypto";

import { ClientSingleShareSealingProcess } from "../src/lib/client/client_single_share_sealing";
import { WrongReleaseError } from "../src/lib/client/client_single_share_unsealing";
import { UnsealPathProducer } from "../src/lib/unseal_conditions/UnsealPathProducer";
import { ModuleProof, ProofProductionContext, StandardModuleLibrary, UnsealConditionModule } from "../src/lib/unseal_conditions/modules";
import { StandardProofLibrary } from "../src/lib/unseal_conditions/proofs";
import { UnsealConditionProof } from "../src/lib/unseal_conditions/proofs/types";
import { UnsealConditionTemplate as UCTemplate } from "../src/lib/unseal_conditions/collections/UnsealConditionTemplate";
import { UnsealConditionCollection } from "../src/lib/unseal_conditions/collections/UnsealConditionCollection";
import { DefaultAnchoredOpeningProofModule } from "../src/lib/unseal_conditions/modules/standard_modules/default_anchored_opening_module";
import { DefaultUnsealingClient } from "../src/lib/client/scenarios/default_unsealing_client";
import {
    NihiliumSealingClient,
    NihiliumSealingStatus,
    ProcessorSealPhase,
    InMemorySealingStateStore,
    NihiliumUnsealingClient,
    NihiliumUnsealingStatus,
    ProcessorUnsealPhase,
    InMemoryUnsealingStateStore,
    hashRequestBody,
} from "../src/lib/client";
import { SealProgressEvent, SealProgressStage, SerializedSealingState, SerializedUnsealingState } from "../src/lib/client/types";
import { KeyBackend, LocalKeyBackend } from "../src/lib/processor/key_backend";
import { Processor } from "../src/lib/processor/processor";
import { NihiliumSeal, ProcessorEndpoint, UnsealRequest } from "../src/types/protocol/common";
import { encryptForVault, vaultPublicKeyFor } from "../src/lib/vault/vault_crypto";
import { createRevealOnlyCollection } from "../src/lib/unseal_conditions/templates/reveal_only_template";
import { NETWORK_IDS, toAddressMap } from "../src/static_contracts";
import { deploy, randomWord, routeTo, SealEnvironment, setupSealEnvironment } from "./helpers/seal_env";

chai.use(chaiAsPromised);
const { ethers } = hre;

const N = 3; // processors
const K = 2; // threshold

/** A store that keeps the states it saved, so a test can read what a crashed client left behind. */
class RecordingStore<T> {
    states = new Map<string, string>();
    save(key: string, state: T) { this.states.set(key, JSON.stringify(state)); }
    load(key: string): T | null { const raw = this.states.get(key); return raw ? JSON.parse(raw) : null; }
    clear(key: string) { this.states.delete(key); }
    only(): T {
        expect(this.states.size).to.equal(1);
        return JSON.parse([...this.states.values()][0]);
    }
}

// A condition step that always holds, as a module: lets a test give one processor a longer path
// than the others without needing a circuit.
const TestStepProof = new UnsealConditionProof({
    name: "TestStepProof", addressMapKey: "TestVerifyAlwaysTrue", version: "1.0.0",
    public_signals: { flag: [0, 1] }, complexity_score: 1,
});
class TestStepModule extends UnsealConditionModule {
    constructor(proofLibrary: any) {
        super("TestStepModule", "Test step", proofLibrary);
        this.inputs = {};
        const id = this.addProof(proofLibrary.getProof("TestVerifyAlwaysTrue"));
        this.outputs = { flag: { name: "flag", type_order: ["Boolean"], proof_key: id, signal_key: "flag", description: "always set" } };
    }
    override async produce(): Promise<ModuleProof> {
        TestStepModule.produced++;
        return { proofs: ["0x"], public_inputs: [[ethers.ZeroHash]], outputs: {} };
    }
    static produced = 0;
}
class TestProofLibrary extends StandardProofLibrary {
    constructor() { super(); this.standard["TestVerifyAlwaysTrue"] = TestStepProof; }
}
class TestModuleLibrary extends StandardModuleLibrary {
    constructor() { super(); this.standard["TestStepModule"] = TestStepModule; }
}

describe("NihiliumSealingClient + NihiliumUnsealingClient", function () {
    this.timeout(900_000);

    let env: SealEnvironment;
    let processors: Processor[] = [];
    let endpoints: ProcessorEndpoint[] = [];
    let restore: () => void;
    const calls = { seal: 0, unseal: 0 };

    // A seal produced once and reused by the unseal tests.
    let sharedSeal: NihiliumSeal;

    const metadataRoot = () => BigInt(randomWord());
    const revealOnly = () => createRevealOnlyCollection(NETWORK_IDS.CUSTOM).template;

    function makeClient(access: number | { subsets: number[][] } = K, opts: any = {}): NihiliumSealingClient {
        const client = new NihiliumSealingClient(endpoints, [env.data_stream], revealOnly(), access, { chainId: env.chainId, ...opts });
        client.set_state_store(new InMemorySealingStateStore());
        return client;
    }
    // DefaultUnsealingClient is the reveal-only scenario subclass; it behaves like the base client.
    function makeUnsealingClient(s: NihiliumSeal, store: any = new InMemoryUnsealingStateStore(), eps = endpoints, opts: any = {}): NihiliumUnsealingClient {
        return new DefaultUnsealingClient(s, eps, [env.data_stream], { store, ...opts });
    }

    before(async () => {
        env = await setupSealEnvironment();
        await deploy("TestVerifyAlwaysTrue");
        const made = await Promise.all(Array.from({ length: N }, (_, i) => env.newProcessor(env.signers[i + 1], "http://proc.local/" + i)));
        processors = made.map((m) => m.processor);
        endpoints = made.map((m) => m.endpoint);
        restore = routeTo(Object.fromEntries(made.map((m) => [m.endpoint.url, m.processor])), calls);
        // Omits the data-stream mapping: the reveal-only template has one data stream input, which is
        // mapped to the client's data stream. The unseal tests below show that it works.
        sharedSeal = await makeClient().start_sealing(metadataRoot());
    });

    after(() => restore && restore());

    it("warns that a path of public steps only can be replayed, and refuses to seal it when protection is required", async () => {
        const client = makeClient();
        const warnings: any[] = [];
        client.onWarning((w) => warnings.push(w));
        // a listener that throws must not fail the seal
        client.onWarning(() => { throw new Error("listener failure"); });
        const before = calls.seal;
        await client.start_sealing(metadataRoot());
        expect(warnings).to.have.length(1);
        expect(warnings[0].kind).to.equal("replay_unprotected");
        expect(warnings[0].processor_indices).to.deep.equal(endpoints.map((_, i) => i));
        expect(warnings[0].paths.map((p: any) => p.path_index)).to.deep.equal([0]);
        expect(warnings[0].paths[0].reason).to.match(/can be redone by anyone/);
        expect(client.get_replay_warnings()).to.deep.equal(warnings);
        expect(calls.seal - before).to.equal(N);

        // required: refused when the client is made, before any processor is paid
        const paid = calls.seal;
        expect(() => makeClient(K, { require_replay_protection: true })).to.throw(/Replay protection is required.*path 0.*can be redone by anyone/s);
        expect(calls.seal).to.equal(paid);
    });

    it("seals across N processors: one package each, one ciphertext, progress for every step", async () => {
        const client = makeClient();
        const events: SealProgressEvent[] = [];
        client.on((e) => events.push(e));
        const before = calls.seal;

        // A bigint template input must survive the state and storage-key serialisation.
        const seal = await client.start_sealing(metadataRoot(), { debug_bigint_input: 987654321987654321987654321n },
            { datastream: env.data_stream.getAddress() });

        expect(client.is_done()).to.equal(true);
        expect(client.get_status()).to.equal(NihiliumSealingStatus.Sealed);
        expect(calls.seal - before).to.equal(N);
        expect(seal.packages.length).to.equal(N);
        expect(seal.access.subsets).to.deep.equal([[0, 1], [0, 2], [1, 2]]);
        expect(client.get_access_structure()).to.deep.equal(seal.access);
        seal.packages.forEach((pkg, i) => {
            expect(pkg.public_package.processor_id).to.equal(endpoints[i].server_address);
            expect(pkg.public_package.processor_url).to.equal(endpoints[i].url);
            expect(pkg.private_package.unseal_condition_root).to.equal(seal.shared_unseal_condition_root);
        });
        // every package commits to the same conditions and metadata, yet shows a different reveal value
        expect(new Set(seal.packages.map((p) => p.public_package.reveal_value)).size).to.equal(N);
        // the ciphertext carries the access structure it was encrypted under
        expect(Array.from(sealCrypto.sealAccessStructure(ethers.getBytes(seal.ciphertext)))).to.deep.equal([2, 0, 1, 2, 0, 2, 2, 1, 2]);

        // The vault: only the public key survives sealing.
        expect(seal.vault_public_key).to.be.a("string");
        expect(ethers.getBytes(seal.vault_public_key!)).to.have.length(1701);
        expect(client.get_vault_public_key()).to.equal(seal.vault_public_key);
        expect(client.save_sealing_state().secret).to.equal(undefined);

        // Progress: request, check and done for each processor, then the encryption and the assembly.
        const stages = events.map((e) => e.stage);
        expect(stages.filter((s) => s === SealProgressStage.RequestingCommitment)).to.have.length(N);
        expect(stages.filter((s) => s === SealProgressStage.CheckingPackage)).to.have.length(N);
        expect(stages.filter((s) => s === SealProgressStage.ShareSealed)).to.have.length(N);
        expect(stages.slice(-3)).to.deep.equal([SealProgressStage.Encrypting, SealProgressStage.Assembling, SealProgressStage.Sealed]);
        expect(events.find((e) => e.stage === SealProgressStage.Encrypting)!.subsets).to.equal(3);
        const last = events[events.length - 1];
        expect(last.completed).to.equal(last.total);
        expect(last.total).to.equal(2 * N + 2);
    });

    it("resumes after a crash right after the paid call without paying that processor again", async () => {
        const root = metadataRoot();
        const store = new RecordingStore<SerializedSealingState>();
        const before = calls.seal;

        // Fail the local check of the first response exactly once: the processor has been paid.
        const realProcess = ClientSingleShareSealingProcess.prototype.process_seal_response;
        let thrown = false;
        (ClientSingleShareSealingProcess.prototype as any).process_seal_response = async function (resp: any) {
            if (!thrown) {
                thrown = true;
                throw new Error("simulated crash");
            }
            return realProcess.call(this, resp);
        };

        try {
            const clientA = makeClient();
            clientA.set_state_store(store as any);
            await expect(clientA.start_sealing(root)).to.be.rejectedWith("simulated crash");
            expect(clientA.get_status()).to.equal(NihiliumSealingStatus.Failed);

            const saved = store.only();
            expect(saved.per_processor[0].phase).to.equal(ProcessorSealPhase.Responded);
            expect(saved.per_processor[0].raw_response).to.not.equal(undefined);
            expect(saved.per_processor[1].phase).to.equal(ProcessorSealPhase.Pending);
            expect(saved.secret).to.be.a("string"); // the vault seed is kept until the seal exists

            // Resume with a fresh client sharing the same store.
            const afterCrash = calls.seal;
            const clientB = makeClient();
            clientB.set_state_store(store as any);
            const seal = await clientB.start_sealing(root);

            expect(clientB.is_done()).to.equal(true);
            expect(seal.packages.length).to.equal(N);
            // The resume seals the SAME vault seed it started with: a new one would leave the published
            // public key pointing at a seed nobody can recover.
            expect(seal.vault_public_key).to.equal(saved.vault_public_key);
            expect(seal.vault_public_key).to.equal(vaultPublicKeyFor(saved.secret!));
            // The package the first processor was paid for is the one in the seal.
            expect(seal.packages[0].private_package.package.body).to.equal(saved.per_processor[0].raw_response!.body);
            expect(calls.seal - before).to.equal(N);          // one paid call per processor in total
            expect(calls.seal - afterCrash).to.equal(N - 1);  // the resume skipped the one already paid
            expect(store.only().secret).to.equal(undefined);  // and the seed is gone once sealed

            // A third run returns the finished seal without any call.
            const clientC = makeClient();
            clientC.set_state_store(store as any);
            expect(await clientC.start_sealing(root)).to.deep.equal(seal);
            expect(calls.seal - before).to.equal(N);
        } finally {
            (ClientSingleShareSealingProcess.prototype as any).process_seal_response = realProcess;
        }
    });

    it("recovers the vault seed through any qualifying subset", async () => {
        const client = makeUnsealingClient(sharedSeal);
        const recovered = await client.start_unsealing([0, 1]);

        expect(vaultPublicKeyFor(recovered)).to.equal(sharedSeal.vault_public_key);
        expect(client.is_done()).to.equal(true);
        expect(client.get_status()).to.equal(NihiliumUnsealingStatus.Unsealed);
        expect(client.get_vault_seed()).to.equal(recovered);
        expect(client.get_access_structure()).to.deep.equal(sharedSeal.access.subsets);
        // the released one-time keys are not kept once the seed is recovered
        expect(client.save_unsealing_state().per_processor.every((r) => r.released_keys === undefined)).to.equal(true);

        expect(await makeUnsealingClient(sharedSeal).start_unsealing([2, 1])).to.equal(recovered);
        // more processors than needed is fine: the first covered subset opens the seal
        expect(await makeUnsealingClient(sharedSeal).start_unsealing([0, 1, 2])).to.equal(recovered);
    });

    it("decrypts data encrypted to the vault public key with no unseal at encryption time", async () => {
        // The property the vault exists for: anyone holding the seal can add data to the vault.
        const blob = await encryptForVault(sharedSeal.vault_public_key!, "added long after sealing");
        const client = makeUnsealingClient(sharedSeal);
        await client.start_unsealing([0, 2]);
        expect(await client.decrypt_vault_blob_to_string(blob)).to.equal("added long after sealing");
        expect(() => makeUnsealingClient(sharedSeal).get_vault_seed()).to.throw(/not recovered/);
    });

    it("resumes an unseal after a crash between two processors", async () => {
        const store = new RecordingStore<SerializedUnsealingState>();
        const before = calls.unseal;

        // Fail the second processor's path production exactly once.
        const realProduce = UnsealPathProducer.prototype.produce;
        let produceCalls = 0;
        (UnsealPathProducer.prototype as any).produce = async function (...args: any[]) {
            produceCalls++;
            if (produceCalls === 2) {
                throw new Error("simulated unseal crash");
            }
            return (realProduce as any).apply(this, args);
        };

        try {
            const clientA = makeUnsealingClient(sharedSeal, store);
            await expect(clientA.start_unsealing([0, 1])).to.be.rejectedWith("simulated unseal crash");
            expect(clientA.get_status()).to.equal(NihiliumUnsealingStatus.Failed);

            const saved = store.only();
            expect(saved.per_processor[0].phase).to.equal(ProcessorUnsealPhase.Unsealed);
            expect(ethers.getBytes(saved.per_processor[0].released_keys!)).to.have.length(130);
            expect(saved.per_processor[1].phase).to.equal(ProcessorUnsealPhase.Pending);
            expect(calls.unseal - before).to.equal(1);

            // Resume with a fresh client sharing the store: only the second processor is asked.
            const clientB = makeUnsealingClient(sharedSeal, store);
            const recovered = await clientB.start_unsealing([0, 1]);
            expect(clientB.is_done()).to.equal(true);
            expect(vaultPublicKeyFor(recovered)).to.equal(sharedSeal.vault_public_key);
            expect(calls.unseal - before).to.equal(2);
        } finally {
            (UnsealPathProducer.prototype as any).produce = realProduce;
        }
    });

    it("keeps the evidence when a processor releases wrong keys, and another subset still opens the seal", async () => {
        // Processor 1 is replaced by one whose key service answers every release with other key material.
        class WrongKeys implements KeyBackend {
            inner: KeyBackend;
            constructor(inner: KeyBackend) { this.inner = inner; }
            verifyingKey() { return this.inner.verifyingKey(); }
            createPackage(c: bigint, id: string, commitments: string) { return this.inner.createPackage(c, id, commitments); }
            async release(request: UnsealRequest, requestHash: string) {
                const keys = new Uint8Array(130);
                keys.set(ethers.randomBytes(129), 1);
                const packageHash = new sealCrypto.PackageFields(ethers.getBytes(request.body)).hash;
                const reply = sealCrypto.encryptReply(ethers.getBytes(request.reply_key), packageHash, ethers.getBytes(requestHash), keys);
                return { reply: ethers.hexlify(reply), keys_hash: ethers.hexlify(sealCrypto.keysHash(keys)) };
            }
        }
        const cheat = await env.newProcessor(env.signers[7], "http://proc.local/cheat", new WrongKeys(new LocalKeyBackend(randomWord(), randomWord())));
        const mixed = [endpoints[0], cheat.endpoint, endpoints[2]];
        const restoreMixed = routeTo({ [endpoints[0].url]: processors[0], [cheat.endpoint.url]: cheat.processor, [endpoints[2].url]: processors[2] });
        try {
            const sealing = new NihiliumSealingClient(mixed, [env.data_stream], revealOnly(), K, { chainId: env.chainId });
            sealing.set_state_store(new InMemorySealingStateStore());
            const seal = await sealing.start_sealing(metadataRoot());

            const client = makeUnsealingClient(seal, new InMemoryUnsealingStateStore(), mixed);
            await expect(client.start_unsealing([0, 1])).to.be.rejectedWith(WrongReleaseError);
            expect(client.get_status()).to.equal(NihiliumUnsealingStatus.Failed);
            const wrong = client.get_wrong_releases();
            expect(wrong).to.have.length(1);
            expect(wrong[0].processor_index).to.equal(1);
            expect(wrong[0].evidence.processor_id).to.equal(env.signers[7].address);
            expect(wrong[0].evidence.package_body).to.equal(seal.packages[1].private_package.package.body);
            expect(client.save_unsealing_state().per_processor[1].phase).to.equal(ProcessorUnsealPhase.Failed);

            // The honest pair still opens the seal.
            const recovered = await makeUnsealingClient(seal, new InMemoryUnsealingStateStore(), mixed).start_unsealing([0, 2]);
            expect(vaultPublicKeyFor(recovered)).to.equal(seal.vault_public_key);
        } finally {
            restoreMixed();
            restore = routeTo(Object.fromEntries(endpoints.map((e, i) => [e.url, processors[i]])), calls);
        }
    });

    it("seals with different conditions per processor: {0} alone under a longer path, or {1,2} together", async () => {
        // Processor 0 gets a path with one more step than the others.
        const proofLibrary = new TestProofLibrary();
        const moduleLibrary = new TestModuleLibrary();
        const strict = new UnsealConditionCollection("Strict", "Test", proofLibrary, moduleLibrary, () => {});
        const opening = strict.add_node(new DefaultAnchoredOpeningProofModule(proofLibrary));
        strict.add_node(new TestStepModule(proofLibrary));
        strict.add_data_stream("datastream", opening, "dual_merkle_root");
        const strictTemplate = strict.createTemplate(toAddressMap(NETWORK_IDS.CUSTOM));

        const sealing = makeClient({ subsets: [[0], [1, 2]] }, { perProcessorTemplates: [strictTemplate] });
        const seal = await sealing.start_sealing(metadataRoot());
        const roots = seal.packages.map((p) => p.private_package.unseal_condition_root);
        expect(roots[0]).to.not.equal(roots[1]);
        expect(roots[1]).to.equal(roots[2]);
        // no single set of conditions describes this seal
        expect(seal.shared_unseal_condition_root).to.equal(undefined);
        expect(seal.shared_unseal_template).to.equal(undefined);
        const steps = (i: number) => seal.packages[i].private_package.unseal_template!.unseal_proof_actions[0]
            .filter((a) => a.action === "prepare_next_proof").length;
        expect(steps(0)).to.equal(steps(1) + 1);

        const libs = { proofLibrary, moduleLibrary };
        TestStepModule.produced = 0;
        const viaStrict = await makeUnsealingClient(seal, new InMemoryUnsealingStateStore(), endpoints, libs).start_unsealing([0]);
        expect(TestStepModule.produced).to.equal(1);
        const viaPair = await makeUnsealingClient(seal, new InMemoryUnsealingStateStore(), endpoints, libs).start_unsealing([1, 2]);
        expect(TestStepModule.produced).to.equal(1); // the pair's path does not have the extra step
        expect(viaStrict).to.equal(viaPair);
        expect(vaultPublicKeyFor(viaPair)).to.equal(seal.vault_public_key);

        // Processor 0 does not accept the shorter path of the others for its package: that path is
        // not under the root its package commits to.
        const shortcut = JSON.parse(JSON.stringify(seal)) as NihiliumSeal;
        shortcut.packages[0].private_package.unseal_template = seal.packages[1].private_package.unseal_template;
        await expect(makeUnsealingClient(shortcut, new InMemoryUnsealingStateStore(), endpoints, libs).start_unsealing([0]))
            .to.be.rejectedWith(/not under the committed unseal root/);
    });

    it("refuses persisted state of another format version", async () => {
        const root = metadataRoot();
        const store = new RecordingStore<SerializedSealingState>();
        const client = makeClient();
        client.set_state_store(store as any);
        await client.start_sealing(root);
        const [key] = [...store.states.keys()];
        store.save(key, { ...store.only(), version: 1 });
        const again = makeClient();
        again.set_state_store(store as any);
        await expect(again.start_sealing(root)).to.be.rejectedWith(/version 1/);
    });
});

// Lightweight unit tests of the producer's shared/per-processor routing, produce-once caching,
// caller-preselected proofs, and the safety guard. Uses stub modules and a fake compiled template,
// so it needs no contracts.
describe("UnsealPathProducer shared/per-processor routing", () => {
    function stubModule(opts: {
        unique: boolean;
        requires?: string[];
        produce: (ctx: ProofProductionContext, inputs: any) => ModuleProof;
    }): UnsealConditionModule {
        return {
            requires_unique_proof_per_processor: opts.unique,
            productionInputs: () =>
                (opts.requires ?? []).reduce((m: any, k: string) => { m[k] = {}; return m; }, {}),
            produce: async (ctx: ProofProductionContext, inputs: any) => opts.produce(ctx, inputs),
        } as unknown as UnsealConditionModule;
    }

    // Path [opening (unique), email (shared)]: the real graph's per-processor-then-shared shape.
    function makeProducer(moduleFor: (name: string) => UnsealConditionModule): UnsealPathProducer {
        const template = {
            isCompiled: () => true,
            proof_library: {} as any,
            module_library: { getModule: (name: string) => moduleFor(name) } as any,
            compiled_collection: {
                compiled_modules: [[
                    { module_id: "opening", module_name: "opening" },
                    { module_id: "email", module_name: "email" },
                ]],
            } as any,
        } as unknown as UCTemplate;
        return new UnsealPathProducer(template);
    }

    const ctx = (): ProofProductionContext =>
        ({ dataStreams: [] as any, processor: {} as any, seal: {} as any, upstream: {} });

    it("classifies only flagged modules as per-processor", () => {
        const producer = makeProducer((name) =>
            name === "opening"
                ? stubModule({ unique: true, produce: () => ({ proofs: ["u"], public_inputs: [["u"]], outputs: {} }) })
                : stubModule({ unique: false, produce: () => ({ proofs: ["s"], public_inputs: [["s"]], outputs: {} }) }),
        );
        const perProc = producer.perProcessorModuleIds(0);
        expect([...perProc]).to.deep.equal(["opening"]);
    });

    it("produces shared modules once and per-processor modules per processor", async () => {
        let uniqueCalls = 0;
        let sharedCalls = 0;
        const producer = makeProducer((name) =>
            name === "opening"
                ? stubModule({ unique: true, produce: () => { uniqueCalls++; return { proofs: ["u" + uniqueCalls], public_inputs: [["u"]], outputs: {} }; } })
                : stubModule({ unique: false, produce: () => { sharedCalls++; return { proofs: ["s"], public_inputs: [["s"]], outputs: {} }; } }),
        );
        const perProc = producer.perProcessorModuleIds(0);
        const sharedMemo: { [id: string]: ModuleProof } = {};

        // Drive the same cross-processor loop the client runs.
        const assembled: any[][] = [];
        for (let i = 0; i < 2; i++) {
            const callMemo: { [id: string]: ModuleProof } = { ...sharedMemo };
            const { proofs } = await producer.produce(0, ctx(), {}, callMemo);
            for (const [mid, mp] of Object.entries(callMemo)) {
                if (!perProc.has(mid) && !sharedMemo[mid]) sharedMemo[mid] = mp;
            }
            assembled.push(proofs);
        }

        expect(uniqueCalls).to.equal(2);          // opening re-produced per processor
        expect(sharedCalls).to.equal(1);          // email produced once, reused
        expect(assembled[0]).to.deep.equal(["u1", "s"]);
        expect(assembled[1]).to.deep.equal(["u2", "s"]); // same shared proof, order preserved
    });

    it("uses caller-preselected proofs in place of producing them", async () => {
        let sharedCalls = 0;
        const producer = makeProducer((name) =>
            name === "opening"
                ? stubModule({ unique: true, produce: () => ({ proofs: ["u1"], public_inputs: [["u"]], outputs: {} }) })
                : stubModule({ unique: false, produce: () => { sharedCalls++; return { proofs: ["s"], public_inputs: [["s"]], outputs: {} }; } }),
        );
        const provided: ModuleProof = { proofs: ["provided"], public_inputs: [["p"]], outputs: {} };
        const callMemo: { [id: string]: ModuleProof } = { email: provided };
        const { proofs } = await producer.produce(0, ctx(), {}, callMemo);

        expect(sharedCalls).to.equal(0);          // email never produced: the preselected proof was used
        expect(proofs).to.deep.equal(["u1", "provided"]);
    });

    it("refuses to share a module that reads a per-processor upstream output", async () => {
        const producer = makeProducer((name) =>
            name === "opening"
                ? stubModule({ unique: true, produce: () => ({ proofs: ["u"], public_inputs: [["u"]], outputs: {} }) })
                // A shared (unflagged) module that illegally consumes the per-processor opening output.
                : stubModule({ unique: false, produce: (c) => { void c.upstream["opening"]; return { proofs: ["s"], public_inputs: [["s"]], outputs: {} }; } }),
        );
        await expect(producer.produce(0, ctx(), {}, {})).to.be.rejectedWith(/per-processor module/);
    });
});

// Regression: hashRequestBody (used for the seal storage key) must tolerate bigint field values.
describe("hashRequestBody bigint-safety", () => {
    it("hashes a body containing bigints without throwing", () => {
        const withBigints = { metadata_root: "1", template_inputs: { email_address_hash: 123456789012345678901234567890n } };
        const withStrings = { metadata_root: "1", template_inputs: { email_address_hash: "123456789012345678901234567890" } };
        const hash = hashRequestBody(withBigints);
        expect(hash).to.be.a("string");
        // A bigint and its decimal-string form hash identically, so string-normalized state keeps a stable key.
        expect(hash).to.equal(hashRequestBody(withStrings));
    });
});
