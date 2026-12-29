import { assert } from "chai";
import { StandardModuleLibrary } from "../src/lib/unseal_conditions/modules";
import { StandardProofLibrary } from "../src/lib/unseal_conditions/proofs";
import { UnsealConditionCollection } from "../src/lib/unseal_conditions/collections/UnsealConditionCollection";
import {
    allPathsReplayProtected, BasicAddressMap, CollectionEdgeInput, templateReplayProtection,
} from "../src/lib/unseal_conditions/collections/types";
import { from_json } from "../src/lib/unseal_conditions/collections/UnsealConditionTemplate";
import { UnsealPathProducer } from "../src/lib/unseal_conditions/UnsealPathProducer";
import { ACTION_PASS_SIGNAL } from "../src/lib/unseal_conditions/ChainedProofV2";
import { HashTieModule } from "../src/lib/unseal_conditions/modules/standard_modules/hash_tie";
import { ZKEmailModule } from "../src/lib/unseal_conditions/modules/standard_modules/ZKEmail";
import { ZKPassportBirthdateModule } from "../src/lib/unseal_conditions/modules/standard_modules/ZKPassportBirthdate";
import { VerifyECDSAModule } from "../src/lib/unseal_conditions/modules/standard_modules/verify_ecdsa";
import { AfterTimeModule } from "../src/lib/unseal_conditions/modules/standard_modules/after_time_module";
import { DefaultAnchoredOpeningProofModule } from "../src/lib/unseal_conditions/modules/standard_modules/default_anchored_opening_module";
import { UnsealOpeningProof } from "../src/lib/unseal_conditions/proofs/lib/000_unseal_opening_proof";
import { REQUEST_INPUTS } from "../src/lib/unseal_conditions/modules/types";
import { toPaddedHex } from "../src/lib/utils";
import { NihiliumSealingClient } from "../src/lib/client/sealing_client";

/**
 * Can someone who has seen an unseal request resend its proofs with a reply key of their own?
 *
 * The opening step of every condition path carries the hash of the requester's reply key, and a
 * processor releases only to that key. That alone stops nobody who knows the openings: the opening
 * step is a pure function of them. A path is protected when a step that only the requester (or the
 * party the sealer named) can produce is bound to that hash.
 *
 * Modules declare how they relate to it (`replay_protection`), a collection wires request-scoped
 * inputs to the opening step by default, and it reports per path whether the path is protected.
 * These tests pin the declarations of the shipped modules and that report. The attack itself is
 * run against a processor in full.test.ts.
 */

function addressMap(): BasicAddressMap {
    const map = new BasicAddressMap({});
    let i = 1;
    for (const key of [
        "OpeningVerifier", "TopLevelMerkleProof", "MerkleTreeProof", "KeccakTreeEntry", "hash_tie", "SmallerThan",
        "ZKPassportBirthdateProof", "ZkPassportCustomDataFormatProof", "VerifyECDSA",
        "ZKEmailProof", "zk_email_proof_1024", "zk_email_proof_2048", "zk_email_registry",
    ]) {
        map.addAddress(key, toPaddedHex(BigInt(i++), 20));
    }
    return map;
}

function newCollection(name = "test") {
    const proofLibrary = new StandardProofLibrary();
    const collection = new UnsealConditionCollection(name, "test", proofLibrary, new StandardModuleLibrary(), () => { /* noop */ });
    const opening = collection.add_node(new DefaultAnchoredOpeningProofModule(proofLibrary));
    collection.add_data_stream("datastream", opening, "dual_merkle_root");
    return { collection, proofLibrary, opening };
}

/** Compile with a filler value for every user input the template declares. */
function compiled(template: any) {
    const mapping: { [key: string]: bigint } = {};
    let filler = 1n;
    for (const input of (template.user_inputs ?? []).flat()) {
        mapping[input.input_signal_name] = filler++;
    }
    template.compile(mapping, { datastream: toPaddedHex(BigInt(1), 20) });
    return template;
}

const edgeIds = (collection: UnsealConditionCollection) => Object.keys(collection.edges);

describe("replay protection of condition paths", () => {

    describe("the opening module", () => {
        it("offers the three request-scoped values, and only those are request-scoped", () => {
            const outputs = new DefaultAnchoredOpeningProofModule(new StandardProofLibrary()).getOutputs();
            const scoped = Object.keys(outputs).filter((key) => outputs[key].request_scoped === true);
            assert.sameMembers(scoped, REQUEST_INPUTS);
            // one reply key per unseal session: only the value bound to a package differs per processor
            assert.isFalse(outputs.requester_key_hash.per_processor);
            assert.isFalse(outputs.bound_metadata_root_hash.per_processor);
            assert.isUndefined(outputs.bound_reveal_value.per_processor);
            // and they are signals 7, 8 and 9 of the opening step
            assert.deepEqual(REQUEST_INPUTS.map((name) => UnsealOpeningProof.getSignalIndex(name)), [[7, 1], [8, 1], [9, 1]]);
        });
    });

    describe("default wiring of request-scoped inputs", () => {
        it("wires an unwired request-scoped input to the opening module when the template is made", () => {
            const { collection, proofLibrary, opening } = newCollection();
            const hashTie = collection.add_node(new HashTieModule(proofLibrary));
            assert.lengthOf(edgeIds(collection), 0);

            const template = compiled(collection.createTemplate(addressMap()));
            const edge = Object.values(collection.edges).find((e) => e.to.node_id === hashTie);
            assert.isDefined(edge);
            assert.equal(edge!.from!.node_id, opening);
            assert.deepEqual(edge!.mapping, ["bound_reveal_value", "tied_value"]);
            // the edge is part of what is stored, so proof production and an editor see it
            const exported = template.export_compiled_to_json().compiled_collection.collection_export.edges;
            assert.deepEqual(exported.map((e: any) => e.mapping), [["bound_reveal_value", "tied_value"]]);

            // compiled: the hash tie's tied_value slot is filled from the opening step's signal 8
            const tie = template.compiled_collection.compiled_modules[0].find((m: any) => m.module_id === hashTie);
            const pass = tie.actions.find((a: any) => a.action === ACTION_PASS_SIGNAL);
            assert.equal(pass.params.output_proof_index, 0);
            assert.deepEqual(pass.params.output_signal_indexes, [8, 1]);

            // and proof production is told the bound value, not the raw reveal value
            const producer = new UnsealPathProducer(template);
            const entry = producer.modulesForPath(0).find((m) => m.compiled_module.module_id === hashTie)!;
            const upstream: any = { [opening]: { proofs: [], public_inputs: [], outputs: { reveal_value: "1", bound_reveal_value: "2" } } };
            const bound = producer.resolveBindings(0, entry.compiled_module, entry.module, upstream, producer.perProcessorModuleIds(0));
            assert.deepEqual(bound, { tied_value: "2" });
            assert.isTrue(producer.perProcessorModuleIds(0).has(hashTie), "a tie to a package's bound reveal value is per processor");
        });

        it("is idempotent, and leaves an explicit edge alone", () => {
            const { collection, proofLibrary, opening } = newCollection();
            const hashTie = collection.add_node(new HashTieModule(proofLibrary));
            const passport = collection.add_node(new ZKPassportBirthdateModule(proofLibrary));
            // one tie per seal, shared by all processors, chosen by the collection's author
            collection.add_edge(opening, hashTie, ["bound_metadata_root_hash", "tied_value"], CollectionEdgeInput.signal_pass);
            collection.add_edge(hashTie, passport, ["tied_hash", "random_value"], CollectionEdgeInput.signal_pass);
            const before = edgeIds(collection);

            assert.lengthOf(collection.wireRequestInputs(), 0);
            assert.deepEqual(edgeIds(collection), before);
            const template = compiled(collection.createTemplate(addressMap()));
            assert.deepEqual(edgeIds(collection), before);

            // tied to the seal-wide bound value: one hash tie and one passport scan for all processors
            const perProcessor = new UnsealPathProducer(template).perProcessorModuleIds(0);
            assert.isFalse(perProcessor.has(hashTie));
            assert.isFalse(perProcessor.has(passport));
            assert.isTrue(template.allPathsReplayProtected());
        });

        it("wires a passport and a signature directly to the package's bound reveal value", () => {
            const { collection, proofLibrary } = newCollection();
            const passport = collection.add_node(new ZKPassportBirthdateModule(proofLibrary));
            const ecdsa = collection.add_node(new VerifyECDSAModule(proofLibrary));
            const added = collection.wireRequestInputs();
            assert.sameDeepMembers(added.map((e) => [e.to.node_id, ...e.mapping]), [
                [passport, "bound_reveal_value", "random_value"],
                [ecdsa, "bound_reveal_value", "message_hash"],
            ]);
            assert.lengthOf(collection.wireRequestInputs(), 0);
        });
    });

    describe("the report per path", () => {
        it("a path of public steps only is not protected", () => {
            const { collection } = newCollection();
            const template = collection.createTemplate(addressMap());
            const [path] = template.replayProtection();
            assert.deepInclude(path, { path_index: 0, protected: false, by: [] });
            assert.match(path.reason, /every step on this path can be redone by anyone/);
            assert.isFalse(template.allPathsReplayProtected());
        });

        it("a hash tie alone is not protected: anyone can make a fresh one", () => {
            const { collection, proofLibrary } = newCollection();
            collection.add_node(new HashTieModule(proofLibrary));
            const [path] = collection.createTemplate(addressMap()).replayProtection();
            assert.isFalse(path.protected);
            assert.match(path.reason, /every step on this path can be redone by anyone/);
        });

        it("the ZKEmail path is protected: the email names a hash that is tied to the requester's key", () => {
            const { collection, proofLibrary, opening } = newCollection("zkemail");
            const hashTie = collection.add_node(new HashTieModule(proofLibrary));
            const zkEmail = collection.add_node(new ZKEmailModule(proofLibrary));
            collection.add_edge(opening, zkEmail, ["timestamp", "timeStamp"], CollectionEdgeInput.signal_pass);
            collection.add_edge(hashTie, zkEmail, ["tied_hash", "subject_value"], CollectionEdgeInput.signal_pass);

            const template = collection.createTemplate(addressMap());
            const [path] = template.replayProtection();
            assert.deepInclude(path, { path_index: 0, protected: true, by: [zkEmail] });
            assert.match(path.reason, /bound to the requester's key/);
            assert.isTrue(template.allPathsReplayProtected());
            // ZKEmail stays one proof for all processors: it reads the tie's hash, not the tied value
            const perProcessor = new UnsealPathProducer(compiled(template)).perProcessorModuleIds(0);
            assert.isTrue(perProcessor.has(hashTie));
            assert.isFalse(perProcessor.has(zkEmail));
        });

        it("the ZKEmail path tied to the raw reveal value, as it was wired before, is not protected", () => {
            const { collection, proofLibrary, opening } = newCollection("zkemail-old");
            const hashTie = collection.add_node(new HashTieModule(proofLibrary));
            const zkEmail = collection.add_node(new ZKEmailModule(proofLibrary));
            collection.add_edge(opening, hashTie, ["reveal_value", "tied_value"], CollectionEdgeInput.signal_pass);
            collection.add_edge(opening, zkEmail, ["timestamp", "timeStamp"], CollectionEdgeInput.signal_pass);
            collection.add_edge(hashTie, zkEmail, ["tied_hash", "subject_value"], CollectionEdgeInput.signal_pass);

            const [path] = collection.createTemplate(addressMap()).replayProtection();
            assert.isFalse(path.protected);
            assert.include(path.reason, zkEmail);
            assert.match(path.reason, /not bound to the requester's key/);
        });

        it("a signature by a signer fixed at sealing is protected", () => {
            const { collection, proofLibrary } = newCollection();
            const ecdsa = collection.add_node(new VerifyECDSAModule(proofLibrary));
            const [path] = collection.createTemplate(addressMap()).replayProtection();
            assert.deepInclude(path, { protected: true, by: [ecdsa] });
        });

        it("a signature over a value that is not request-scoped is not protected", () => {
            const { collection, proofLibrary, opening } = newCollection();
            collection.add_node(new VerifyECDSAModule(proofLibrary));
            const ecdsa = Object.keys(collection.nodes)[1];
            collection.add_edge(opening, ecdsa, ["reveal_value", "message_hash"], CollectionEdgeInput.signal_pass);
            const [path] = collection.createTemplate(addressMap()).replayProtection();
            assert.isFalse(path.protected);
            assert.match(path.reason, /not bound to the requester's key/);
        });

        it("a signature by a signer that is not fixed at sealing is not protected", () => {
            const { collection, proofLibrary, opening } = newCollection();
            const ecdsa = collection.add_node(new VerifyECDSAModule(proofLibrary));
            // the signer comes out of the path itself: whoever asks can name a key of their own
            collection.add_edge(opening, ecdsa, ["requester_key_hash", "signer_address"], CollectionEdgeInput.signal_pass);
            const [path] = collection.createTemplate(addressMap()).replayProtection();
            assert.isFalse(path.protected);
            assert.include(path.reason, "signer_address");
            assert.match(path.reason, /not fixed at sealing/);
        });

        it("reports every path of a forked template, and one unprotected path makes the template unprotected", () => {
            const { collection, proofLibrary, opening } = newCollection("forked");
            // Before the deadline a signature is needed; after it, nothing but the publication.
            const deadline = collection.add_node(new AfterTimeModule(proofLibrary));
            collection.add_edge(opening, deadline, ["timestamp", "timestamp"], CollectionEdgeInput.signal_pass);
            const afterDeadline = collection.add_node(new AfterTimeModule(proofLibrary), deadline);
            collection.add_edge(opening, afterDeadline, ["timestamp", "timestamp"], CollectionEdgeInput.signal_pass);
            const ecdsa = collection.add_node(new VerifyECDSAModule(proofLibrary));
            collection.set_named_fork(0, "signed");
            collection.set_named_fork(1, "after the deadline");

            const template = collection.createTemplate(addressMap());
            const paths = template.replayProtection();
            assert.lengthOf(paths, 2);
            const signed = paths.find((p) => p.by.includes(ecdsa));
            const open = paths.find((p) => !p.protected);
            assert.isDefined(signed, "the path with the signature is protected");
            assert.isDefined(open, "the path without it is not");
            assert.equal(signed!.path_name, "signed");
            assert.equal(open!.path_name, "after the deadline");
            assert.deepEqual(paths.map((p) => p.path_index), [0, 1]);
            assert.isFalse(template.allPathsReplayProtected());
            assert.isFalse(allPathsReplayProtected(template.export_compiled_to_json()));
        });

        it("a module at which a path forks does not protect that path: its proof is required to fail", () => {
            const { collection, proofLibrary, opening } = newCollection("forked-2");
            // The root path runs through the hash tie and the email. The fork leaves at the first
            // time check, before either: only the publication is needed there.
            const check = collection.add_node(new AfterTimeModule(proofLibrary));
            collection.add_edge(opening, check, ["timestamp", "timestamp"], CollectionEdgeInput.signal_pass);
            const hashTie = collection.add_node(new HashTieModule(proofLibrary));
            const zkEmail = collection.add_node(new ZKEmailModule(proofLibrary));
            collection.add_edge(opening, zkEmail, ["timestamp", "timeStamp"], CollectionEdgeInput.signal_pass);
            collection.add_edge(hashTie, zkEmail, ["tied_hash", "subject_value"], CollectionEdgeInput.signal_pass);
            const fork = collection.add_node(new AfterTimeModule(proofLibrary), check);
            collection.add_edge(opening, fork, ["timestamp", "timestamp"], CollectionEdgeInput.signal_pass);
            collection.set_named_fork(0, "email");
            collection.set_named_fork(1, "timeout");

            const paths = collection.createTemplate(addressMap()).replayProtection();
            assert.deepEqual(paths.map((p) => [p.path_name, p.protected]), [["email", true], ["timeout", false]]);
        });
    });

    describe("the sealing client", () => {
        const endpoints: any[] = [0, 1, 2].map((i) => ({ url: "http://proc.local/" + i, is_tor: false, server_address: "0x" + "0".repeat(39) + (i + 1), hybrid_verifying_key: "0x" }));
        const signedTemplate = () => {
            const { collection, proofLibrary } = newCollection("signed");
            collection.add_node(new VerifyECDSAModule(proofLibrary));
            return collection.createTemplate(addressMap());
        };
        const openTemplate = () => newCollection("open").collection.createTemplate(addressMap());

        it("has no warning for a protected template, and accepts it when protection is required", () => {
            const client = new NihiliumSealingClient(endpoints, [], signedTemplate(), 2, { chainId: 1n, require_replay_protection: true });
            assert.deepEqual(client.get_replay_warnings(), []);
        });

        it("names the processors behind each unprotected template, shared or their own", () => {
            // processor 1 has conditions of its own, without a signature
            const client = new NihiliumSealingClient(endpoints, [], signedTemplate(), 2,
                { chainId: 1n, perProcessorTemplates: [undefined, openTemplate()] });
            const warnings = client.get_replay_warnings();
            assert.lengthOf(warnings, 1);
            assert.deepEqual(warnings[0].processor_indices, [1]);
            assert.isFalse(warnings[0].paths[0].protected);

            const reversed = new NihiliumSealingClient(endpoints, [], openTemplate(), 2,
                { chainId: 1n, perProcessorTemplates: [undefined, signedTemplate()] });
            assert.deepEqual(reversed.get_replay_warnings().map((w) => w.processor_indices), [[0, 2]]);

            assert.throws(() => new NihiliumSealingClient(endpoints, [], signedTemplate(), 2,
                { chainId: 1n, perProcessorTemplates: [undefined, openTemplate()], require_replay_protection: true }),
                /Replay protection is required.*processors 1/s);
        });

        it("treats a template without a report as unprotected", () => {
            const template = signedTemplate();
            delete template.compiled_collection.replay_protection;
            const client = new NihiliumSealingClient(endpoints, [], template, 2, { chainId: 1n });
            const [warning] = client.get_replay_warnings();
            assert.deepEqual(warning.processor_indices, [0, 1, 2]);
            assert.match(warning.paths[0].reason, /carries no report/);
        });
    });

    describe("the stored report", () => {
        it("survives export and import of the template", () => {
            const { collection, proofLibrary } = newCollection();
            const ecdsa = collection.add_node(new VerifyECDSAModule(proofLibrary));
            const template = compiled(collection.createTemplate(addressMap()));
            const exported = JSON.parse(JSON.stringify(template.export_compiled_to_json()));

            assert.deepEqual(templateReplayProtection(exported), template.replayProtection());
            assert.isTrue(allPathsReplayProtected(exported));
            const imported = from_json(exported, new StandardProofLibrary(), new StandardModuleLibrary());
            assert.deepEqual(imported.replayProtection().map((p) => [p.protected, p.by]), [[true, [ecdsa]]]);
            assert.isTrue(imported.allPathsReplayProtected());
        });

        it("a template without a report counts as unprotected", () => {
            const { collection, proofLibrary } = newCollection();
            collection.add_node(new VerifyECDSAModule(proofLibrary));
            const exported = JSON.parse(JSON.stringify(compiled(collection.createTemplate(addressMap())).export_compiled_to_json()));
            delete exported.compiled_collection.replay_protection;
            assert.deepEqual(templateReplayProtection(exported), []);
            assert.isFalse(allPathsReplayProtected(exported));
            // a report that does not cover every path is no better
            exported.compiled_collection.replay_protection = [];
            assert.isFalse(allPathsReplayProtected(exported));
        });
    });
});
