// The core end-to-end gate: one processor and one client on Hardhat (Prague, EIP-2537), arkworks Groth16 proofs
// over BLS12-381 from the locally built circuits, Bandersnatch keys throughout.
//
//   seal -> opening proof (verified on-chain) -> publish reveal value -> unseal path -> ChainedProofV2
//   -> processor decrypt -> ECIES decrypt == the sealed secret
//
// plus the ways each party must refuse: tampered proofs, a ciphertext the proof does not commit to, the wrong
// processor, non-canonical public signals, forged seal responses; and hash_tie.
import { CIRCUITS_DIR } from "./helpers/local_circuits";
import { expect } from "chai";
import chai from "chai";
import chaiAsPromised from "chai-as-promised";
import * as crypto from "crypto";
import { ethers } from "hardhat";
import { Signer } from "ethers";
import { circomHashTie, cryptoTools, PROOF_BYTES } from "@nihilium/zkp-circuits";

import { ClientSingleShareSealingProcess } from "../src/lib/client/client_single_share_sealing";
import { ClientSingleShareUnsealingProcess } from "../src/lib/client/client_single_share_unsealing";
import { Processor } from "../src/lib/processor/processor";
import { IDualDataStream } from "../src/lib/data_stream/types";
import { EVMDataStreamDualMerkleNonZK } from "../src/lib/data_stream/EVMDataStreamDualMerkleNonZK";
import { UnsealPathProducer } from "../src/lib/unseal_conditions/UnsealPathProducer";
import { ClientProcessorSealingPhase, ProcessorEndpoint, SingleSealStoragePackage, SingleUnsealRequest } from "../src/types/protocol/common";
import { DataStreamFilePersistence } from "../src/lib/persistence/DataStreamFilePersistence";
import { from_json, UnsealConditionTemplate } from "../src/lib/unseal_conditions/collections/UnsealConditionTemplate";
import { createRevealOnlyCollection } from "../src/lib/unseal_conditions/templates/reveal_only_template";
import { UnsealConditionCollection } from "../src/lib/unseal_conditions/collections/UnsealConditionCollection";
import { createKeccakMerkelTree } from "../src/lib/utils";
import { NETWORK_IDS, deployedProtocolContracts } from "../src/static_contracts";
import { StandardModuleLibrary } from "../src/lib/unseal_conditions/modules";
import { StandardProofLibrary } from "../src/lib/unseal_conditions/proofs";
chai.use(chaiAsPromised);

const secretHex = () => "0x" + crypto.randomBytes(32).toString("hex");
const toBytes32 = (v: bigint | string) => "0x" + BigInt(v).toString(16).padStart(64, "0");
/** Swap two 128-byte G1 elements (A and C) of a 512-byte A|B|C proof: valid points, invalid proof. */
const swapAC = (proofHex: string) => {
  const h = proofHex.slice(2);
  return "0x" + h.slice(768, 1024) + h.slice(256, 768) + h.slice(0, 256);
};
const flipByte = (proofHex: string, i: number) => {
  const b = Buffer.from(proofHex.slice(2), "hex");
  b[i] ^= 0x01;
  return "0x" + b.toString("hex");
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

describe("Processor-Client interaction (BLS12-381 / Bandersnatch)", function () {
  this.timeout(1_800_000);

  let signers: Signer[];
  let processor: Processor;
  let processorSecrets: { signing: string; he: string };
  let processor_endpoint: ProcessorEndpoint;
  let data_stream: IDualDataStream;
  let openingProof: any;
  let hashTie: any;
  let revealOnly: { collection: UnsealConditionCollection; template: UnsealConditionTemplate };

  const secret = cryptoTools.generateRandom248BitNumber();
  const metadataRoot = cryptoTools.generateRandom248BitNumber();

  // set by the happy path, reused by the negative cases
  let single_seal: SingleSealStoragePackage;
  let unseal_request: SingleUnsealRequest;

  before(async () => {
    console.log(`circuits: ${CIRCUITS_DIR}`);
    signers = (await ethers.getSigners()) as unknown as Signer[];
    openingProof = await deploy("opening_proof");
    hashTie = await deploy("hash_tie");
    await deploy("TopLevelMerkleProof");
    await deploy("MerkleTreeProof");
    await deploy("KeccakTreeEntry");
    const openingAddress = await openingProof.getAddress();
    await deploy("ChainedProofV2", openingAddress, openingAddress);

    const tree: any = await (await ethers.getContractFactory("EmpheralDualMerkleTreeKeccak")).deploy(signers[0], 24);
    const persistence = new DataStreamFilePersistence("./test_data/" + Date.now().toString(), createKeccakMerkelTree);
    data_stream = new EVMDataStreamDualMerkleNonZK("test", persistence, await tree.getAddress(), signers[0], 10, 20, 10);
    await data_stream.initialize();

    processorSecrets = { signing: secretHex(), he: secretHex() };
    processor = new Processor(processorSecrets.signing, processorSecrets.he,
      deployedProtocolContracts[NETWORK_IDS.CUSTOM]["ChainedProofV2"].address,
      openingAddress, signers[0]);
    await processor.initialize();
    const keys = await processor.get_public_keys();
    processor_endpoint = {
      url: "https://localhost:3000",
      is_tor: false,
      public_verification_key: keys.signing_public_key.map(BigInt) as [bigint, bigint],
      public_he_encryption_key: keys.he_public_key.map(BigInt) as [bigint, bigint],
      server_address: "0x0000000000000000000000000000000000000000",
    };
    expect(processor_endpoint.public_verification_key).to.deep.equal(cryptoTools.deriveSigningPublicKey(processorSecrets.signing));
    expect(processor_endpoint.public_he_encryption_key).to.deep.equal(cryptoTools.deriveHEPublicKey(processorSecrets.he));
  });

  /** A client with a fresh (uncompiled) reveal-only template; `revealOnly` keeps the latest one. */
  async function newClient(): Promise<ClientSingleShareSealingProcess> {
    revealOnly = createRevealOnlyCollection(NETWORK_IDS.CUSTOM);
    const client = new ClientSingleShareSealingProcess(processor_endpoint, [data_stream], revealOnly.template);
    await client.initialize(secret, metadataRoot, {}, { "datastream": data_stream.getAddress() });
    return client;
  }

  it("seals, verifies the opening proof on-chain, unseals through ChainedProofV2 and recovers the secret", async () => {
    const client = await newClient();
    const request = await client.request_commitment();
    const response = await processor.process_seal_request(request);
    single_seal = await client.process_seal_response(response);

    // the opening proof: 512-byte EIP-2537 encoding, 11 public signals, accepted by the Solidity verifier
    const pp = single_seal.private_package;
    expect((pp.proof.length - 2) / 2).to.equal(PROOF_BYTES);
    expect(pp.public_signals).to.have.length(11);
    expect(await openingProof.verify(pp.proof, pp.public_signals.map(toBytes32))).to.equal(true);
    console.log(`      opening_proof.verify gas: ${await openingProof.verify.estimateGas(pp.proof, pp.public_signals.map(toBytes32))}`);
    expect(pp.public_signals.slice(5, 7).map(BigInt)).to.deep.equal(processor_endpoint.public_verification_key);
    expect(pp.public_signals.slice(7, 9).map(BigInt)).to.deep.equal(processor_endpoint.public_he_encryption_key);
    expect(pp.public_signals.slice(9, 11).map(BigInt)).to.deep.equal(pp.constructed_public_key.map(BigInt));
    expect(BigInt(pp.public_signals[2])).to.equal(cryptoTools.hashTools.metadataRootHash(cryptoTools.shrinkToBits(metadataRoot, cryptoTools.VALUE_BITS)));

    const template = from_json(pp.unseal_template, new StandardProofLibrary(), new StandardModuleLibrary());
    const unsealing = await ClientSingleShareUnsealingProcess.create({
      processor: processor_endpoint,
      collection: revealOnly.collection,
      template,
      dataStreams: [data_stream],
      seal: single_seal,
    });
    await data_stream.postData([cryptoTools.generateRandom248BitNumber().toString()]);
    await data_stream.postData([cryptoTools.generateRandom248BitNumber().toString()]);
    await unsealing.publish_reveal_value(data_stream.getAddress());
    while (!(await unsealing.reveal_value_published())) {
      await new Promise(resolve => setTimeout(resolve, 50));
    }

    const producer = new UnsealPathProducer(template);
    const { proofs, public_inputs } = await producer.produce(0, {
      dataStreams: [data_stream],
      processor: processor_endpoint,
      seal: single_seal,
      upstream: {},
    });
    unseal_request = await unsealing.get_unseal_request(0, proofs, public_inputs);
    const unseal_response = await processor.process_unseal_request(unseal_request);
    expect(await unsealing.process_unseal_response(unseal_response)).to.equal(secret);
  });

  it("rejects a tampered opening proof on-chain and at the processor", async () => {
    const pp = single_seal.private_package;
    const signals = pp.public_signals.map(toBytes32);
    for (const bad of [swapAC(pp.proof), flipByte(pp.proof, 450), flipByte(pp.proof, 200)]) {
      expect(await openingProof.verify(bad, signals)).to.equal(false);
    }
    const tampered = { ...unseal_request, proofs: [swapAC(unseal_request.proofs[0]), ...unseal_request.proofs.slice(1)] };
    await expect(processor.process_unseal_request(tampered)).to.be.rejected;
  });

  it("refuses to decrypt a ciphertext the opening proof does not commit to", async () => {
    // swap the first two chunks (points and their ephemeral keys together): a valid ciphertext of another value
    const swap = (xs: string[]) => [...xs.slice(2, 4), ...xs.slice(0, 2), ...xs.slice(4)];
    const swapped = { ...unseal_request, cyphertexts: swap(unseal_request.cyphertexts), empheral_keys: swap(unseal_request.empheral_keys) };
    await expect(processor.process_unseal_request(swapped)).to.be.rejectedWith(/does not match the opening proof/);
    // a ciphertext encrypted by someone else to this processor
    const other = cryptoTools.ciphertextToFlat(cryptoTools.HEEncrypt(7n, processor_endpoint.public_he_encryption_key));
    await expect(processor.process_unseal_request({ ...unseal_request, cyphertexts: other.cyphertexts, empheral_keys: other.empheral_keys }))
      .to.be.rejectedWith(/does not match the opening proof/);
  });

  it("another processor refuses the request: wrong signing key, or wrong HE key", async () => {
    const chained = deployedProtocolContracts[NETWORK_IDS.CUSTOM]["ChainedProofV2"].address;
    const opening = await openingProof.getAddress();
    const stranger = new Processor(secretHex(), secretHex(), chained, opening, signers[0]);
    await expect(stranger.process_unseal_request(unseal_request)).to.be.rejectedWith(/not signed by this processor/);
    const sameSignerOtherHE = new Processor(processorSecrets.signing, secretHex(), chained, opening, signers[0]);
    await expect(sameSignerOtherHE.process_unseal_request(unseal_request)).to.be.rejectedWith(/HE key/);
  });

  it("the verifier returns false (without reverting) for public signals >= r or a wrong count", async () => {
    const pp = single_seal.private_package;
    const signals = pp.public_signals.map(toBytes32);
    for (const k of [0, 1, 4, 10]) {
      const bad = [...signals];
      bad[k] = toBytes32(BigInt(signals[k]) + cryptoTools.FIELD_MODULUS);
      expect(await openingProof.verify(pp.proof, bad), `signal ${k} + r`).to.equal(false);
    }
    expect(await openingProof.verify(pp.proof, signals.slice(0, 10))).to.equal(false);
    expect(await openingProof.verify(pp.proof.slice(0, -2), signals)).to.equal(false);
  });

  it("the client refuses a seal response with a forged signature, a foreign commitment or a non-subgroup point", async () => {
    const forge = async (mutate: (r: any) => void, error: RegExp) => {
      const client = await newClient();
      const response: any = await processor.process_seal_request(await client.request_commitment());
      mutate(response);
      await expect(client.process_seal_response(response)).to.be.rejectedWith(error);
      expect(client.get_phase()).to.equal(ClientProcessorSealingPhase.ERROR);
    };
    await forge(r => { r.signature_s = (BigInt(r.signature_s) + 1n).toString(); }, /Invalid processor signature/);
    await forge(r => { r.new_public_key = cryptoTools.mulBase(5n).map(String); }, /Invalid processor signature/);
    await forge(r => { r.hashed_metadata_root = "1"; }, /echo the requested commitments/);
    const neg = (v: string) => (cryptoTools.FIELD_MODULUS - BigInt(v)).toString();
    await forge(r => { r.cyphertexts[0] = neg(r.cyphertexts[0]); r.cyphertexts[1] = neg(r.cyphertexts[1]); }, /prime-order subgroup/);
  });

  it("hash_tie: proves the truncated tie hash, verifies on-chain, refuses tampering", async () => {
    const preimage = cryptoTools.generateRandom248BitNumber();
    const tiedValue = cryptoTools.generateRandom248BitNumber();
    await circomHashTie.init();
    const proof = await circomHashTie.generateProof({ input: { pre_image: toBytes32(preimage), tied_value_input: tiedValue.toString() } });
    const signals = proof.publicSignals.map(toBytes32);
    const digest = cryptoTools.hashTools.hashTieDigest(preimage);
    expect(BigInt(signals[0])).to.equal(digest);
    expect(digest < 1n << 248n).to.equal(true);
    expect(BigInt(signals[1])).to.equal(tiedValue);
    const hex = "0x" + Buffer.from(proof.proof).toString("hex");
    expect(await circomHashTie.verifyProof(proof)).to.equal(true);
    expect(await hashTie.verify(hex, signals)).to.equal(true);
    expect(await hashTie.verify(swapAC(hex), signals)).to.equal(false);
    expect(await hashTie.verify(hex, [toBytes32(digest + 1n), signals[1]])).to.equal(false);
  });
});
