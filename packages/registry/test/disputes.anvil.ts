/**
 * The whole dispute path against a local anvil chain, with nothing mocked between the parties:
 * real processors (operator service + local key backend), a real data stream, the sealing and
 * unsealing clients of @nihilium-pq/core, and the registry and slashing contracts.
 *
 *   1. Three processors register, stake, and register the id of their hybrid key. The client
 *      accepts each processor's key only because it hashes to the id in the registry.
 *   2. A 2-of-3 seal.
 *   3. Wrong release: one processor releases keys that are not its package's. The client catches
 *      it, reports the evidence, and the processor's stake is taken.
 *   4. Refusal: another processor does not answer. The client replays its condition path
 *      on-chain (opening step and data stream inclusion, through ChainedProofV2); the processor
 *      then has to post the keys on-chain, and the client opens the seal with them.
 *   5. Early release claim against the honest processor, using a key it released rightfully. The
 *      processor replays the request it stored, the claim is dismissed, the claimant pays.
 *
 *   forge build && (cd ../core && npx hardhat compile && npm run build:lib) \
 *     && npx ts-node --project test/tsconfig.json test/disputes.anvil.ts
 *
 * Uses anvil's well-known development accounts; nothing here touches a public network.
 */
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import axios from "axios";
import { Contract, ContractFactory, JsonRpcProvider, NonceManager, Wallet, ZeroAddress, getBytes, hexlify, keccak256, parseEther, type Signer } from "ethers";
import * as seal from "@nihilium-pq/seal-crypto";
import {
  Processor, LocalKeyBackend, DataStream, Persistence, NihiliumSealingClient, NihiliumUnsealingClient, WrongReleaseError,
  InMemorySealingStateStore, InMemoryUnsealingStateStore, createRevealOnlyCollection, deployedProtocolContracts, NETWORK_IDS,
  utils, vaultPublicKeyFor, encryptForVault,
  isPublicRequest, OPENING_REQUESTER_SIGNAL, requesterPublic,
} from "@nihilium-pq/core";
import { ProcessorClient, SlashingClient, hybridKeyId, processorRegistryAbi } from "../src";

const PORT = Number(process.env.ANVIL_PORT ?? 8548);
const RPC = `http://127.0.0.1:${PORT}`;
// anvil's default mnemonic accounts (public development keys)
const KEYS = [
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80", // 0 deployer, committee, reward recipient
  "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d", // 1 data stream operator
  "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a", // 2 processor A (honest)
  "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6", // 3 processor B (releases wrong keys)
  "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a", // 4 processor C (refuses)
  "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba", // 5 the client
];
const STAKE = parseEther("1");
const BOND = parseEther("0.01");

// eslint-disable-next-line @typescript-eslint/no-require-imports
const forgeArtifact = (path: string) => require(`../out/${path}`) as { abi: any; bytecode: { object: string } };
// eslint-disable-next-line @typescript-eslint/no-require-imports
const coreArtifact = (path: string) => require(`../../core/artifacts/contracts/${path}`) as { abi: any; bytecode: string };

async function startAnvil(): Promise<ChildProcess> {
  const proc = spawn("anvil", ["--port", String(PORT), "--hardfork", "prague", "--block-time", "1", "--silent"], { stdio: "ignore" });
  for (let i = 0; i < 50; i++) {
    try {
      const res = await fetch(RPC, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
      });
      if (res.ok) return proc;
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  proc.kill();
  throw new Error("anvil did not start");
}

async function deploy(artifact: { abi: any; bytecode: any }, signer: Signer, ...args: unknown[]): Promise<string> {
  const bytecode = typeof artifact.bytecode === "string" ? artifact.bytecode : artifact.bytecode.object;
  const c = await new ContractFactory(artifact.abi, bytecode, signer).deploy(...args);
  await c.waitForDeployment();
  return c.getAddress();
}

const secret = () => "0x" + randomBytes(32).toString("hex");
const log = (...a: unknown[]) => console.log(...a);

/** A key service that answers every release with other key material, and signs for it. */
class WrongKeys {
  constructor(private inner: LocalKeyBackend) {}
  verifyingKey() { return this.inner.verifyingKey(); }
  createPackage(chainId: bigint, id: string, commitments: string) { return this.inner.createPackage(chainId, id, commitments); }
  async release(request: any, requestHash: string) {
    const keys = new Uint8Array(130);
    keys.set(randomBytes(129), 1);
    const packageHash = new seal.PackageFields(getBytes(request.body)).hash;
    const reply = seal.encryptReply(getBytes(request.reply_key), packageHash, getBytes(requestHash), keys);
    return { reply: hexlify(reply), keys_hash: hexlify(seal.keysHash(keys)) };
  }
}

async function main() {
  // The core library logs every step of every replay; keep this script's own output readable.
  const print = console.log;
  console.log = () => {};
  const say = (...a: unknown[]) => print(...a);

  const anvil = await startAnvil();
  const originalPost = axios.post;
  try {
    const provider = new JsonRpcProvider(RPC);
    // ethers polls for receipts every 4 s by default; with 1 s blocks that is most of the run time
    provider.pollingInterval = 200;
    const chainId = (await provider.getNetwork()).chainId;
    const [deployer, streamOperator, ...rest] = KEYS.map((k) => new NonceManager(new Wallet(k, provider)));
    const committee = new Wallet(KEYS[0]).address;
    const clientSigner = rest[3];

    // ---------------------------------------------------------------- contracts
    const opening = await deploy(coreArtifact("proofs/OpeningVerifier.sol/OpeningVerifier.json"), deployer);
    const entry = await deploy(coreArtifact("proofs/KeccakTreeEntry.sol/KeccakTreeEntry.json"), deployer);
    const merkle = await deploy(coreArtifact("proofs/MerkleTreeProof.sol/MerkleTreeProof.json"), deployer);
    const top = await deploy(coreArtifact("proofs/TopLevelMerkleProof.sol/TopLevelMerkleProof.json"), deployer);
    const chained = await deploy(coreArtifact("ChainedProofV2.sol/ChainedProofV2.json"), deployer, opening, opening);
    // the data stream contract is deployed by the account that writes to it
    const tree = await deploy(coreArtifact("EmpheralDualMerkleTreeKeccak.sol/EmpheralDualMerkleTreeKeccak.json"), streamOperator,
      new Wallet(KEYS[1]).address, 24);
    const names: [string, string][] = [["OpeningVerifier", opening], ["KeccakTreeEntry", entry], ["MerkleTreeProof", merkle],
      ["TopLevelMerkleProof", top], ["ChainedProofV2", chained]];
    for (const [name, address] of names) (deployedProtocolContracts as any)[NETWORK_IDS.CUSTOM][name] = { address };

    const p521 = await deploy(forgeArtifact("P521.sol/P521KeyCheck.json"), deployer);
    const mlkem = await deploy(forgeArtifact("MLKEM1024.sol/MLKEM1024KeyCheck.json"), deployer);
    const registry = await deploy(forgeArtifact("ProcessorRegistry.sol/ProcessorRegistry.json"), deployer, committee, committee, committee);
    const authority = await deploy(forgeArtifact("SlashingAuthority.sol/SlashingAuthority.json"), deployer,
      chained, opening, ZeroAddress, registry, p521, mlkem, 3600, BOND, BOND);
    const registryContract = new Contract(registry, processorRegistryAbi, deployer);
    await (await registryContract.setSlashingAuthority(authority)).wait();
    say("contracts deployed");

    // ---------------------------------------------------------------- data stream
    const persistence = new Persistence.DataStreamFilePersistence(mkdtempSync(join(tmpdir(), "nihilium-disputes-")), utils.createKeccakMerkelTree);
    const dataStream = new DataStream.EVMDataStreamDualMerkleNonZK("test", persistence, tree, streamOperator as any, 0, 20, 10);
    await dataStream.initialize();

    // ---------------------------------------------------------------- processors
    const config = {
      chained_proof: chained, opening_verifier: opening,
      anchor: { keccak_tree_entry: entry, merkle_tree_proof: merkle, top_level_merkle_proof: top },
    };
    const backends = [new LocalKeyBackend(secret(), secret()), new WrongKeys(new LocalKeyBackend(secret(), secret())), new LocalKeyBackend(secret(), secret())];
    const processors = backends.map((backend, i) => new Processor(backend as any, rest[i] as any, config));
    const endpoints: { url: string; is_tor: boolean; server_address: string; hybrid_verifying_key: string }[] = [];
    for (let i = 0; i < 3; i++) {
      const identity = await processors[i].identity();
      // The operator registers, stakes, and registers its hybrid key.
      const pc = new ProcessorClient({
        ethPrivateKey: KEYS[2 + i], hybridVerifyingKey: identity.hybrid_verifying_key,
        rpcEndpoint: RPC, contractAddress: registry, metadata: { name: `p${i}`, description: "", url: `http://p${i}.test`, tor: "" },
        gracePeriodSeconds: 3600,
      });
      await pc.init();
      await pc.register();
      assert.equal(await pc.setHybridKey(), identity.hybrid_key_id);
      await pc.setHybridKey(); // idempotent
      await pc.stake.addStake(ZeroAddress, STAKE);

      // The client takes the key the processor reports only because the registry vouches for its hash.
      const registered = await registryContract.activeKey(identity.processor_id) as string;
      assert.equal(hybridKeyId(identity.hybrid_verifying_key), registered, "reported key is the registered one");
      endpoints.push({ url: `http://p${i}.test`, is_tor: false, server_address: identity.processor_id, hybrid_verifying_key: identity.hybrid_verifying_key });
    }
    const info = await new ProcessorClient({ ethPrivateKey: KEYS[2], rpcEndpoint: RPC, contractAddress: registry,
      metadata: { name: "", description: "", url: "", tor: "" }, gracePeriodSeconds: 3600 });
    await info.init();
    const onChain = await info.getOnChainInfo();
    assert.equal(onChain.keys.length, 1);
    assert.equal(onChain.keys[0].processorClass, "guardian");
    assert.equal(onChain.activeKeyId, (await processors[0].identity()).hybrid_key_id);
    say("3 processors registered, staked, hybrid key ids on-chain");

    // In-process transport. Processor C never answers an unseal request. Processor A keeps the
    // requests it served, as its evidence store does.
    const servedByA: any[] = [];
    // Bodies and answers cross the wire as JSON, as they do over HTTP.
    const wire = (v: any) => JSON.parse(JSON.stringify(v));
    (axios as any).post = async (url: string, sent: any) => {
      const body = wire(sent);
      for (let i = 0; i < 3; i++) {
        if (url === endpoints[i].url + "/request_seal") return { status: 200, data: wire(await processors[i].process_seal_request(body)) };
        if (url === endpoints[i].url + "/request_unseal") {
          if (i === 2) throw new Error("processor C: no answer");
          const requestHash = await processors[i].verify_unseal_request(body);
          if (i === 0) servedByA.push(body);
          return { status: 200, data: wire(await processors[i].release(body, requestHash)) };
        }
      }
      throw new Error("Unexpected POST: " + url);
    };

    // ---------------------------------------------------------------- seal
    const sealing = new NihiliumSealingClient(endpoints, [dataStream], createRevealOnlyCollection(NETWORK_IDS.CUSTOM).template, 2, { chainId });
    sealing.set_state_store(new InMemorySealingStateStore());
    const sealed = await sealing.start_sealing(BigInt(secret()));
    const blob = await encryptForVault(sealed.vault_public_key!, "kept until the conditions hold");
    say("sealed 2-of-3");

    const slashing = (key: string) => new SlashingClient({ rpcEndpoint: RPC, contractAddress: authority, ethPrivateKey: key });
    const client = new SlashingClient({ rpcEndpoint: RPC, contractAddress: authority, signer: clientSigner });
    const unsealer = () => new NihiliumUnsealingClient(JSON.parse(JSON.stringify(sealed)), endpoints, [dataStream], { store: new InMemoryUnsealingStateStore() });

    // ---------------------------------------------------------------- 3. wrong release
    const withCheat = unsealer();
    await assert.rejects(withCheat.start_unsealing([0, 1]), (e: unknown) => e instanceof WrongReleaseError);
    const [wrong] = withCheat.get_wrong_releases();
    assert.equal(wrong.processor_index, 1);
    const before = await provider.getBalance(committee);
    await client.reportWrongRelease(wrong.evidence as any);
    assert.equal(await client.isCondemned(endpoints[1].server_address), true);
    await client.slash(endpoints[1].server_address, ZeroAddress);
    assert.ok(await provider.getBalance(committee) >= before + STAKE - parseEther("0.01"), "the stake went to the reward recipient");
    assert.equal(await registryContract.isActive(endpoints[1].server_address), false);
    assert.equal(await registryContract.stakes(endpoints[1].server_address, ZeroAddress), 0n);
    // an honest release is no evidence
    assert.equal(await client.isCondemned(endpoints[0].server_address), false);
    say("wrong release: caught by the client, reported, stake taken");

    // ---------------------------------------------------------------- 4. refusal and forced execution
    const withRefuser = unsealer();
    await assert.rejects(withRefuser.start_unsealing([0, 2]), /no answer/);
    // A did answer: the client holds A's keys rightfully from here on (used in part 5).
    const keysOfA = withRefuser.save_unsealing_state().per_processor.find((r) => r.processor_index === 0)!.released_keys!;
    assert.equal(getBytes(keysOfA).length, 130);

    // The request C ignored was made for the client's reply key. Its keys can go to that key only,
    // so it cannot be forced on-chain: not by the client, and not by anyone who saw it.
    const ignored = await withRefuser.build_unseal_request(2);
    assert.equal(isPublicRequest(ignored), false);
    const pkgC = sealed.packages[2].private_package.package;
    const forced = await client.openForcedExecution({ body: pkgC.body, commitmentSignature: pkgC.commitment_signature });
    assert.equal((await client.getCase(forced)).status, "replaying");
    await assert.rejects(client.replayPath(forced, ignored), /a forced execution needs a path proven for a release in the clear/);
    await assert.rejects(processors[2].release_for_chain(ignored), /Only a request for a release in the clear/);
    assert.equal((await client.getCase(forced)).steps, 0n);

    // So the client proves its path again, for a release in the clear, and replays that.
    const request = await withRefuser.build_unseal_request(2, { public: true });
    assert.equal(isPublicRequest(request), true);
    assert.equal(request.public_signals[0][OPENING_REQUESTER_SIGNAL], requesterPublic());
    await client.replayPath(forced, request);
    const due = await client.getCase(forced);
    assert.equal(due.status, "keys_due");
    assert.equal(due.unsealRoot, sealed.packages[2].private_package.unseal_condition_root);
    assert.equal(await registryContract.stakeLockedUntil(endpoints[2].server_address) > 0n, true, "C's stake is held");
    say(`forced execution: condition path replayed on-chain in ${due.steps} actions`);

    // The operator of C now has to answer on-chain. It verifies the request itself first.
    const operatorC = slashing(KEYS[4]);
    await operatorC.postKeys(forced, pkgC.body, await processors[2].release_for_chain(request));
    assert.equal((await client.getCase(forced)).status, "answered");
    assert.equal(await client.owed(endpoints[2].server_address), BOND, "the bond pays for the on-chain answer");
    assert.equal(await registryContract.stakeLockedUntil(endpoints[2].server_address), 0n, "and the stake is free again");

    const posted = await client.postedKeys(forced);
    assert.ok(posted);
    await withRefuser.provide_released_keys(2, posted!);
    const seed = await withRefuser.resume();
    assert.equal(vaultPublicKeyFor(seed), sealed.vault_public_key);
    assert.equal(await withRefuser.decrypt_vault_blob_to_string(blob), "kept until the conditions hold");
    say("forced execution: keys posted on-chain, seal opened with them");

    // ---------------------------------------------------------------- 5. early release claim, defended
    // The client holds A's key rightfully: it unsealed through A above. It claims an early release anyway.
    const pkgA = sealed.packages[0].private_package.package;
    const claim = await client.claimEarlyRelease({ body: pkgA.body, commitmentSignature: pkgA.commitment_signature },
      hexlify(getBytes(keysOfA).slice(0, 66)), false);
    assert.equal((await client.getCase(claim)).prover, endpoints[0].server_address);
    // A answers with the request it stored when it released: one made for the client's reply key.
    assert.equal(isPublicRequest(servedByA[servedByA.length - 1]), false);
    const operatorA = slashing(KEYS[2]);
    await operatorA.replayPath(claim, servedByA[servedByA.length - 1]);
    assert.equal((await client.getCase(claim)).status, "dismissed");
    assert.equal(await client.isCondemned(endpoints[0].server_address), false);
    assert.equal(await client.owed(endpoints[0].server_address), BOND, "the claimant pays for the defence");
    await operatorA.withdraw();
    assert.equal(await client.owed(endpoints[0].server_address), 0n);
    assert.equal(await registryContract.stakes(endpoints[0].server_address, ZeroAddress), STAKE);
    // the same key cannot be used against the package again
    await assert.rejects(client.claimEarlyRelease({ body: pkgA.body, commitmentSignature: pkgA.commitment_signature },
      hexlify(getBytes(keysOfA).slice(0, 66)), false));
    say("early release claim: defended with the stored request, claimant paid");

    assert.equal(keccak256(pkgA.body), sealed.packages[0].public_package.package_hash);
    say("disputes: all ok");
  } finally {
    (axios as any).post = originalPost;
    console.log = print;
    // the chain may already be gone; that must not hide the error that ended the run
    try { if (anvil.pid) process.kill(anvil.pid); } catch { /* already stopped */ }
  }
}

main().then(() => process.exit(0), (e) => { console.error(e); process.exit(1); });
