/**
 * ProcessorClient and DatastreamClient against a local anvil chain: registration, key registration with the
 * Bandersnatch proof of possession built in wasm (crypto-rs through @nihilium/zkp-circuits), idempotency, and
 * the derived keys matching what the processor derives from the same secrets. ConditionVerifierClient:
 * PURE / VIEW registration, aliases, and the same state read through the views and rebuilt from events.
 *
 *   forge build && npx ts-node --project test/tsconfig.json test/clients.anvil.ts
 *
 * Uses anvil's well-known development accounts; nothing here touches a public network. Blocks are mined every
 * second (not instantly) so ethers' short request cache never hands a client a stale nonce, as on a real chain.
 */
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { ContractFactory, JsonRpcProvider, NonceManager, Wallet, type Signer } from "ethers";
import { deriveKeypair } from "@nihilium/zkp-circuits";
import { ProcessorClient, DatastreamClient, ConditionVerifierClient, keyId, isValidKey } from "../src";

const PORT = 8547;
const RPC = `http://127.0.0.1:${PORT}`;
// anvil's default mnemonic accounts 0..2 (public development keys)
const DEPLOYER = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const PROCESSOR = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const OPERATOR = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
const CONDITION_COMMITTEE = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6";

// eslint-disable-next-line @typescript-eslint/no-require-imports
const artifact = (path: string) => require(`../out/${path}`) as { abi: any; bytecode: { object: string } };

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

async function deploy(path: string, signer: Signer, ...args: unknown[]): Promise<string> {
  const a = artifact(path);
  const c = await new ContractFactory(a.abi, a.bytecode.object, signer).deploy(...args);
  await c.waitForDeployment();
  return c.getAddress();
}

const secret = () => "0x" + randomBytes(32).toString("hex");
const metadata = { name: "test", description: "", url: "http://localhost", tor: "" };

async function main() {
  const anvil = await startAnvil();
  try {
    const provider = new JsonRpcProvider(RPC);
    const wallet = new Wallet(DEPLOYER, provider);
    const deployer = new NonceManager(wallet);
    const committee = wallet.address;
    const processorRegistry = await deploy("ProcessorRegistry.sol/ProcessorRegistry.json", deployer, committee, committee, committee);
    const datastreamRegistry = await deploy("DatastreamRegistry.sol/DatastreamRegistry.json", deployer, committee, committee, committee);
    const stream = await deploy("ProcessorRegistryPoK.t.sol/MockDataStream.json", deployer);

    // ---------------------------------------------------------------- processor
    const he = [secret(), secret()];
    const signing = [secret()];
    const pc = new ProcessorClient({
      ethPrivateKey: PROCESSOR, hePrivateKeys: he, signingPrivateKeys: signing,
      rpcEndpoint: RPC, contractAddress: processorRegistry, metadata, gracePeriodSeconds: 3600,
    });
    await pc.init();
    await pc.register();
    await pc.addAllKeys();
    await pc.addAllKeys(); // idempotent: no second registration, no revert

    const info = await pc.getOnChainInfo();
    assert.equal(info.keys.length, 3, "three keys registered");
    const expected = [
      ...he.map((s) => ({ kp: deriveKeypair(s, "he"), type: "HE" })),
      ...signing.map((s) => ({ kp: deriveKeypair(s, "signing"), type: "Signing" })),
    ];
    for (const { kp, type } of expected) {
      const id = keyId(kp.pubKey[0], kp.pubKey[1]);
      const rec = info.keys.find((k) => k.keyId === id);
      assert.ok(rec, `${type} key registered under the processor's derived public key`);
      assert.ok(rec!.isActive);
      assert.equal(rec!.keyType, type);
      assert.ok(isValidKey(rec!.keyX, rec!.keyY));
    }
    const derived = await pc.derivePublicKey(he[0], "HE");
    assert.deepEqual([derived.x, derived.y], deriveKeypair(he[0], "he").pubKey);
    console.log("ProcessorClient: register + 3 keys (2 HE, 1 Signing) + idempotent re-add: ok");

    // ---------------------------------------------------------------- datastream
    const dsSigning = [secret(), secret()];
    const dc = new DatastreamClient({
      ethPrivateKey: OPERATOR, signingPrivateKeys: dsSigning,
      rpcEndpoint: RPC, contractAddress: datastreamRegistry, datastreamContract: stream,
      metadata, gracePeriodSeconds: 3600,
    });
    await dc.init();
    await dc.register();
    await dc.addAllKeys();
    await dc.addAllKeys();
    const active = await dc.getActiveKeys();
    assert.equal(active.length, 2, "two datastream keys registered");
    for (const s of dsSigning) {
      const kp = deriveKeypair(s, "signing");
      assert.ok(active.some((k) => k.keyId === keyId(kp.pubKey[0], kp.pubKey[1])));
    }
    console.log("DatastreamClient: register + 2 signing keys + idempotent re-add: ok");

    // Re-registering the same contract is a no-op; a different one is refused, not ignored.
    await dc.register();
    const otherStream = await deploy("ProcessorRegistryPoK.t.sol/MockDataStream.json", deployer);
    const dsCfg = { rpcEndpoint: RPC, contractAddress: datastreamRegistry, metadata, gracePeriodSeconds: 3600, signingPrivateKeys: [] };
    const mismatch = new DatastreamClient({ ...dsCfg, ethPrivateKey: OPERATOR, datastreamContract: otherStream });
    await mismatch.init();
    await assert.rejects(mismatch.register(), /already registered with datastream contract/);
    // A contract taken by one operator cannot be claimed by another (checked before sending).
    const taker = new DatastreamClient({ ...dsCfg, ethPrivateKey: PROCESSOR, datastreamContract: stream });
    await taker.init();
    await assert.rejects(taker.register(), /already registered by another operator/);
    console.log("DatastreamClient: contract mismatch and taken-contract errors: ok");

    // ---------------------------------------------------------------- condition verifiers
    const startBlock = await provider.getBlockNumber();
    const conditionCommittee = new Wallet(CONDITION_COMMITTEE).address;
    const conditionRegistry = await deploy(
      "ConditionVerifierRegistry.sol/ConditionVerifierRegistry.json", deployer, conditionCommittee);
    const pureVerifier = await deploy("ConditionVerifierRegistry.t.sol/PureVerifier.json", deployer);
    const learned = await deploy("ConditionVerifierRegistry.t.sol/LearnedVerifier.json", deployer);
    const keyStore = await deploy("ConditionVerifierRegistry.t.sol/KeyStore.json", deployer);

    const cv = new ConditionVerifierClient({
      rpcEndpoint: RPC, contractAddress: conditionRegistry, ethPrivateKey: CONDITION_COMMITTEE,
    });
    assert.equal(await cv.committee(), conditionCommittee);
    await cv.register({ address: pureVerifier, role: "condition", kind: "pure", name: "Pure", description: "pure" });
    await cv.register({ address: keyStore, role: "dependency", kind: "view", stateDeps: [keyStore], name: "KeyStore" });
    await cv.register({
      address: learned, role: "condition", kind: "view", stateDeps: [learned, keyStore], name: "Learned",
    });
    await cv.setAlias("LearnedAlias", learned);

    assert.equal(await cv.getKind(pureVerifier), "pure");
    assert.equal(await cv.isView(learned), true);
    assert.deepEqual(await cv.getStateDeps(learned), [learned, keyStore]);
    assert.equal(await cv.isRegistered(keyStore), false, "a dependency is not a condition");
    assert.equal(await cv.verifyIntegrity(learned), true);
    assert.equal(await cv.addressOf("LearnedAlias"), learned);
    assert.equal(await cv.addressOf("missing"), undefined);
    assert.deepEqual((await cv.getActiveEntries("condition")).map((e) => e.address), [pureVerifier, learned]);
    assert.deepEqual((await cv.getActiveEntries("dependency")).map((e) => e.address), [keyStore]);

    await cv.deregister(pureVerifier);
    assert.equal(await cv.isRegistered(pureVerifier), false);
    const history = await cv.getHistory(pureVerifier);
    assert.equal(history.length, 1);
    assert.ok(history[0].toBlock > history[0].fromBlock);

    // The event log alone reproduces what the views say.
    const snap = await cv.listFromEvents(startBlock, undefined, { chunk: 3 });
    const views = await cv.getAllEntries();
    assert.equal(snap.entries.size, views.length);
    for (const v of views) assert.deepEqual(snap.entries.get(v.address), v);
    assert.equal(snap.names.get("LearnedAlias"), learned);
    assert.equal(snap.names.get("Pure"), pureVerifier);
    console.log("ConditionVerifierClient: PURE/VIEW register, alias, deregister, views == events: ok");
    provider.destroy();
  } finally {
    anvil.kill();
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
