/**
 * ProcessorClient and DatastreamClient against a local anvil chain: registration, the processor's hybrid
 * key id (registration, rotation, retirement) and idempotency. ConditionVerifierClient:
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
import { hexlify } from "ethers";
import { ProcessorClient, DatastreamClient, ConditionVerifierClient, hybridKeyId } from "../src";

const PORT = Number(process.env.ANVIL_PORT ?? 8547);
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

const metadata = { name: "test", description: "", url: "http://localhost", tor: "" };

async function main() {
  const anvil = await startAnvil();
  try {
    const provider = new JsonRpcProvider(RPC);
    // ethers polls for receipts every 4 s by default; with 1 s blocks that is most of the run time
    provider.pollingInterval = 200;
    const wallet = new Wallet(DEPLOYER, provider);
    const deployer = new NonceManager(wallet);
    const committee = wallet.address;
    const processorRegistry = await deploy("ProcessorRegistry.sol/ProcessorRegistry.json", deployer, committee, committee, committee);
    const datastreamRegistry = await deploy("DatastreamRegistry.sol/DatastreamRegistry.json", deployer, committee, committee, committee);
    const stream = await deploy("ProcessorRegistry.t.sol/MockDataStream.json", deployer);

    // ---------------------------------------------------------------- processor
    // Any 2725 bytes stand in for a hybrid verifying key here: the registry stores its hash and
    // checks nothing else about it (test/disputes.anvil.ts uses real keys).
    const hybridKey = () => hexlify(randomBytes(2725));
    const first = hybridKey();
    const pc = new ProcessorClient({
      ethPrivateKey: PROCESSOR, hybridVerifyingKey: first,
      rpcEndpoint: RPC, contractAddress: processorRegistry, metadata, gracePeriodSeconds: 3600,
    });
    await pc.init();
    await pc.register();
    await pc.register(); // idempotent
    assert.equal(await pc.setHybridKey(), hybridKeyId(first));
    await pc.setHybridKey(); // idempotent: no second registration, no revert

    let info = await pc.getOnChainInfo();
    assert.equal(info.keys.length, 1, "one hybrid key registered");
    assert.equal(info.activeKeyId, hybridKeyId(first));
    assert.equal(info.keys[0].owner, pc.address);
    assert.equal(info.keys[0].processorClass, "guardian");
    assert.equal(info.keys[0].platform, "");
    assert.equal(info.slashedAt, 0n);
    assert.equal(info.stakeLockedUntil, 0n);

    // Rotation: the new key becomes current, the old one is retired but keeps its owner.
    const second = hybridKey();
    await pc.setHybridKey(second, "tee", "tdx");
    info = await pc.getOnChainInfo();
    assert.equal(info.keys.length, 2);
    assert.equal(info.activeKeyId, hybridKeyId(second));
    assert.equal(info.keys[0].isActive, false);
    assert.equal(info.keys[0].owner, pc.address);
    assert.deepEqual([info.keys[1].processorClass, info.keys[1].platform], ["tee", "tdx"]);
    assert.equal((await pc.getActiveKey())?.keyId, hybridKeyId(second));
    await assert.rejects(pc.setHybridKey(first), /key already registered/, "a retired key does not come back");
    await assert.rejects(pc.setHybridKey(hybridKey(), "guardian", "tdx"), /platform is only stated/);
    assert.throws(() => hybridKeyId("0x1234"), /2725 bytes/);
    await pc.deactivateKey(hybridKeyId(second));
    await pc.deactivateKey(hybridKeyId(second)); // idempotent
    assert.equal((await pc.getOnChainInfo()).activeKeyId, null);
    console.log("ProcessorClient: register + hybrid key id, rotation, retirement, idempotent calls: ok");

    // ---------------------------------------------------------------- datastream
    const dc = new DatastreamClient({
      ethPrivateKey: OPERATOR,
      rpcEndpoint: RPC, contractAddress: datastreamRegistry, datastreamContract: stream,
      metadata, gracePeriodSeconds: 3600,
    });
    await dc.init();
    await dc.register();
    const ds = await dc.getOnChainInfo();
    assert.equal(ds.isActive, true);
    assert.equal(ds.contractAddress, stream);
    console.log("DatastreamClient: register: ok");

    // Re-registering the same contract is a no-op; a different one is refused, not ignored.
    await dc.register();
    const otherStream = await deploy("ProcessorRegistry.t.sol/MockDataStream.json", deployer);
    const dsCfg = { rpcEndpoint: RPC, contractAddress: datastreamRegistry, metadata, gracePeriodSeconds: 3600 };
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
