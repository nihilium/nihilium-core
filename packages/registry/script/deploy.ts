/**
 * Deploys the registries of the v0.6 protocol with ethers, from the forge artifacts in out/:
 * P521KeyCheck, MLKEM1024KeyCheck, ProcessorRegistry, SlashingAuthority and DatastreamRegistry.
 * The same contracts and wiring as script/Deploy.s.sol and script/DeployDatastreamRegistry.s.sol; it
 * exists because forge's local gas estimate is far too low for Sepolia's code-deposit pricing, so
 * every transaction here takes its gas limit from the node's estimate (+20%).
 *
 *   forge build && ts-node --project test/tsconfig.json script/deploy.ts
 *
 * Environment:
 *   PRIVATE_KEY                  deployer; ends up with no role
 *   RPC_URL                      node to deploy through
 *   COMMITTEE                    committee of both registries (required)
 *   REWARD_RECIPIENT             default: the committee
 *   CHAINED_PROOF_V2             deployed ChainedProofV2 of the core package
 *   OPENING_VERIFIER             deployed OpeningVerifier of the core package
 *   CONDITION_VERIFIER_REGISTRY  optional; unset means a replay may use any verifier
 *   RESPONSE_WINDOW_SECONDS      time a party has for each on-chain answer
 *   EARLY_RELEASE_BOND, FORCED_EXECUTION_BOND   in wei
 *   DRY_RUN=1                    run every check and estimate, send nothing, write nothing
 *   REUSE                        optional; names of contracts to keep at the address already recorded
 *                                for this chain instead of deploying them again, comma separated
 *                                (e.g. "P521KeyCheck,MLKEM1024KeyCheck,DatastreamRegistry" when only
 *                                the processor registry and the slashing contract changed)
 *
 * Each finished step is written to deployments-<chainId>.json at once, and a rerun continues after
 * the last recorded step of the same run (RESUME=1), so a failure half way costs no second deploy.
 * A contract that replaces a recorded one moves the old record to `superseded` in that file.
 */
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { Contract, ContractFactory, JsonRpcProvider, Wallet, ZeroAddress, getAddress, getBytes, hexlify, isAddress, keccak256 } from "ethers";

/** Keys exposed in git history. Never deploy from them or hand them a role. */
const LEAKED = ["0x91B24a8c70dc2Cfc5FA26288F127b8bbDC09F224", "0x39a096E190d9e7A6fFE9f886CCf889E0284096BE"].map((a) => a.toLowerCase());

const DRY_RUN = !!process.env.DRY_RUN && process.env.DRY_RUN !== "0";
const RESUME = !!process.env.RESUME && process.env.RESUME !== "0";
const REUSE = (process.env.REUSE ?? "").split(",").map((n) => n.trim()).filter(Boolean);
const root = join(__dirname, "..");

function artifact(path: string): { abi: any[]; bytecode: string } {
  const a = JSON.parse(readFileSync(join(root, "out", path), "utf8"));
  return { abi: a.abi, bytecode: typeof a.bytecode === "string" ? a.bytecode : a.bytecode.object };
}

function env(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is not set`);
  return v;
}

function address(name: string, fallback?: string): string {
  const v = process.env[name] ?? fallback;
  if (!v || !isAddress(v)) throw new Error(`${name} is not an address`);
  if (LEAKED.includes(v.toLowerCase())) throw new Error(`${name} is a key that was exposed in git history`);
  return getAddress(v);
}

async function main() {
  const provider = new JsonRpcProvider(env("RPC_URL"));
  provider.pollingInterval = 1000;
  const chainId = (await provider.getNetwork()).chainId;
  const deployer = new Wallet(env("PRIVATE_KEY"), provider);
  if (LEAKED.includes(deployer.address.toLowerCase())) throw new Error("the deployer key was exposed in git history");

  const committee = address("COMMITTEE");
  const rewardRecipient = address("REWARD_RECIPIENT", committee);
  const chainedProof = address("CHAINED_PROOF_V2");
  const openingVerifier = address("OPENING_VERIFIER");
  const conditionRegistry = process.env.CONDITION_VERIFIER_REGISTRY ? address("CONDITION_VERIFIER_REGISTRY") : ZeroAddress;
  const responseWindow = BigInt(env("RESPONSE_WINDOW_SECONDS"));
  const earlyBond = BigInt(env("EARLY_RELEASE_BOND"));
  const forcedBond = BigInt(env("FORCED_EXECUTION_BOND"));

  console.log(`chain ${chainId}, deployer ${deployer.address}${DRY_RUN ? " (dry run)" : ""}`);
  for (const [name, a] of [["ChainedProofV2", chainedProof], ["OpeningVerifier", openingVerifier], ["ConditionVerifierRegistry", conditionRegistry]] as const) {
    if (a === ZeroAddress) continue;
    if ((await provider.getCode(a)) === "0x") throw new Error(`${name} ${a} has no code on chain ${chainId}`);
  }
  if (conditionRegistry !== ZeroAddress) {
    const cvr = new Contract(conditionRegistry, ["function isRegistered(address) view returns (bool)", "function verifyIntegrity(address) view returns (bool)"], provider);
    const registered = await cvr.isRegistered(openingVerifier) && await cvr.verifyIntegrity(openingVerifier);
    console.log(`OpeningVerifier registered in the condition registry: ${registered}` +
      (registered ? "" : "  (until it is, every on-chain replay is refused)"));
  }

  const file = join(root, `deployments-${chainId}.json`);
  const record: Record<string, any> = existsSync(file) ? JSON.parse(readFileSync(file, "utf8")) : {};
  const save = () => { if (!DRY_RUN) writeFileSync(file, JSON.stringify(record, null, 2) + "\n"); };
  const fees = async () => {
    const f = await provider.getFeeData();
    // twice the current price as a ceiling; only the actual base fee is paid
    return f.maxFeePerGas ? { maxFeePerGas: f.maxFeePerGas * 2n, maxPriorityFeePerGas: f.maxPriorityFeePerGas ?? 1n } : { gasPrice: (f.gasPrice ?? 1n) * 2n };
  };

  /** The code at an address just deployed. A load-balanced node may answer from a backend that is a block behind. */
  async function codeOf(deployed: string): Promise<string> {
    for (let i = 0; i < 20; i++) {
      const code = await provider.getCode(deployed);
      if (code !== "0x") return code;
      await new Promise((r) => setTimeout(r, 3000));
    }
    throw new Error(`no code at ${deployed} after a minute`);
  }

  /** Deploys one contract, or returns the address this run already recorded for it. */
  async function deploy(name: string, path: string, args: unknown[], extra: Record<string, unknown> = {}): Promise<string> {
    if (RESUME && record[name]?.pending === true) {
      console.log(`${name}: already deployed in this run at ${record[name].address}`);
      return record[name].address;
    }
    if (REUSE.includes(name)) {
      const kept = record[name]?.address;
      if (!kept || !isAddress(kept)) throw new Error(`REUSE names ${name}, but deployments-${chainId}.json records no address for it`);
      const code = await provider.getCode(kept);
      if (code === "0x") throw new Error(`REUSE names ${name}, but ${kept} has no code on chain ${chainId}`);
      if (record[name].codehash && keccak256(code) !== record[name].codehash) {
        throw new Error(`REUSE names ${name}, but the code at ${kept} is not the code that was recorded`);
      }
      console.log(`${name}: kept at ${kept}`);
      return kept;
    }
    const { abi, bytecode } = artifact(path);
    const factory = new ContractFactory(abi, bytecode, deployer);
    const tx = await factory.getDeployTransaction(...args);
    const estimate = await provider.estimateGas({ ...tx, from: deployer.address });
    const gasLimit = (estimate * 120n) / 100n;
    if (DRY_RUN) {
      console.log(`[dry run] ${name}: gas estimate ${estimate}, args ${JSON.stringify(args, (_k, v) => (typeof v === "bigint" ? v.toString() : v))}`);
      // a stand-in so that later steps can still be estimated
      return Wallet.createRandom().address;
    }
    const contract = await factory.deploy(...args, { gasLimit, ...(await fees()) });
    const sent = contract.deploymentTransaction()!;
    console.log(`${name}: sent ${sent.hash} (gas limit ${gasLimit})`);
    const receipt = await sent.wait();
    const deployed = await contract.getAddress();
    if (record[name]?.address) {
      // The contract this one replaces stays on chain; keep where it was.
      record.superseded = [...(record.superseded ?? []), { name, ...record[name] }];
    }
    record[name] = {
      address: deployed,
      deployer: deployer.address,
      tx: sent.hash,
      block: receipt!.blockNumber,
      gasUsed: receipt!.gasUsed.toString(),
      codehash: keccak256(await codeOf(deployed)),
      ...(args.length ? { constructorArgs: args.map((a) => (typeof a === "bigint" ? a.toString() : a)) } : {}),
      ...extra,
      pending: true,
    };
    save();
    console.log(`${name}: ${deployed} (block ${receipt!.blockNumber}, gas ${receipt!.gasUsed})`);
    return deployed;
  }

  async function send(what: string, contract: Contract, method: string, args: unknown[]): Promise<string | undefined> {
    if (DRY_RUN) { console.log(`[dry run] ${what}`); return undefined; }
    const estimate = await contract[method].estimateGas(...args);
    const tx = await contract[method](...args, { gasLimit: (estimate * 120n) / 100n, ...(await fees()) });
    await tx.wait();
    console.log(`${what}: ${tx.hash}`);
    return tx.hash;
  }

  // ---------------------------------------------------------------- key checks
  const p521 = await deploy("P521KeyCheck", "P521.sol/P521KeyCheck.json", []);
  const mlkem = await deploy("MLKEM1024KeyCheck", "MLKEM1024.sol/MLKEM1024KeyCheck.json", []);

  if (!DRY_RUN) {
    // The contracts must agree with the seal crate on the chain they were deployed to.
    const vectors = JSON.parse(readFileSync(join(root, "../../apps/tee-verifier/crates/seal-crypto/tests/vectors/protocol.json"), "utf8"));
    const v = vectors.processors[0];
    const body = getBytes(v.package_body);
    const point = hexlify(body.slice(54, 187));
    const ek = hexlify(body.slice(187, 1755));
    const wrong = getBytes(v.released_x); wrong[wrong.length - 1] ^= 1;
    const p = new Contract(p521, ["function isKeyPair(bytes x, bytes point) pure returns (bool)"], provider);
    const m = new Contract(mlkem, ["function isKeyPair(bytes32 d, bytes ek) pure returns (bool)"], provider);
    const checks = [await p.isKeyPair(v.released_x, point), !(await p.isKeyPair(hexlify(wrong), point)),
      await m.isKeyPair(v.released_d, ek), !(await m.isKeyPair(v.released_z, ek))];
    if (!checks.every(Boolean)) throw new Error(`the deployed key checks disagree with the seal vectors: ${checks}`);
    console.log("key checks agree with the seal vectors on this chain");
  }

  // ---------------------------------------------------------------- processor registry + authority
  // The registry needs an authority at construction and the authority needs the registry: the
  // deployer stands in, and hands over below.
  const registry = await deploy("ProcessorRegistry", "ProcessorRegistry.sol/ProcessorRegistry.json",
    [deployer.address, rewardRecipient, deployer.address]);
  const authority = await deploy("SlashingAuthority", "SlashingAuthority.sol/SlashingAuthority.json",
    [chainedProof, openingVerifier, conditionRegistry, registry, p521, mlkem, responseWindow, earlyBond, forcedBond]);

  const registryContract = new Contract(registry, artifact("ProcessorRegistry.sol/ProcessorRegistry.json").abi, deployer);
  if (DRY_RUN || (await registryContract.slashingAuthority()) !== authority) {
    const tx = await send("ProcessorRegistry.setSlashingAuthority", registryContract, "setSlashingAuthority", [authority]);
    if (!DRY_RUN) { record.ProcessorRegistry.slashingAuthority = authority; record.ProcessorRegistry.setSlashingAuthorityTx = tx; save(); }
  }
  if (DRY_RUN || (await registryContract.committee()) !== committee) {
    const tx = await send("ProcessorRegistry.transferCommittee", registryContract, "transferCommittee", [committee]);
    if (!DRY_RUN) { record.ProcessorRegistry.committee = committee; record.ProcessorRegistry.committeeTransferTx = tx; save(); }
  }
  if (!DRY_RUN) {
    record.ProcessorRegistry.rewardRecipient = rewardRecipient;
    const [c, r, s] = await Promise.all([registryContract.committee(), registryContract.rewardRecipient(), registryContract.slashingAuthority()]);
    if (c !== committee || r !== rewardRecipient || s !== authority) throw new Error(`ProcessorRegistry roles are not as intended: ${c} ${r} ${s}`);
  }

  // ---------------------------------------------------------------- datastream registry
  await deploy("DatastreamRegistry", "DatastreamRegistry.sol/DatastreamRegistry.json", [committee, rewardRecipient, committee],
    { committee, rewardRecipient, slashingAuthority: committee });

  if (!DRY_RUN) {
    for (const name of ["P521KeyCheck", "MLKEM1024KeyCheck", "ProcessorRegistry", "SlashingAuthority", "DatastreamRegistry"]) delete record[name]?.pending;
    save();
    console.log(`recorded in deployments-${chainId}.json`);
  }
}

main().catch((e) => { console.error(e); process.exitCode = 1; });
