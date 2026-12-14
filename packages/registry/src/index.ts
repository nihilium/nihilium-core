/**
 * @nihilium/registry — TypeScript client library
 *
 * Usage (ProcessorClient):
 *
 *   import { ProcessorClient } from "@nihilium/registry";
 *   import { ZeroAddress, parseEther } from "ethers";
 *
 *   const client = new ProcessorClient({
 *     ethPrivateKey:      "0xdeadbeef...",
 *     hePrivateKeys:      ["0xabc..."],
 *     signingPrivateKeys: ["0xdef..."],
 *     rpcEndpoint:        "https://rpc.example.com",
 *     contractAddress:    "0x1234...",
 *     metadata: { name: "My Processor", description: "", url: "https://...", tor: "" },
 *     gracePeriodSeconds:  86400,
 *   });
 *
 *   await client.init();
 *   await client.register();
 *   await client.addAllKeys();
 *   await client.stake.addStake(ZeroAddress, parseEther("1"));
 *
 * Usage (DatastreamClient):
 *
 *   import { DatastreamClient } from "@nihilium/registry";
 *
 *   const ds = new DatastreamClient({
 *     ethPrivateKey:      "0x...",
 *     signingPrivateKeys: ["0x..."],
 *     rpcEndpoint:        "https://rpc.example.com",
 *     contractAddress:    "0x<DatastreamRegistryAddress>",
 *     datastreamContract: "0x<IDataStreamContractAddress>",
 *     metadata: { name: "My Stream", description: "", url: "https://...", tor: "" },
 *     gracePeriodSeconds:  43200,
 *   });
 *
 *   await ds.init();
 *   await ds.register();
 *   await ds.addAllKeys();
 *
 * Usage (ConditionVerifierClient, read-only):
 *
 *   import { ConditionVerifierClient, registryContracts } from "@nihilium/registry";
 *
 *   const reg = new ConditionVerifierClient({
 *     rpcEndpoint:     "https://rpc.example.com",
 *     contractAddress: registryContracts[11155111].conditionVerifierRegistry,
 *   });
 *   const conditions = await reg.getActiveEntries("condition");   // each says "pure" or "view"
 */

export { ProcessorClient } from "./ProcessorClient";
export { DatastreamClient } from "./DatastreamClient";
export { StakeManager }     from "./StakeManager";
export { ConditionVerifierClient } from "./ConditionVerifierClient";

// Contract ABIs (from Forge build artifacts)
export { processorRegistryAbi, datastreamRegistryAbi, conditionVerifierRegistryAbi } from "./abis";

// Key helpers: on-chain key id and the Bandersnatch proof of possession that addKey checks.
// Key derivation lives in @nihilium/zkp-circuits (deriveKeypair(secret, "he" | "signing")).
export {
  keyId,
  isValidKey,
  proveKeyPossession,
  FIELD_MODULUS,
  SUBGROUP_ORDER,
  REGISTRY_KEY_TYPE,
} from "./keys";
export type { KeyPossessionProof } from "./keys";
export { registryContracts } from "./registry_contracts";
export type { RegistryContracts } from "./registry_contracts";
export type {
  ProcessorConfig,
  ProcessorMetadata,
  ProcessorOnChainInfo,
  KeyRecord,
  KeyType,
  PendingRemoval,
  StakeManagerConfig,
} from "./types";

export type {
  ConditionRole,
  ConditionKind,
  ConditionEntry,
  ConditionRegistrationInput,
  ConditionRegistrySnapshot,
  ConditionVerifierClientConfig,
  RegistrationWindow,
} from "./ConditionVerifierClient";

export type {
  DatastreamConfig,
  DatastreamMetadata,
  DatastreamKeyRecord,
  DatastreamOnChainInfo,
} from "./DatastreamClient";
