/**
 * @nihilium-pq/registry — TypeScript client library
 *
 * Usage (ProcessorClient):
 *
 *   import { ProcessorClient } from "@nihilium-pq/registry";
 *   import { ZeroAddress, parseEther } from "ethers";
 *
 *   const client = new ProcessorClient({
 *     ethPrivateKey:      "0xdeadbeef...",   // the staked identity
 *     hybridVerifyingKey: "0x04...",         // from the processor's /identity
 *     rpcEndpoint:        "https://rpc.example.com",
 *     contractAddress:    "0x1234...",
 *     metadata: { name: "My Processor", description: "", url: "https://...", tor: "" },
 *     gracePeriodSeconds:  86400,
 *   });
 *
 *   await client.init();
 *   await client.register();
 *   await client.setHybridKey();
 *   await client.stake.addStake(ZeroAddress, parseEther("1"));
 *
 * Usage (DatastreamClient):
 *
 *   import { DatastreamClient } from "@nihilium-pq/registry";
 *
 *   const ds = new DatastreamClient({
 *     ethPrivateKey:      "0x...",
 *     rpcEndpoint:        "https://rpc.example.com",
 *     contractAddress:    "0x<DatastreamRegistryAddress>",
 *     datastreamContract: "0x<IDataStreamContractAddress>",
 *     metadata: { name: "My Stream", description: "", url: "https://...", tor: "" },
 *     gracePeriodSeconds:  43200,
 *   });
 *
 *   await ds.init();
 *   await ds.register();
 *
 * Usage (ConditionVerifierClient, read-only):
 *
 *   import { ConditionVerifierClient, registryContracts } from "@nihilium-pq/registry";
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

export { SlashingClient, encodeReplayAction } from "./SlashingClient";
export type {
  SlashingClientConfig, PackageEvidence, WrongReleaseEvidence, PathAction, PathReplay, SlashingCase, CaseKind, CaseStatus,
} from "./SlashingClient";

// Contract ABIs (from Forge build artifacts)
export { processorRegistryAbi, datastreamRegistryAbi, conditionVerifierRegistryAbi, slashingAuthorityAbi } from "./abis";

// The id under which the registry stores a processor's hybrid verifying key.
export { hybridKeyId, HYBRID_KEY_LENGTH } from "./keys";
export { registryContracts } from "./registry_contracts";
export type { RegistryContracts } from "./registry_contracts";
export type {
  ProcessorConfig,
  ProcessorMetadata,
  ProcessorOnChainInfo,
  KeyRecord,
  ProcessorClass,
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
  DatastreamOnChainInfo,
} from "./DatastreamClient";
