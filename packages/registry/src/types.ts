/**
 * Shared TypeScript types for the Nihilium registry client library.
 */

// ---------------------------------------------------------------------------
// Processor / Datastream metadata
// ---------------------------------------------------------------------------

export interface ProcessorMetadata {
  name: string;
  description: string;
  /** Clearnet API endpoint (e.g. https://processor.example.com) */
  url: string;
  /** .onion address (empty string if not available) */
  tor: string;
}

// ---------------------------------------------------------------------------
// Registration config
// ---------------------------------------------------------------------------

export interface ProcessorConfig {
  /** 0x-prefixed 32-byte Ethereum private key (used for signing transactions). */
  ethPrivateKey: string;

  /**
   * The hybrid verifying key of the processor's key service (0x-prefixed hex, 2725 bytes), as the
   * processor reports it at `/identity`. Optional: a record can be registered before the key
   * service exists. `setHybridKey()` registers it.
   */
  hybridVerifyingKey?: string;

  /** Where the operator says the hybrid key is held. The registry records it; it does not verify it. */
  processorClass?: ProcessorClass;

  /** Tag of the enclave platform for class "tee" (e.g. "tdx"); at most 31 ASCII characters. */
  platform?: string;

  /** JSON-RPC endpoint (e.g. wss://mainnet.infura.io/ws/v3/… or http://127.0.0.1:8545) */
  rpcEndpoint: string;

  /** Deployed ProcessorRegistry contract address. */
  contractAddress: string;

  /** Human-readable metadata for the processor record. */
  metadata: ProcessorMetadata;

  /**
   * Minimum seconds that must elapse between signalling stake removal and
   * finalising it.  Only used during the initial `register()` call;
   * ignored if the processor is already registered.
   */
  gracePeriodSeconds: number;
}

// ---------------------------------------------------------------------------
// Stake
// ---------------------------------------------------------------------------

export interface StakeManagerConfig {
  /** 0x-prefixed 32-byte Ethereum private key. */
  ethPrivateKey: string;

  /** JSON-RPC endpoint. */
  rpcEndpoint: string;

  /** Deployed ProcessorRegistry (or DatastreamRegistry) contract address. */
  contractAddress: string;
}

export interface PendingRemoval {
  /** Token address; use `ethers.ZeroAddress` (all-zeros) for ETH. */
  token: string;
  /** Amount pending withdrawal (in token's smallest unit). */
  amount: bigint;
  /** Unix timestamp when the removal was signalled. */
  signaledAt: bigint;
  /** Unix timestamp after which `finalizeStakeRemoval` will succeed. */
  withdrawableAt: bigint;
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/** "guardian": the operator holds the hybrid key. "tee": the operator states it lives in an enclave. */
export type ProcessorClass = "guardian" | "tee";

export interface KeyRecord {
  /** keccak256 of the encoded hybrid verifying key: the on-chain key identifier. */
  keyId: string;
  /** Ethereum address of the owning processor. Kept after the key is retired. */
  owner: string;
  processorClass: ProcessorClass;
  /** Platform tag for class "tee"; empty for "guardian". */
  platform: string;
  /** Block timestamp at which the key was registered. */
  addedAt: bigint;
  /** true iff deactivatedAt == 0 on-chain. */
  isActive: boolean;
  /** Block timestamp at which the key was retired, or 0n if still active. */
  deactivatedAt: bigint;
}

// ---------------------------------------------------------------------------
// On-chain processor info snapshot
// ---------------------------------------------------------------------------

export interface ProcessorOnChainInfo {
  address: string;
  isActive: boolean;
  gracePeriodSeconds: bigint;
  pendingGracePeriodSeconds: bigint;
  pendingGracePeriodRequestedAt: bigint;
  /** Block timestamp of the first slash, or 0n. */
  slashedAt: bigint;
  /** The stake cannot be withdrawn before this time (a case against the processor is open). */
  stakeLockedUntil: bigint;
  metadata: ProcessorMetadata;
  /** Every hybrid key this processor has registered, oldest first. */
  keys: KeyRecord[];
  /** The id of the current hybrid key, or null. */
  activeKeyId: string | null;
}
