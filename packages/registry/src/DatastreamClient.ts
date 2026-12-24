/**
 * DatastreamClient
 *
 * High-level TypeScript wrapper for DatastreamRegistry.sol, targeting operators
 * who run Nihilium datastream nodes.
 *
 * Datastream operators register an IDataStream contract address alongside
 * their metadata. An operator is its Ethereum address; there is no separate key.
 *
 * Lifecycle
 * ─────────
 *   const client = new DatastreamClient(config);
 *   await client.init();
 *   await client.register();           // idempotent
 *   await client.stake.addStake(ZeroAddress, parseEther("1"));
 */

import {
  JsonRpcProvider,
  Wallet,
  ZeroAddress,
  Contract,
  ContractTransactionResponse,
  getAddress,
  isAddress,
} from "ethers";
import { rpcProvider } from "./provider";
import { StakeManager } from "./StakeManager";
import { datastreamRegistryAbi } from "./abis";
import type { ProcessorMetadata, PendingRemoval, StakeManagerConfig } from "./types";
import { waitForState } from "./wait";

// ---------------------------------------------------------------------------
// Datastream-specific types
// ---------------------------------------------------------------------------

export interface DatastreamMetadata {
  name:        string;
  description: string;
  url:         string;
  tor:         string;
}

export interface DatastreamConfig {
  /** 0x-prefixed 32-byte Ethereum private key (signs transactions). */
  ethPrivateKey: string;

  /** JSON-RPC endpoint. */
  rpcEndpoint: string;

  /** Deployed DatastreamRegistry contract address. */
  contractAddress: string;

  /** Address of the deployed IDataStream contract to register. */
  datastreamContract: string;

  metadata: DatastreamMetadata;

  /**
   * Minimum blocks between signalling stake removal and finalising it.
   * Used only during the initial `register()` call.
   */
  gracePeriodSeconds: number;
}

export interface DatastreamOnChainInfo {
  address:                       string;
  isActive:                      boolean;
  contractAddress:               string;
  gracePeriodSeconds:             bigint;
  pendingGracePeriodSeconds:      bigint;
  pendingGracePeriodRequestedAt: bigint;
  metadata:                      DatastreamMetadata;
}

// ---------------------------------------------------------------------------
// DatastreamClient
// ---------------------------------------------------------------------------

export class DatastreamClient {
  private readonly config: DatastreamConfig;
  private readonly provider: JsonRpcProvider;
  private readonly signer: Wallet;
  private readonly contract: Contract;

  /** Stake and unstake operations for this datastream operator account. */
  readonly stake: StakeManager;

  private _registered  = false;
  private _address     = "";
  private _chainId     = 0n;
  private _initialised = false;

  constructor(config: DatastreamConfig) {
    this.config   = { ...config };
    this.provider = rpcProvider(config.rpcEndpoint);
    this.signer   = new Wallet(config.ethPrivateKey, this.provider);
    this.contract = new Contract(config.contractAddress, datastreamRegistryAbi, this.signer);
    this.stake    = new StakeManager(
      {
        ethPrivateKey:   config.ethPrivateKey,
        rpcEndpoint:     config.rpcEndpoint,
        contractAddress: config.contractAddress,
      } satisfies StakeManagerConfig,
      datastreamRegistryAbi
    );
  }

  // -------------------------------------------------------------------------
  // Initialisation
  // -------------------------------------------------------------------------

  /**
   * Fetch the current on-chain registration state.
   * Must be called before any write or view method.
   */
  async init(): Promise<void> {
    this._address     = await this.signer.getAddress();
    this._chainId     = (await this.provider.getNetwork()).chainId;
    this._registered  = await this.contract.isActiveOperator(this._address) as boolean;
    this._initialised = true;
  }

  // -------------------------------------------------------------------------
  // Registration (idempotent)
  // -------------------------------------------------------------------------

  /**
   * Register this datastream operator on-chain.
   * Idempotent — performs a live `isActiveOperator` check and returns without a
   * transaction if already registered.
   */
  async register(): Promise<void> {
    this._requireInit();
    const { gracePeriodSeconds, metadata, datastreamContract } = this.config;
    if (!isAddress(datastreamContract) || datastreamContract === ZeroAddress) {
      throw new Error("DatastreamClient: datastreamContract (the IDataStream address to register) is not set");
    }
    if (await this.contract.isActiveOperator(this._address) as boolean) {
      // Idempotent only for the same contract: an operator holds exactly one, and the
      // registry has no way to change it, so a different configured contract is an error
      // rather than something to silently ignore.
      const [registered] = await this.contract.getDatastreamInfo(this._address) as [string];
      if (getAddress(registered) !== getAddress(datastreamContract)) {
        throw new Error(
          `DatastreamClient: operator ${this._address} is already registered with datastream contract ` +
          `${registered}, not the configured ${datastreamContract}. An operator holds one contract; ` +
          `register a different contract from a different operator account.`
        );
      }
      this._registered = true;
      return;
    }
    if (await this.contract.contractRegistered(datastreamContract) as boolean) {
      throw new Error(
        `DatastreamClient: datastream contract ${datastreamContract} is already registered by another operator`
      );
    }
    if ((await this.provider.getCode(datastreamContract)) === "0x") {
      throw new Error(`DatastreamClient: no contract code at ${datastreamContract}`);
    }
    const tx: ContractTransactionResponse = await this.contract.register(
      datastreamContract,
      BigInt(gracePeriodSeconds),
      metadata.name,
      metadata.description,
      metadata.url,
      metadata.tor
    ) as ContractTransactionResponse;
    await tx.wait();
    await waitForState(async () => await this.contract.isActiveOperator(this._address) as boolean, "DatastreamClient.register");
    this._registered = true;
  }

  // -------------------------------------------------------------------------
  // Metadata
  // -------------------------------------------------------------------------

  async updateMetadata(metadata: DatastreamMetadata): Promise<void> {
    this._requireRegistered();
    const tx = await this.contract.updateMetadata(
      metadata.name, metadata.description, metadata.url, metadata.tor
    ) as ContractTransactionResponse;
    await tx.wait();
  }

  // -------------------------------------------------------------------------
  // Grace period management
  // -------------------------------------------------------------------------

  async setGracePeriod(blocks: number): Promise<void> {
    this._requireRegistered();
    const tx = await this.contract.setGracePeriod(BigInt(blocks)) as ContractTransactionResponse;
    await tx.wait();
  }

  async applyPendingGracePeriod(): Promise<void> {
    this._requireRegistered();
    const tx = await this.contract.applyPendingGracePeriod() as ContractTransactionResponse;
    await tx.wait();
  }

  // -------------------------------------------------------------------------
  // Views
  // -------------------------------------------------------------------------

  get registered(): boolean { return this._registered; }
  get address(): string     { return this._address; }

  /** Full on-chain state for this datastream operator. */
  async getOnChainInfo(): Promise<DatastreamOnChainInfo> {
    this._requireInit();

    type InfoTuple = [string, bigint, bigint, bigint, boolean, [string, string, string, string]];
    const info = await this.contract.getDatastreamInfo(this._address) as InfoTuple;
    const [contractAddress, gracePeriodSeconds, pendingGrace, pendingGraceAt, active, meta] = info;

    return {
      address:                       this._address,
      isActive:                      active,
      contractAddress,
      gracePeriodSeconds,
      pendingGracePeriodSeconds:      pendingGrace,
      pendingGracePeriodRequestedAt: pendingGraceAt,
      metadata: { name: meta[0], description: meta[1], url: meta[2], tor: meta[3] },
    };
  }

  // -------------------------------------------------------------------------
  // Guards
  // -------------------------------------------------------------------------

  private _requireInit(): void {
    if (!this._initialised) {
      throw new Error("DatastreamClient: call init() before using this method");
    }
  }

  private _requireRegistered(): void {
    this._requireInit();
    if (!this._registered) {
      throw new Error("DatastreamClient: not registered — call register() first");
    }
  }
}
