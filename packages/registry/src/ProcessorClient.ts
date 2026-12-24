/**
 * ProcessorClient
 *
 * High-level TypeScript wrapper for ProcessorRegistry.sol.
 *
 * Lifecycle
 * ─────────
 *   const client = new ProcessorClient(config);
 *   await client.init();          // syncs on-chain registration state
 *   await client.register();      // idempotent — skips if already registered
 *   await client.setHybridKey();  // idempotent: skips if the configured key is already current
 *   await client.stake.addStake(ZeroAddress, parseEther("1"));
 */

import {
  JsonRpcProvider,
  Wallet,
  ZeroAddress,
  Contract,
  ContractTransactionResponse,
} from "ethers";
import { rpcProvider } from "./provider";
import { ZeroHash, decodeBytes32String, encodeBytes32String } from "ethers";
import { hybridKeyId } from "./keys";
import { StakeManager } from "./StakeManager";
import { processorRegistryAbi } from "./abis";
import type {
  ProcessorConfig,
  ProcessorMetadata,
  KeyRecord,
  ProcessorClass,
  ProcessorOnChainInfo,
} from "./types";
import { waitForState } from "./wait";

export class ProcessorClient {
  private readonly config: ProcessorConfig;
  private readonly provider: JsonRpcProvider;
  private readonly signer: Wallet;
  private readonly contract: Contract;

  /** Stake and unstake operations for this processor account. */
  readonly stake: StakeManager;

  private _registered = false;
  private _address    = "";
  private _chainId    = 0n;
  private _initialised = false;

  constructor(config: ProcessorConfig) {
    this.config   = { ...config };
    this.provider = rpcProvider(config.rpcEndpoint);
    this.signer   = new Wallet(config.ethPrivateKey, this.provider);
    this.contract = new Contract(config.contractAddress, processorRegistryAbi, this.signer);
    this.stake    = new StakeManager(
      {
        ethPrivateKey:   config.ethPrivateKey,
        rpcEndpoint:     config.rpcEndpoint,
        contractAddress: config.contractAddress,
      },
      processorRegistryAbi
    );
  }

  // -------------------------------------------------------------------------
  // Initialisation
  // -------------------------------------------------------------------------

  /**
   * Read the current on-chain registration state.
   * Must be called before `register()` or any key/metadata method.
   * Safe to call multiple times to refresh.
   */
  async init(): Promise<void> {
    this._address    = await this.signer.getAddress();
    this._chainId    = (await this.provider.getNetwork()).chainId;
    this._registered = await this.contract.isActive(this._address) as boolean;
    this._initialised = true;
  }

  // -------------------------------------------------------------------------
  // Registration (idempotent)
  // -------------------------------------------------------------------------

  /**
   * Register this processor on-chain.
   * Idempotent — performs a live `isActive` check and returns immediately if
   * already registered without submitting a transaction.
   */
  async register(): Promise<void> {
    this._requireInit();
    if (await this.contract.isActive(this._address) as boolean) {
      this._registered = true;
      return;
    }
    const { gracePeriodSeconds, metadata } = this.config;
    const tx: ContractTransactionResponse = await this.contract.register(
      BigInt(gracePeriodSeconds),
      metadata.name,
      metadata.description,
      metadata.url,
      metadata.tor
    ) as ContractTransactionResponse;
    await tx.wait();
    await waitForState(async () => await this.contract.isActive(this._address) as boolean, "ProcessorClient.register");
    this._registered = true;
  }

  // -------------------------------------------------------------------------
  // Hybrid key
  // -------------------------------------------------------------------------

  /**
   * Register the hybrid verifying key of this processor's key service and make it the current
   * key. A previous key is retired on-chain, not removed: packages signed under it stay
   * attributable to this processor.
   *
   * Defaults to the key, class and platform of the config. Idempotent: returns without a
   * transaction if that key is already the current one.
   *
   * @returns the key id (keccak256 of the encoded key)
   */
  async setHybridKey(
    hybridVerifyingKey: string | undefined = this.config.hybridVerifyingKey,
    processorClass: ProcessorClass = this.config.processorClass ?? "guardian",
    platform: string = this.config.platform ?? "",
  ): Promise<string> {
    this._requireRegistered();
    if (!hybridVerifyingKey) {
      throw new Error("ProcessorClient.setHybridKey: no hybrid verifying key given or configured");
    }
    if (processorClass === "guardian" && platform !== "") {
      throw new Error("ProcessorClient.setHybridKey: a platform is only stated for class \"tee\"");
    }
    const id = hybridKeyId(hybridVerifyingKey);
    if ((await this.contract.activeKey(this._address) as string) === id) return id;

    const tx: ContractTransactionResponse = await this.contract.setHybridKey(
      hybridVerifyingKey,
      processorClass === "tee" ? 1 : 0,
      platform === "" ? ZeroHash : encodeBytes32String(platform),
    ) as ContractTransactionResponse;
    await tx.wait();
    await waitForState(async () => (await this.contract.activeKey(this._address) as string) === id, "ProcessorClient.setHybridKey");
    return id;
  }

  /**
   * Retire a hybrid key without replacing it.
   * Idempotent: silently returns if the key is already inactive.
   */
  async deactivateKey(id: string): Promise<void> {
    this._requireRegistered();
    if (!await this.contract.isKeyActive(id) as boolean) return;
    const tx = await this.contract.deactivateKey(id) as ContractTransactionResponse;
    await tx.wait();
  }

  // -------------------------------------------------------------------------
  // Metadata
  // -------------------------------------------------------------------------

  async updateMetadata(metadata: ProcessorMetadata): Promise<void> {
    this._requireRegistered();
    const tx = await this.contract.updateMetadata(
      metadata.name, metadata.description, metadata.url, metadata.tor
    ) as ContractTransactionResponse;
    await tx.wait();
  }

  // -------------------------------------------------------------------------
  // Grace period management
  // -------------------------------------------------------------------------

  /**
   * Queue a grace period change.  The change does not take effect until
   * `applyPendingGracePeriod()` is called after the current grace period
   * elapses from the request timestamp.
   */
  async setGracePeriod(seconds: number): Promise<void> {
    this._requireRegistered();
    const tx = await this.contract.setGracePeriod(BigInt(seconds)) as ContractTransactionResponse;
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

  /** Cached registration flag (true after a successful `register()` or `init()`). */
  get registered(): boolean { return this._registered; }

  /** Ethereum address derived from `ethPrivateKey`. */
  get address(): string { return this._address; }

  /** Full on-chain state for this processor including every hybrid key it has registered. */
  async getOnChainInfo(): Promise<ProcessorOnChainInfo> {
    this._requireInit();

    type InfoTuple = [bigint, bigint, bigint, boolean, bigint, [string, string, string, string]];
    const info = await this.contract.getProcessorInfo(this._address) as InfoTuple;
    const [gracePeriodSeconds, pendingGrace, pendingGraceAt, active, slashedAt, meta] = info;

    const keyIds = await this.contract.getProcessorKeys(this._address) as string[];
    const keys: KeyRecord[] = await Promise.all(keyIds.map(async (id) => {
      const k = await this.contract.keys(id) as [string, bigint, string, bigint, bigint];
      return {
        keyId:          id,
        owner:          k[0],
        processorClass: (k[1] === 1n ? "tee" : "guardian") as ProcessorClass,
        platform:       k[2] === ZeroHash ? "" : decodeBytes32String(k[2]),
        addedAt:        k[3],
        isActive:       k[4] === 0n,
        deactivatedAt:  k[4],
      };
    }));
    const activeKey = await this.contract.activeKey(this._address) as string;

    return {
      address:                       this._address,
      isActive:                      active,
      gracePeriodSeconds,
      pendingGracePeriodSeconds:      pendingGrace,
      pendingGracePeriodRequestedAt: pendingGraceAt,
      slashedAt,
      stakeLockedUntil: await this.contract.stakeLockedUntil(this._address) as bigint,
      metadata: { name: meta[0], description: meta[1], url: meta[2], tor: meta[3] },
      keys,
      activeKeyId: activeKey === ZeroHash ? null : activeKey,
    };
  }

  /** The current hybrid key, if there is one. */
  async getActiveKey(): Promise<KeyRecord | null> {
    return (await this.getOnChainInfo()).keys.find((k) => k.isActive) ?? null;
  }

  // -------------------------------------------------------------------------
  // Guards
  // -------------------------------------------------------------------------

  private _requireInit(): void {
    if (!this._initialised) {
      throw new Error("ProcessorClient: call init() before using this method");
    }
  }

  private _requireRegistered(): void {
    this._requireInit();
    if (!this._registered) {
      throw new Error("ProcessorClient: not registered — call register() first");
    }
  }
}
