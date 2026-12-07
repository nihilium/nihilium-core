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
 *   await client.addAllKeys();    // idempotent — skips already-registered keys
 *   await client.stake.addStake(ZeroAddress, parseEther("1"));
 */

import {
  JsonRpcProvider,
  Wallet,
  ZeroAddress,
  Contract,
  ContractTransactionResponse,
} from "ethers";
import { keyId as computeKeyId, isValidKey, proveKeyPossession, REGISTRY_KEY_TYPE } from "./keys";
import { deriveKeypair } from "@nihilium/zkp-circuits";
import { StakeManager } from "./StakeManager";
import { processorRegistryAbi } from "./abis";
import type {
  ProcessorConfig,
  ProcessorMetadata,
  KeyRecord,
  KeyType,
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
    this.provider = new JsonRpcProvider(config.rpcEndpoint);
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
  // Key management
  // -------------------------------------------------------------------------

  /**
   * Add a single Bandersnatch key to the registry, with a proof of possession of its secret scalar.
   * Idempotent — skips silently if the derived public key already has a registered owner on-chain.
   *
   * The key pair is derived from the key secret exactly as the processor derives it
   * (`deriveKeypair(secret, "he" | "signing")`, HKDF per purpose), so the registered key is the one the
   * processor uses. Only the public key and the proof go on-chain.
   *
   * @param keySecret  0x-prefixed hex key secret (at least 16 bytes)
   * @param keyType    "HE" or "Signing"
   */
  async addKey(keySecret: string, keyType: KeyType): Promise<void> {
    this._requireRegistered();

    const { privKey, pubKey: [keyX, keyY] } = deriveKeypair(keySecret, keyType === "HE" ? "he" : "signing");
    if (!isValidKey(keyX, keyY)) {
      throw new Error(`ProcessorClient: derived public key is not a valid subgroup point (${keyType})`);
    }

    // Idempotency check: if owner != ZeroAddress the key is already registered.
    const id = computeKeyId(keyX, keyY);
    const existing = await this.contract.keys(id) as [bigint, bigint, bigint, string, bigint];
    if (existing[3] !== ZeroAddress) return; // already registered

    const p = proveKeyPossession(privKey, {
      chainId:  this._chainId,
      registry: this.config.contractAddress,
      sender:   this._address,
      keyType:  REGISTRY_KEY_TYPE[keyType],
    });

    const tx: ContractTransactionResponse = await this.contract.addKey(
      keyX, keyY, p.keyType, p.R[0], p.R[1], p.s, p.quarter[0], p.quarter[1]
    ) as ContractTransactionResponse;
    await tx.wait();
  }

  /**
   * Add all HE and Signing keys from the config.
   * Idempotent — already-registered keys are skipped.
   */
  async addAllKeys(): Promise<void> {
    this._requireRegistered();
    for (const k of this.config.hePrivateKeys)      await this.addKey(k, "HE");
    for (const k of this.config.signingPrivateKeys)  await this.addKey(k, "Signing");
  }

  /**
   * Deactivate a key by its on-chain keyId (`keccak256(keyX ++ keyY)`).
   * Idempotent — no-op if the key is already inactive.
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

  /** Full on-chain state for this processor including all keys. */
  async getOnChainInfo(): Promise<ProcessorOnChainInfo> {
    this._requireInit();

    type InfoTuple = [bigint, bigint, bigint, boolean, [string, string, string, string]];
    const info = await this.contract.getProcessorInfo(this._address) as InfoTuple;
    const [gracePeriodSeconds, pendingGrace, pendingGraceAt, active, meta] = info;

    const keyIds = await this.contract.getProcessorKeys(this._address) as string[];
    const keys: KeyRecord[] = await Promise.all(keyIds.map(async (id) => {
      const k = await this.contract.keys(id) as [bigint, bigint, bigint, string, bigint];
      return {
        keyId:         id,
        keyX:          k[0],
        keyY:          k[1],
        keyType:       (k[2] === 0n ? "HE" : "Signing") as KeyType,
        owner:         k[3],
        isActive:      k[4] === 0n,
        deactivatedAt: k[4],
      };
    }));

    return {
      address:                       this._address,
      isActive:                      active,
      gracePeriodSeconds,
      pendingGracePeriodSeconds:      pendingGrace,
      pendingGracePeriodRequestedAt: pendingGraceAt,
      metadata: { name: meta[0], description: meta[1], url: meta[2], tor: meta[3] },
      keys,
    };
  }

  /** Only the currently-active (non-deactivated) keys. */
  async getActiveKeys(): Promise<KeyRecord[]> {
    return (await this.getOnChainInfo()).keys.filter((k) => k.isActive);
  }

  /**
   * Derive the public key coordinates for a given private key without touching
   * the network — useful for pre-computing key IDs or sanity checks.
   *
   * @param keySecret  0x-prefixed hex key secret
   * @param keyType    "HE" or "Signing" — selects the derivation purpose
   */
  async derivePublicKey(
    keySecret: string,
    keyType: KeyType
  ): Promise<{ x: bigint; y: bigint; keyId: string }> {
    const [x, y] = deriveKeypair(keySecret, keyType === "HE" ? "he" : "signing").pubKey;
    return { x, y, keyId: computeKeyId(x, y) };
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
