/**
 * DatastreamClient
 *
 * High-level TypeScript wrapper for DatastreamRegistry.sol, targeting operators
 * who run Nihilium datastream nodes.
 *
 * Datastream operators register an IDataStream contract address alongside
 * their metadata.  They hold only Signing keys (no HE keys).
 *
 * Lifecycle
 * ─────────
 *   const client = new DatastreamClient(config);
 *   await client.init();
 *   await client.register();           // idempotent
 *   await client.addAllKeys();         // idempotent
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
import { keyId as computeKeyId, isValidKey, proveKeyPossession, REGISTRY_KEY_TYPE } from "./keys";
import { deriveKeypair, deriveSigningPublicKey } from "@nihilium/zkp-circuits";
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

  /**
   * Zero or more signing key secrets (Schnorr over Bandersnatch). Each is 0x-prefixed hex
   * (at least 16 bytes); the key pair is deriveKeypair(secret, "signing").
   */
  signingPrivateKeys: string[];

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

export interface DatastreamKeyRecord {
  keyId:         string;
  keyX:          bigint;
  keyY:          bigint;
  owner:         string;
  isActive:      boolean;
  deactivatedAt: bigint;
}

export interface DatastreamOnChainInfo {
  address:                       string;
  isActive:                      boolean;
  contractAddress:               string;
  gracePeriodSeconds:             bigint;
  pendingGracePeriodSeconds:      bigint;
  pendingGracePeriodRequestedAt: bigint;
  metadata:                      DatastreamMetadata;
  keys:                          DatastreamKeyRecord[];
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
    this.provider = new JsonRpcProvider(config.rpcEndpoint);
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
  // Key management
  // -------------------------------------------------------------------------

  /**
   * Add a single Bandersnatch signing key, with a proof of possession of its secret scalar.
   * Idempotent — no-op if the key already has a registered owner on-chain.
   *
   * The key pair is `deriveKeypair(secret, "signing")`, the same derivation the datastream server uses.
   *
   * @param keySecret  0x-prefixed hex key secret (at least 16 bytes)
   */
  async addKey(keySecret: string): Promise<void> {
    this._requireRegistered();

    const { privKey, pubKey: [keyX, keyY] } = deriveKeypair(keySecret, "signing");
    if (!isValidKey(keyX, keyY)) {
      throw new Error("DatastreamClient: derived public key is not a valid subgroup point");
    }

    const id = computeKeyId(keyX, keyY);
    const existing = await this.contract.keys(id) as [bigint, bigint, string, bigint];
    if (existing[2] !== ZeroAddress) return; // already registered (owner != 0)

    const p = proveKeyPossession(privKey, {
      chainId:  this._chainId,
      registry: this.config.contractAddress,
      sender:   this._address,
      keyType:  REGISTRY_KEY_TYPE.Signing,
    });

    const tx: ContractTransactionResponse = await this.contract.addKey(
      keyX, keyY, p.R[0], p.R[1], p.s, p.quarter[0], p.quarter[1]
    ) as ContractTransactionResponse;
    await tx.wait();
  }

  /** Add all signing keys from the config.  Idempotent — skips already-registered keys. */
  async addAllKeys(): Promise<void> {
    this._requireRegistered();
    for (const k of this.config.signingPrivateKeys) await this.addKey(k);
  }

  /**
   * Deactivate a key by its keyId.  Idempotent — no-op if already inactive.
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

  /** Full on-chain state for this datastream operator including all keys. */
  async getOnChainInfo(): Promise<DatastreamOnChainInfo> {
    this._requireInit();

    type InfoTuple = [string, bigint, bigint, bigint, boolean, [string, string, string, string]];
    const info = await this.contract.getDatastreamInfo(this._address) as InfoTuple;
    const [contractAddress, gracePeriodSeconds, pendingGrace, pendingGraceAt, active, meta] = info;

    const keyIds = await this.contract.getOperatorKeys(this._address) as string[];
    const keys: DatastreamKeyRecord[] = await Promise.all(keyIds.map(async (id) => {
      const k = await this.contract.keys(id) as [bigint, bigint, string, bigint];
      return {
        keyId:         id,
        keyX:          k[0],
        keyY:          k[1],
        owner:         k[2],
        isActive:      k[3] === 0n,
        deactivatedAt: k[3],
      };
    }));

    return {
      address:                       this._address,
      isActive:                      active,
      contractAddress,
      gracePeriodSeconds,
      pendingGracePeriodSeconds:      pendingGrace,
      pendingGracePeriodRequestedAt: pendingGraceAt,
      metadata: { name: meta[0], description: meta[1], url: meta[2], tor: meta[3] },
      keys,
    };
  }

  async getActiveKeys(): Promise<DatastreamKeyRecord[]> {
    return (await this.getOnChainInfo()).keys.filter((k) => k.isActive);
  }

  /**
   * Derive the signing public key coordinates without touching the network.
   */
  async derivePublicKey(
    hexPrivateKey: string
  ): Promise<{ x: bigint; y: bigint; keyId: string }> {
    const [x, y] = deriveSigningPublicKey(hexPrivateKey);
    return { x, y, keyId: computeKeyId(x, y) };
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
