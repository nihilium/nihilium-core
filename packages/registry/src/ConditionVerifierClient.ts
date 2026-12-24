/**
 * ConditionVerifierClient
 *
 * TypeScript wrapper for ConditionVerifierRegistry.sol: the committee-run list of the contracts a
 * processor needs to evaluate unseal conditions.
 *
 * Every entry says explicitly how a processor has to treat it:
 *
 *   role  "condition"   usable as the IVerifier of an unseal-condition chain step
 *         "dependency"  not a condition, but a condition runs its code or reads its storage
 *   kind  "pure"        reads no storage: load the code once
 *         "view"        reads the storage of `stateDeps`: keep that storage in sync
 *                       (ZKPassportProof reads its learned verifier table, ZKEmailProof the
 *                       DKIM registry)
 *
 * Reading needs only an RPC endpoint; register / deregister / setAlias need the committee key.
 * To fill a registry from our deployment files, use packages/core/scripts/condition_registry.ts.
 *
 *   const reg = new ConditionVerifierClient({ rpcEndpoint, contractAddress });
 *   const conditions = await reg.getActiveEntries("condition");
 *   const toSync     = conditions.filter((e) => e.kind === "view").flatMap((e) => e.stateDeps);
 */

import {
  AbstractProvider,
  Contract,
  ContractTransactionResponse,
  JsonRpcProvider,
  Wallet,
  getAddress,
} from "ethers";
import { rpcProvider } from "./provider";
import { conditionVerifierRegistryAbi } from "./abis";
import { waitForState } from "./wait";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type ConditionRole = "condition" | "dependency";
export type ConditionKind = "pure" | "view";

/** Order matches the Solidity enums ConditionRole / ConditionKind. */
const ROLES: readonly ConditionRole[] = ["condition", "dependency"];
const KINDS: readonly ConditionKind[] = ["pure", "view"];

export interface ConditionEntry {
  address:     string;
  active:      boolean;
  role:        ConditionRole;
  kind:        ConditionKind;
  /** extcodehash captured at (the latest) registration. */
  codeHash:    string;
  /** VIEW only: the contracts whose storage this one reads. May include itself. */
  stateDeps:   string[];
  name:        string;
  description: string;
}

export interface RegistrationWindow {
  fromBlock: bigint;
  /** 0n while the window is still open. */
  toBlock:   bigint;
}

export interface ConditionRegistrationInput {
  address:      string;
  role:         ConditionRole;
  kind:         ConditionKind;
  stateDeps?:   string[];
  name:         string;
  description?: string;
}

export interface ConditionVerifierClientConfig {
  /** Deployed ConditionVerifierRegistry address. */
  contractAddress: string;
  /** JSON-RPC endpoint; ignored when `provider` is given. */
  rpcEndpoint?: string;
  provider?: AbstractProvider;
  /** Committee key; needed only for register / deregister / setAlias. */
  ethPrivateKey?: string;
}

/** The registry as rebuilt from its event log. */
export interface ConditionRegistrySnapshot {
  entries: Map<string, ConditionEntry>;
  /** name or alias → address */
  names: Map<string, string>;
  toBlock: number;
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

export class ConditionVerifierClient {
  readonly provider: AbstractProvider;
  readonly contract: Contract;
  private readonly wallet?: Wallet;

  constructor(config: ConditionVerifierClientConfig) {
    const provider = config.provider ?? (config.rpcEndpoint ? rpcProvider(config.rpcEndpoint) : undefined);
    if (!provider) throw new Error("ConditionVerifierClient: rpcEndpoint or provider is required");
    this.provider = provider;
    if (config.ethPrivateKey) this.wallet = new Wallet(config.ethPrivateKey, provider);
    this.contract = new Contract(config.contractAddress, conditionVerifierRegistryAbi, this.wallet ?? provider);
  }

  // ── Reads ─────────────────────────────────────────────────────────────────

  async committee(): Promise<string> {
    return this.contract.committee();
  }

  /** Active and role CONDITION: may be used as a verifier in an unseal chain. */
  async isRegistered(address: string): Promise<boolean> {
    return this.contract.isRegistered(address);
  }

  async isActive(address: string): Promise<boolean> {
    return this.contract.isActive(address);
  }

  /** Active, code unchanged, and every state dependency active with unchanged code. */
  async verifyIntegrity(address: string): Promise<boolean> {
    return this.contract.verifyIntegrity(address);
  }

  async getKind(address: string): Promise<ConditionKind> {
    return KINDS[Number(await this.contract.getKind(address))];
  }

  /** True if the contract reads chain state, i.e. a processor has to sync it. */
  async isView(address: string): Promise<boolean> {
    return this.contract.isView(address);
  }

  async getStateDeps(address: string): Promise<string[]> {
    return [...(await this.contract.getStateDeps(address))].map((a: string) => getAddress(a));
  }

  async getEntry(address: string): Promise<ConditionEntry> {
    return toEntry(getAddress(address), await this.contract.getEntry(address));
  }

  /** Address a canonical name or alias points to, or undefined if never assigned. */
  async addressOf(name: string): Promise<string | undefined> {
    const a: string = await this.contract.addressOf(name);
    return /^0x0{40}$/i.test(a) ? undefined : getAddress(a);
  }

  async wasRegisteredAt(address: string, blockNumber: number | bigint): Promise<boolean> {
    return this.contract.wasRegisteredAt(address, blockNumber);
  }

  async getHistory(address: string): Promise<RegistrationWindow[]> {
    const h = await this.contract.getHistory(address);
    return [...h].map((w: any) => ({ fromBlock: BigInt(w.fromBlock), toBlock: BigInt(w.toBlock) }));
  }

  /** Active entries, optionally only one role. */
  async getActiveEntries(role?: ConditionRole): Promise<ConditionEntry[]> {
    const addrs: string[] = role === undefined
      ? await this.contract.getActiveEntries()
      : await this.contract.getActiveByRole(ROLES.indexOf(role));
    return Promise.all(addrs.map((a) => this.getEntry(a)));
  }

  /** Every entry ever registered, including deregistered ones. */
  async getAllEntries(): Promise<ConditionEntry[]> {
    const addrs: string[] = await this.contract.getAllEntries();
    return Promise.all(addrs.map((a) => this.getEntry(a)));
  }

  /**
   * Rebuild the registry from its events alone, in `chunk`-block getLogs windows (public RPCs
   * cap the range). Use it to follow the registry incrementally: pass the previous snapshot's
   * `toBlock + 1` as `fromBlock` together with `base`.
   */
  async listFromEvents(
    fromBlock: number,
    toBlock?: number,
    { chunk = 10_000, base }: { chunk?: number; base?: ConditionRegistrySnapshot } = {},
  ): Promise<ConditionRegistrySnapshot> {
    const end = toBlock ?? await this.provider.getBlockNumber();
    const entries = new Map(base?.entries ?? []);
    const names = new Map(base?.names ?? []);
    const address = await this.contract.getAddress();
    const iface = this.contract.interface;
    const topics = ["Registered", "Deregistered", "NameSet"].map((e) => iface.getEvent(e)!.topicHash);

    for (let from = fromBlock; from <= end; from += chunk) {
      const to = Math.min(from + chunk - 1, end);
      const logs = await this.provider.getLogs({ address, fromBlock: from, toBlock: to, topics: [topics] });
      logs.sort((a, b) => a.blockNumber - b.blockNumber || a.index - b.index);
      for (const log of logs) {
        const ev = iface.parseLog(log);
        if (!ev) continue;
        if (ev.name === "Registered") {
          const addr = getAddress(ev.args.addr);
          entries.set(addr, {
            address: addr,
            active: true,
            role: ROLES[Number(ev.args.role)],
            kind: KINDS[Number(ev.args.kind)],
            codeHash: ev.args.codeHash,
            stateDeps: [...ev.args.stateDeps].map((d: string) => getAddress(d)),
            name: ev.args.name,
            description: ev.args.description,
          });
        } else if (ev.name === "Deregistered") {
          const e = entries.get(getAddress(ev.args.addr));
          if (e) e.active = false;
        } else if (ev.name === "NameSet") {
          names.set(ev.args.name, getAddress(ev.args.addr));
        }
      }
    }
    return { entries, names, toBlock: end };
  }

  // ── Committee writes ──────────────────────────────────────────────────────

  async register(input: ConditionRegistrationInput): Promise<ContractTransactionResponse> {
    const tx: ContractTransactionResponse = await this.writable().register(
      input.address,
      ROLES.indexOf(input.role),
      KINDS.indexOf(input.kind),
      input.stateDeps ?? [],
      input.name,
      input.description ?? "",
    );
    await tx.wait();
    await waitForState(() => this.isActive(input.address), `register ${input.name}`);
    return tx;
  }

  async deregister(address: string): Promise<ContractTransactionResponse> {
    const tx: ContractTransactionResponse = await this.writable().deregister(address);
    await tx.wait();
    await waitForState(async () => !(await this.isActive(address)), `deregister ${address}`);
    return tx;
  }

  async setAlias(name: string, address: string): Promise<ContractTransactionResponse> {
    const tx: ContractTransactionResponse = await this.writable().setAlias(name, address);
    await tx.wait();
    await waitForState(
      async () => (await this.addressOf(name))?.toLowerCase() === address.toLowerCase(),
      `setAlias ${name}`,
    );
    return tx;
  }

  private writable(): Contract {
    if (!this.wallet) throw new Error("ConditionVerifierClient: ethPrivateKey is required for writes");
    return this.contract;
  }
}

function toEntry(address: string, e: any): ConditionEntry {
  return {
    address,
    active: e.active,
    role: ROLES[Number(e.role)],
    kind: KINDS[Number(e.kind)],
    codeHash: e.codeHash,
    stateDeps: [...e.stateDeps].map((d: string) => getAddress(d)),
    name: e.name,
    description: e.description,
  };
}
