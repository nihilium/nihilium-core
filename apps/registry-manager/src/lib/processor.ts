/**
 * Processor registry business logic
 *
 * Pure async functions — no terminal I/O, no formatting, no prompts.
 * Every function accepts a ProcessorConfig, creates a short-lived
 * ProcessorClient, and returns plain typed data.
 *
 * This is the layer that a future Express dashboard would import directly
 * and expose via JSON endpoints.
 */

import { ProcessorClient, hybridKeyId, processorRegistryAbi } from "@nihilium-pq/registry";
import type {
  ProcessorClass,
  ProcessorConfig,
  ProcessorMetadata,
  ProcessorOnChainInfo,
  KeyRecord,
  PendingRemoval,
} from "@nihilium-pq/registry";
import { Contract, JsonRpcProvider, ZeroAddress, getAddress, isAddress } from "ethers";

// ---------------------------------------------------------------------------
// Types returned by lib functions
// ---------------------------------------------------------------------------

export interface StakeRow {
  token:    string; // address; ZeroAddress = ETH
  label:    string; // "ETH" or shortened ERC-20 address
  active:   bigint;
  pending:  PendingRemoval | null;
}

// ---------------------------------------------------------------------------
// Internal helper: build a fully initialised client
// ---------------------------------------------------------------------------

async function client(cfg: ProcessorConfig): Promise<ProcessorClient> {
  const c = new ProcessorClient(cfg);
  await c.init();
  return c;
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

/** Returns the full on-chain info snapshot. */
export async function getProcessorStatus(cfg: ProcessorConfig): Promise<ProcessorOnChainInfo> {
  return (await client(cfg)).getOnChainInfo();
}

/** Push metadata to the registry (must already be registered). */
export async function updateProcessorMetadata(
  cfg: ProcessorConfig,
  metadata: ProcessorMetadata
): Promise<void> {
  const c = await client(cfg);
  await c.updateMetadata(metadata);
}

// ---------------------------------------------------------------------------
// The node's `/identity`
//
// A processor's key service signs packages with a hybrid key (ECDSA P-521 +
// ML-DSA-87). The running node derives that key from PROCESSOR_SIGNING_SEED and
// reports the public half at its `/identity` HTTP endpoint, together with the
// staked address it runs as. The registry stores the key's id. The functions
// below fetch `/identity` so the CLI can register the key the node really
// serves, and flag any drift between the registry and the node.
// ---------------------------------------------------------------------------

/** What a processor node reports about itself at `/identity`. */
export interface ProcessorIdentity {
  /** The staked Ethereum address the node runs as. */
  processorId:            string;
  /** The encoded hybrid verifying key, 0x-prefixed hex. */
  hybridVerifyingKey:     string;
  /** The key id as the node reports it; checked against the key by `checkProcessorIdentity`. */
  hybridKeyId:            string;
  chainId:                string;
  chainedProofAddress:    string;
  openingVerifierAddress: string;
}

export type IdentityFetch =
  /** The endpoint answered with an identity document. Its content is not yet checked. */
  | { status: "ok"; identity: ProcessorIdentity }
  /** No answer, or an answer that is not an identity document. */
  | { status: "unavailable"; reason: string };

const IDENTITY_TIMEOUT_MS = 10_000;

export function identityEndpoint(baseUrl: string): string {
  return `${baseUrl.replace(/\/$/, "")}/identity`;
}

/**
 * Fetch and parse a processor's public `/identity` endpoint.
 *
 * Best-effort: reports why when the endpoint is unreachable or the payload is
 * not an identity document, so callers can warn rather than fail hard.
 *
 * @param baseUrl Processor base URL (the `/identity` path is appended).
 */
export async function fetchProcessorIdentity(baseUrl: string): Promise<IdentityFetch> {
  let body: unknown;
  try {
    const res = await fetch(identityEndpoint(baseUrl), { signal: AbortSignal.timeout(IDENTITY_TIMEOUT_MS) });
    if (!res.ok) return { status: "unavailable", reason: `HTTP ${res.status}` };
    body = await res.json();
  } catch (e) {
    const cause = (e as { cause?: { code?: string; message?: string } })?.cause;
    const detail = cause?.code ?? cause?.message ?? (e instanceof Error ? e.message : String(e));
    return { status: "unavailable", reason: detail };
  }

  const result = (body as { result?: Record<string, unknown> } | null)?.result;
  if (
    !result ||
    typeof result.processor_id !== "string" ||
    typeof result.hybrid_verifying_key !== "string" ||
    typeof result.hybrid_key_id !== "string" ||
    (typeof result.chain_id !== "string" && typeof result.chain_id !== "number")
  ) {
    return {
      status: "unavailable",
      reason: "the answer is not a processor identity (no processor_id / hybrid_verifying_key / hybrid_key_id / chain_id)",
    };
  }

  return {
    status: "ok",
    identity: {
      processorId:            result.processor_id,
      hybridVerifyingKey:     result.hybrid_verifying_key,
      hybridKeyId:            result.hybrid_key_id,
      chainId:                String(result.chain_id),
      chainedProofAddress:    String(result.chained_proof_address ?? ""),
      openingVerifierAddress: String(result.opening_verifier_address ?? ""),
    },
  };
}

/**
 * Check a node's identity against the account and chain this CLI is configured for.
 *
 * @returns one sentence per problem; empty when the identity is consistent. An identity with
 *          problems must not be registered: its key may belong to another processor or chain.
 */
export function checkProcessorIdentity(
  identity: ProcessorIdentity,
  expected: { address: string; chainId: bigint },
): string[] {
  const problems: string[] = [];

  if (!isAddress(identity.processorId)) {
    problems.push(`the node reports processor_id "${identity.processorId}", which is not an address`);
  } else if (getAddress(identity.processorId) !== getAddress(expected.address)) {
    problems.push(
      `the node runs as ${getAddress(identity.processorId)}, but PROCESSOR_PRIVATE_KEY is the key of ` +
        `${getAddress(expected.address)}`,
    );
  }

  let nodeChain: bigint | null = null;
  try { nodeChain = BigInt(identity.chainId); } catch { /* reported below */ }
  if (nodeChain === null || nodeChain !== expected.chainId) {
    problems.push(`the node is on chain ${identity.chainId || "(none)"}, but RPC_URL is chain ${expected.chainId}`);
  }

  let derived: string | null = null;
  try { derived = hybridKeyId(identity.hybridVerifyingKey); } catch { /* reported below */ }
  if (derived === null) {
    problems.push("the node's hybrid_verifying_key is not a valid encoded hybrid key");
  } else if (derived.toLowerCase() !== identity.hybridKeyId.toLowerCase()) {
    problems.push(
      `the node reports hybrid_key_id ${identity.hybridKeyId}, but its hybrid_verifying_key hashes to ${derived}`,
    );
  }

  return problems;
}

/**
 * Where a processor's `/identity` is: the URL in the on-chain metadata (what clients actually
 * see), falling back to the locally-configured `PROCESSOR_URL`.
 */
function identityBaseUrl(cfg: ProcessorConfig, info: ProcessorOnChainInfo): string | null {
  return info.metadata.url || cfg.metadata.url || null;
}

async function rpcChainId(cfg: ProcessorConfig): Promise<bigint> {
  const provider = new JsonRpcProvider(cfg.rpcEndpoint);
  try {
    return (await provider.getNetwork()).chainId;
  } finally {
    provider.destroy();
  }
}

// ---------------------------------------------------------------------------
// Hybrid key registration
// ---------------------------------------------------------------------------

/** The hybrid verifying key the CLI is about to register, and where it came from. */
export interface ResolvedHybridKey {
  /** Encoded key, 0x-prefixed hex. */
  key:    string;
  keyId:  string;
  /** "identity": reported by the running node and checked. "env": PROCESSOR_HYBRID_VERIFYING_KEY, unchecked. */
  source: "identity" | "env";
}

export interface HybridKeyPlan {
  /** The processor's address (of PROCESSOR_PRIVATE_KEY). */
  address: string;
  /** On-chain state when the plan was made. */
  info: ProcessorOnChainInfo;
  /** Base URL used to reach `/identity`, or null if none is configured. */
  identityUrl: string | null;
  /** Why the node's `/identity` gave no key, or null if it did. */
  identityUnavailable: string | null;
  /** The key to register, or null when neither the node nor the env provides one. */
  key: ResolvedHybridKey | null;
  /**
   * "none":     there is no key to register.
   * "current":  the key is already the processor's current key; nothing to send.
   * "first":    the processor has no current key; the key becomes it.
   * "replace":  the processor has another current key, which registering this one retires.
   */
  action: "none" | "current" | "first" | "replace";
  /** Class and platform the key is (action "current") or will be registered with. */
  processorClass: ProcessorClass;
  platform: string;
  /**
   * Set for action "current" when PROCESSOR_CLASS / PROCESSOR_PLATFORM differ from what the key
   * was registered with. A key is registered once; its class cannot be changed afterwards.
   */
  classMismatch: boolean;
}

/**
 * Decide which hybrid key to register for this processor, without sending anything.
 *
 * The key comes from the running node's `/identity`. It is used only if the node runs as this
 * processor's address, on this chain, and reports a key id that matches its key; otherwise this
 * throws, because the key may be someone else's. When the node gives no answer, the key comes
 * from PROCESSOR_HYBRID_VERIFYING_KEY (`cfg.hybridVerifyingKey`) if that is set.
 *
 * @throws when the node's identity is inconsistent, when node and env name different keys, or
 *         when the key can no longer be registered (retired, or owned by another processor).
 */
export async function planHybridKey(cfg: ProcessorConfig): Promise<HybridKeyPlan> {
  const c = await client(cfg);
  const [info, chainId] = await Promise.all([c.getOnChainInfo(), rpcChainId(cfg)]);
  const address = c.address;

  const identityUrl = identityBaseUrl(cfg, info);
  const fetched = identityUrl ? await fetchProcessorIdentity(identityUrl) : null;
  const envKeyId = cfg.hybridVerifyingKey ? hybridKeyId(cfg.hybridVerifyingKey) : null;

  let key: ResolvedHybridKey | null = null;
  let identityUnavailable: string | null = null;

  if (fetched?.status === "ok") {
    const endpoint = identityEndpoint(identityUrl!);
    const problems = checkProcessorIdentity(fetched.identity, { address, chainId });
    if (problems.length > 0) {
      throw new Error(
        `Refusing to register the hybrid key served at ${endpoint}: ${problems.join("; ")}. ` +
          `Nothing was sent. Point PROCESSOR_URL (or the on-chain URL) at this processor's own node.`,
      );
    }
    const nodeKeyId = hybridKeyId(fetched.identity.hybridVerifyingKey);
    if (envKeyId !== null && envKeyId !== nodeKeyId) {
      throw new Error(
        `Refusing to register a hybrid key: the node at ${endpoint} serves key ${nodeKeyId}, but ` +
          `PROCESSOR_HYBRID_VERIFYING_KEY is key ${envKeyId}. Nothing was sent. Remove ` +
          `PROCESSOR_HYBRID_VERIFYING_KEY to register the node's key.`,
      );
    }
    key = { key: fetched.identity.hybridVerifyingKey, keyId: nodeKeyId, source: "identity" };
  } else {
    identityUnavailable = fetched === null
      ? "no processor URL is set on-chain or in PROCESSOR_URL"
      : `${identityEndpoint(identityUrl!)} gave no identity (${fetched.reason})`;
    if (cfg.hybridVerifyingKey && envKeyId !== null) {
      key = { key: cfg.hybridVerifyingKey, keyId: envKeyId, source: "env" };
    }
  }

  const configuredClass: ProcessorClass = cfg.processorClass ?? "guardian";
  const configuredPlatform = cfg.platform ?? "";
  const plan: HybridKeyPlan = {
    address, info, identityUrl, identityUnavailable, key,
    action: "none",
    processorClass: configuredClass,
    platform: configuredPlatform,
    classMismatch: false,
  };
  if (key === null) return plan;

  if (info.activeKeyId !== null && info.activeKeyId.toLowerCase() === key.keyId.toLowerCase()) {
    const current = info.keys.find((k) => k.keyId.toLowerCase() === key.keyId.toLowerCase());
    return {
      ...plan,
      action: "current",
      processorClass: current?.processorClass ?? configuredClass,
      platform: current?.platform ?? configuredPlatform,
      classMismatch: current !== undefined &&
        (current.processorClass !== configuredClass || current.platform !== configuredPlatform),
    };
  }

  // A key is registered once, for one owner, for ever: say so before any transaction is sent.
  const retired = info.keys.find((k) => k.keyId.toLowerCase() === key.keyId.toLowerCase());
  if (retired) {
    throw new Error(
      `Hybrid key ${key.keyId} was retired at ${new Date(Number(retired.deactivatedAt) * 1000).toISOString()} ` +
        `and a retired key cannot be registered again. Nothing was sent. Start the node with a new ` +
        `PROCESSOR_SIGNING_SEED (registry-manager processor keys generate --only signing-seed) and re-run.`,
    );
  }
  const owner = await keyOwner(cfg, key.keyId);
  if (owner !== ZeroAddress) {
    throw new Error(
      `Hybrid key ${key.keyId} is already registered by processor ${owner}; a key has one owner. ` +
        `Nothing was sent.`,
    );
  }

  return { ...plan, action: info.activeKeyId === null ? "first" : "replace" };
}

async function keyOwner(cfg: ProcessorConfig, keyId: string): Promise<string> {
  const provider = new JsonRpcProvider(cfg.rpcEndpoint);
  try {
    const registry = new Contract(cfg.contractAddress, processorRegistryAbi, provider);
    return getAddress(await registry.keyOwner(keyId) as string);
  } finally {
    provider.destroy();
  }
}

/**
 * Register the processor record (idempotent) and, when the plan has a key, make it the current
 * hybrid key (idempotent; a previous key is retired on-chain).
 *
 * @returns the id of the key now current, or null when the plan had no key.
 */
export async function registerProcessor(cfg: ProcessorConfig, plan: HybridKeyPlan): Promise<string | null> {
  const c = await client(cfg);
  await c.register();
  if (plan.key === null) return null;
  return c.setHybridKey(plan.key.key, plan.processorClass, plan.platform);
}

/**
 * Make the plan's key the current hybrid key of an already registered processor.
 * Idempotent: no transaction when it already is.
 */
export async function syncHybridKey(cfg: ProcessorConfig, plan: HybridKeyPlan): Promise<string> {
  if (plan.key === null) throw new Error("No hybrid key to register");
  const c = await client(cfg);
  return c.setHybridKey(plan.key.key, plan.processorClass, plan.platform);
}

// ---------------------------------------------------------------------------
// Key management
// ---------------------------------------------------------------------------

export interface KeysWithExposure {
  /** On-chain keys, filtered by the `includeInactive` flag. */
  keys: KeyRecord[];
  /** The id of the current on-chain hybrid key, or null. */
  activeKeyId: string | null;
  /** Base URL used to reach `/identity`, or null if none is configured. */
  identityUrl: string | null;
  /** The node's identity, or null if unreachable/malformed. */
  identity: ProcessorIdentity | null;
  /** Why there is no identity (null when there is one, or no URL). */
  identityUnavailable: string | null;
  /** Inconsistencies in the node's identity itself (wrong address, wrong chain, key id not matching the key). */
  identityProblems: string[];
  /** A retired on-chain key the node still serves, if that is the case. */
  servedRetiredKey: KeyRecord | null;
}

/**
 * Load on-chain keys and cross-check the current one against the key id the
 * processor's live `/identity` endpoint reports.
 *
 * The endpoint URL is taken from the on-chain metadata (what clients actually
 * see), falling back to the locally-configured `PROCESSOR_URL`.
 */
export async function getKeysWithExposureCheck(
  cfg: ProcessorConfig,
  includeInactive: boolean,
): Promise<KeysWithExposure> {
  const c = await client(cfg);
  const info = await c.getOnChainInfo();
  const keys = includeInactive ? info.keys : info.keys.filter((k) => k.isActive);

  const identityUrl = identityBaseUrl(cfg, info);
  const fetched = identityUrl ? await fetchProcessorIdentity(identityUrl) : null;
  const identity = fetched?.status === "ok" ? fetched.identity : null;

  const identityProblems = identity
    ? checkProcessorIdentity(identity, { address: c.address, chainId: await rpcChainId(cfg) })
    : [];
  const servedRetiredKey = identity
    ? info.keys.find((k) => !k.isActive && k.keyId.toLowerCase() === identity.hybridKeyId.toLowerCase()) ?? null
    : null;

  return {
    keys,
    activeKeyId: info.activeKeyId,
    identityUrl,
    identity,
    identityUnavailable: fetched?.status === "unavailable" ? fetched.reason : null,
    identityProblems,
    servedRetiredKey,
  };
}

export async function deactivateKey(cfg: ProcessorConfig, keyId: string): Promise<void> {
  await (await client(cfg)).deactivateKey(keyId);
}

// ---------------------------------------------------------------------------
// Stake management
// ---------------------------------------------------------------------------

/**
 * Return stake rows for ETH (processor registry has no token allowlist).
 * Each row shows the active balance and any pending removal.
 */
export async function getStakes(cfg: ProcessorConfig): Promise<StakeRow[]> {
  const c = await client(cfg);
  const tokens = [ZeroAddress];

  return Promise.all(
    tokens.map(async (token) => ({
      token,
      label:   token === ZeroAddress ? "ETH" : token,
      active:  await c.stake.getStake(token),
      pending: await c.stake.getPendingRemoval(token),
    }))
  );
}

export async function addStake(
  cfg: ProcessorConfig,
  token: string,
  amount: bigint
): Promise<void> {
  const tx = await (await client(cfg)).stake.addStake(token, amount);
  await tx.wait();
}

export async function signalStakeRemoval(
  cfg: ProcessorConfig,
  token: string,
  amount: bigint
): Promise<void> {
  const tx = await (await client(cfg)).stake.signalStakeRemoval(token, amount);
  await tx.wait();
}

export async function finalizeStakeRemoval(
  cfg: ProcessorConfig,
  token: string
): Promise<void> {
  const tx = await (await client(cfg)).stake.finalizeStakeRemoval(token);
  await tx.wait();
}
