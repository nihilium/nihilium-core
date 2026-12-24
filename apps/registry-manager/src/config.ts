/**
 * Configuration helpers
 *
 * Reads environment variables (already loaded by the entry point via dotenv)
 * and returns strongly-typed config objects for ProcessorClient and
 * DatastreamClient.
 *
 * Every field that is needed for a specific operation has a dedicated getter
 * so callers can import only the slice they need, and future dashboard code
 * can supply config from a different source (database, request body, etc.)
 * by swapping this module out.
 */

import dotenv from "dotenv";
dotenv.config();

import type { ProcessorClass, ProcessorConfig } from "@nihilium-pq/registry";
import type { DatastreamConfig } from "@nihilium-pq/registry";
import { HYBRID_KEY_LENGTH, registryContracts } from "@nihilium-pq/registry";
import { ZeroAddress, getAddress, isAddress } from "ethers";

function requireEnv(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Missing required environment variable: ${name}`);
  return v;
}

function opt(name: string, fallback = ""): string {
  return process.env[name] ?? fallback;
}

/** `PROCESSOR_CLASS`: where the operator says the hybrid key is held. */
function processorClass(): ProcessorClass {
  const raw = opt("PROCESSOR_CLASS", "guardian").trim().toLowerCase() || "guardian";
  if (raw !== "guardian" && raw !== "tee") {
    throw new Error(`PROCESSOR_CLASS must be "guardian" or "tee", not "${raw}"`);
  }
  return raw;
}

/** `PROCESSOR_PLATFORM`: the enclave platform tag of a "tee" key; the registry stores it as a bytes32 string. */
function processorPlatform(cls: ProcessorClass): string {
  const raw = opt("PROCESSOR_PLATFORM").trim();
  if (raw === "") return "";
  if (cls !== "tee") {
    throw new Error("PROCESSOR_PLATFORM is only stated for PROCESSOR_CLASS=tee; unset it or set the class");
  }
  if (!/^[\x20-\x7e]{1,31}$/.test(raw)) {
    throw new Error("PROCESSOR_PLATFORM must be at most 31 printable ASCII characters (e.g. tdx)");
  }
  return raw;
}

/**
 * `PROCESSOR_HYBRID_VERIFYING_KEY`: the key service's hybrid verifying key, for when the node's
 * `/identity` cannot be reached. Public material. Returned 0x-prefixed, or undefined when unset.
 */
function hybridVerifyingKeyFromEnv(): string | undefined {
  const raw = opt("PROCESSOR_HYBRID_VERIFYING_KEY").trim();
  if (raw === "") return undefined;
  const hex = raw.startsWith("0x") || raw.startsWith("0X") ? raw.slice(2) : raw;
  if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length !== HYBRID_KEY_LENGTH * 2) {
    throw new Error(
      `PROCESSOR_HYBRID_VERIFYING_KEY must be ${HYBRID_KEY_LENGTH} bytes of hex ` +
        `(the hybrid_verifying_key the processor reports at /identity)`
    );
  }
  return "0x" + hex.toLowerCase();
}

// ---------------------------------------------------------------------------
// Network helpers
// ---------------------------------------------------------------------------

export function getRpcUrl(): string {
  return requireEnv("RPC_URL");
}

export function getNihiliumApiUrl(): string {
  return opt("NIHILIUM_API_URL", "https://api.nihilium.io");
}

export function getNihiliumPortalUrl(): string {
  return opt("NIHILIUM_PORTAL_URL", "https://dashboard.nihilium.io");
}

export function getChainId(): number {
  return parseInt(opt("CHAIN_ID", "11155111"), 10);
}

// ---------------------------------------------------------------------------
// Processor config
// ---------------------------------------------------------------------------

export function getProcessorConfig(): ProcessorConfig {
  const chainId = getChainId();

  // Allow overriding the registry address; fall back to the built-in lookup table.
  const contractAddress =
    process.env.PROCESSOR_REGISTRY_ADDRESS ??
    registryContracts[chainId]?.processorRegistry;

  if (!contractAddress || contractAddress === "0x0000000000000000000000000000000000000000") {
    throw new Error(
      `No ProcessorRegistry address for chain ${chainId}. ` +
        `Set PROCESSOR_REGISTRY_ADDRESS in your .env`
    );
  }

  const cls = processorClass();

  return {
    ethPrivateKey:      requireEnv("PROCESSOR_PRIVATE_KEY"),
    hybridVerifyingKey: hybridVerifyingKeyFromEnv(),
    processorClass:     cls,
    platform:           processorPlatform(cls),
    rpcEndpoint:        getRpcUrl(),
    contractAddress,
    gracePeriodSeconds: parseInt(opt("PROCESSOR_GRACE_PERIOD_SECONDS", "86400"), 10),
    metadata: {
      name:        opt("PROCESSOR_NAME", "Unnamed Processor"),
      description: opt("PROCESSOR_DESCRIPTION"),
      url:         opt("PROCESSOR_URL"),
      tor:         opt("PROCESSOR_TOR"),
    },
  };
}

// ---------------------------------------------------------------------------
// Datastream config
// ---------------------------------------------------------------------------

/**
 * @param opts.requireContract  `register` needs DATASTREAM_CONTRACT_ADDRESS (the
 *   IDataStream to register); every other command reads it from the chain, so it
 *   may be left unset (ZeroAddress) there.
 */
export function getDatastreamConfig(opts: { requireContract?: boolean } = {}): DatastreamConfig {
  const chainId = getChainId();

  const contractAddress =
    process.env.DATASTREAM_REGISTRY_ADDRESS ??
    registryContracts[chainId]?.datastreamRegistry;

  if (!contractAddress || contractAddress === "0x0000000000000000000000000000000000000000") {
    throw new Error(
      `No DatastreamRegistry address for chain ${chainId}. ` +
        `Set DATASTREAM_REGISTRY_ADDRESS in your .env`
    );
  }

  const rawStream = opts.requireContract
    ? requireEnv("DATASTREAM_CONTRACT_ADDRESS")
    : opt("DATASTREAM_CONTRACT_ADDRESS", ZeroAddress);
  if (!isAddress(rawStream)) {
    throw new Error(`DATASTREAM_CONTRACT_ADDRESS is not a valid address: ${rawStream}`);
  }
  if (opts.requireContract && rawStream === ZeroAddress) {
    throw new Error("DATASTREAM_CONTRACT_ADDRESS must be the IDataStream contract to register");
  }

  return {
    ethPrivateKey:      requireEnv("DATASTREAM_PRIVATE_KEY"),
    rpcEndpoint:        getRpcUrl(),
    contractAddress,
    datastreamContract: getAddress(rawStream),
    gracePeriodSeconds: parseInt(opt("DATASTREAM_GRACE_PERIOD_SECONDS", "43200"), 10),
    metadata: {
      name:        opt("DATASTREAM_NAME", "Unnamed Datastream"),
      description: opt("DATASTREAM_DESCRIPTION"),
      url:         opt("DATASTREAM_URL"),
      tor:         opt("DATASTREAM_TOR"),
    },
  };
}
