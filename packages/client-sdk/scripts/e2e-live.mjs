#!/usr/bin/env node
/**
 * Live end-to-end run against the processors and datastream the Nihilium API lists.
 *
 *   1. Preflight: every listed processor and datastream answers /identity on the expected chain, and
 *      every processor pins the ChainedProofV2 and OpeningVerifier addresses in the SDK's static
 *      contracts for that chain.
 *   2. Seal k-of-n across all listed processors (paid: tokens come from the API with an API key).
 *      Each processor's package is checked against the hybrid key id its registry entry states.
 *   3. Encrypt a message to the seal's vault public key.
 *   4. Round-trip the seal through JSON, as a caller storing it would.
 *   5. Unseal with every k-subset of processors, each with a fresh client and state store. Each run
 *      publishes reveal values, waits until the datastream can prove them, produces the condition
 *      paths, and collects the one-time keys the processors release. Each recovered vault seed must
 *      decrypt the message, and all subsets must recover the same seed.
 *
 * Spends API credits (one processor token per processor) and makes the datastream post on-chain.
 *
 * Usage (from packages/client-sdk, after `npm run build-lib` at the repo root):
 *   node scripts/e2e-live.mjs
 *
 * Environment:
 *   NIHILIUM_API_KEY   API key for /api/request-processor-token. If unset, read from
 *                      packages/client-sdk/.env (gitignored) as NIHILIUM_API_KEY=...; never printed.
 *   NIHILIUM_API_URL   default https://api.nihilium.io
 *   CHAIN_ID           default 11155111 (Sepolia)
 *   THRESHOLD          default 2
 *   PROCESSOR_COUNT    default: every active processor the API lists
 *   OUT_DIR            where the seal JSON is written (default: os.tmpdir())
 *   ALLOW_UNREGISTERED_PROCESSOR_KEYS=1
 *                      accept the hybrid key a processor reports when the API lists no key id for it.
 *                      Without a registered key id a processor cannot be held to its packages; use
 *                      this against a test deployment only.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  NihiliumClient,
  NETWORK_IDS,
  createRevealOnlyCollection,
  encryptForVault,
  InMemorySealingStateStore,
  InMemoryUnsealingStateStore,
  NihiliumPaymentProviderClientAPIKEY_DO_NOT_USE,
  deployedProtocolContracts,
} from "@nihilium-pq/client-sdk";

const here = path.dirname(fileURLToPath(import.meta.url));
const apiUrl = process.env.NIHILIUM_API_URL ?? "https://api.nihilium.io";
const chainId = Number(process.env.CHAIN_ID ?? NETWORK_IDS.SEPOLIA);
const threshold = Number(process.env.THRESHOLD ?? 2);
const outDir = process.env.OUT_DIR ?? os.tmpdir();

function apiKey() {
  if (process.env.NIHILIUM_API_KEY) return process.env.NIHILIUM_API_KEY;
  const envFile = path.join(here, "..", ".env");
  if (fs.existsSync(envFile)) {
    const line = fs.readFileSync(envFile, "utf8").split("\n").find((l) => l.startsWith("NIHILIUM_API_KEY="));
    if (line) return line.slice("NIHILIUM_API_KEY=".length).trim().replace(/^["']|["']$/g, "");
  }
  throw new Error("Set NIHILIUM_API_KEY, or put NIHILIUM_API_KEY=... in packages/client-sdk/.env");
}

const t0 = Date.now();
const elapsed = () => `${((Date.now() - t0) / 1000).toFixed(1)}s`;
const log = (...a) => console.log(`[${elapsed()}]`, ...a);
const results = [];
function check(name, ok, detail = "") {
  results.push({ name, ok });
  log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? ` (${detail})` : ""}`);
  if (!ok) throw new Error(`check failed: ${name}`);
}

async function getJson(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(20_000) });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return res.json();
}

function subsets(n, k, start = 0, acc = []) {
  if (acc.length === k) return [acc];
  const out = [];
  for (let i = start; i < n; i++) out.push(...subsets(n, k, i + 1, [...acc, i]));
  return out;
}

async function main() {
  const key = apiKey();
  const expectedChained = deployedProtocolContracts[chainId]?.ChainedProofV2?.address;
  if (!expectedChained) throw new Error(`No ChainedProofV2 in the SDK's static contracts for chain ${chainId}`);
  const expectedOpening = deployedProtocolContracts[chainId]?.OpeningVerifier?.address;
  if (!expectedOpening) throw new Error(`No OpeningVerifier in the SDK's static contracts for chain ${chainId}`);
  const allowUnregistered = process.env.ALLOW_UNREGISTERED_PROCESSOR_KEYS === "1";
  log(`API ${apiUrl}, chain ${chainId}, ChainedProofV2 ${expectedChained}, OpeningVerifier ${expectedOpening}`);

  // 1. Preflight
  const listed = (await getJson(`${apiUrl}/api/get-processors`)).filter((p) => p.active);
  const count = Number(process.env.PROCESSOR_COUNT ?? listed.length);
  if (count < threshold) throw new Error(`Only ${listed.length} active processors listed; need ${threshold}`);
  for (const p of listed) {
    const id = (await getJson(`${p.url}/identity`)).result;
    check(`${p.name} on chain ${chainId}`, String(id.chain_id) === String(chainId), p.url);
    check(`${p.name} uses ChainedProofV2`, id.chained_proof_address.toLowerCase() === expectedChained.toLowerCase());
    check(`${p.name} uses OpeningVerifier`, id.opening_verifier_address?.toLowerCase() === expectedOpening.toLowerCase());
    check(`${p.name} reports the listed identity`, id.processor_id?.toLowerCase() === p.ethAddress?.toLowerCase());
    if (!allowUnregistered) {
      check(`${p.name} has a registered hybrid key id`, !!p.hybridKeyId && p.hybridKeyId.toLowerCase() === id.hybrid_key_id);
    }
  }
  const streams = (await getJson(`${apiUrl}/api/get-datastreams`)).filter((d) => d.active);
  const ds = (await getJson(`${streams[0].url}/identity`)).result;
  check(`${streams[0].name} on chain ${chainId}`, String(ds.chain_id) === String(chainId), `${streams[0].url}, ${ds.address}`);

  // 2. Seal
  const client = new NihiliumClient({ apiUrl, network: chainId, allowUnregisteredProcessorKeys: allowUnregistered });
  const { collection, template } = createRevealOnlyCollection(chainId);
  const sealing = await client.sealingClient({
    template,
    threshold,
    processorCount: count,
    payment: new NihiliumPaymentProviderClientAPIKEY_DO_NOT_USE(apiUrl, key),
  });
  sealing.set_state_store(new InMemorySealingStateStore());
  log(`Sealing ${threshold}-of-${count}...`);
  const seal = await sealing.start_sealing(0n);
  check("seal produced", seal.packages.length === count && seal.access.subsets.length === subsets(count, threshold).length,
    `${seal.packages.length} packages: ${seal.packages.map((p) => p.public_package.processor_url).join(", ")}`);
  check("seal carries a vault public key", !!seal.vault_public_key);

  // 3. Vault message
  const message = `nihilium e2e ${new Date().toISOString()} ${Math.random().toString(36).slice(2)}`;
  const blob = await encryptForVault(seal.vault_public_key, message);

  // 4. JSON round trip
  const json = JSON.stringify(seal);
  const sealFile = path.join(outDir, `nihilium-e2e-seal-${Date.now()}.json`);
  fs.writeFileSync(sealFile, json);
  log(`Seal written to ${sealFile} (${json.length} bytes)`);
  const stored = JSON.parse(json);

  // 5. Unseal with every k-subset
  const recovered = [];
  for (const subset of subsets(count, threshold)) {
    const unsealing = await client.unsealingClient(stored, { collection });
    unsealing.set_state_store(new InMemoryUnsealingStateStore());
    log(`Unsealing with processors [${subset.join(", ")}]...`);
    const secret = await unsealing.start_unsealing(subset);
    const text = await unsealing.decrypt_vault_blob_to_string(blob);
    check(`unseal [${subset.join(", ")}] decrypts the vault message`, text === message);
    recovered.push(secret);
  }
  check("every subset recovers the same vault seed", recovered.every((s) => s === recovered[0]));
}

main()
  .then(() => {
    log(`ALL ${results.length} CHECKS PASSED`);
    process.exit(0);
  })
  .catch((e) => {
    log("ERROR", e?.stack ?? e);
    process.exit(1);
  });
