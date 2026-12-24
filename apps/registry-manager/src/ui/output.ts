/**
 * Terminal output helpers
 *
 * All formatting is isolated here so the rest of the app stays I/O-free.
 * To upgrade to a dashboard, replace this module with JSON serialisers or
 * React component renderers — the callers remain unchanged.
 */

import chalk from "chalk";
import Table from "cli-table3";
import { formatEther, ZeroAddress } from "ethers";
import type { ProcessorOnChainInfo, KeyRecord } from "@nihilium-pq/registry";
import type { DatastreamOnChainInfo } from "@nihilium-pq/registry";
import type { StakeRow, KeysWithExposure, HybridKeyPlan } from "../lib/processor"; // StakeRow: same shape in datastream
import { identityEndpoint } from "../lib/processor";
import { STORAGE_KEY_ENV, type GeneratedSecret } from "../lib/keygen";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function shortHex(hex: string, chars = 8): string {
  if (hex.length <= chars * 2 + 2) return hex;
  return hex.slice(0, chars + 2) + "…" + hex.slice(-chars);
}

function formatToken(amount: bigint, token: string): string {
  if (token === ZeroAddress) return `${formatEther(amount)} ETH`;
  return `${amount.toString()} (raw)`;
}

function formatDuration(seconds: bigint): string {
  const s = Number(seconds);
  if (s >= 86400) return `${(s / 86400).toFixed(1)} days`;
  if (s >= 3600) return `${(s / 3600).toFixed(1)} hours`;
  if (s >= 60) return `${Math.round(s / 60)} minutes`;
  return `${s} seconds`;
}

function formatTimestamp(ts: bigint): string {
  if (ts === 0n) return "—";
  return new Date(Number(ts) * 1000).toISOString();
}

/** Unix seconds on new contracts; block number on legacy block-based grace. */
function formatWithdrawableAt(value: bigint): string {
  if (value === 0n) return "—";
  if (value > 1_000_000_000n) return formatTimestamp(value);
  return `block ${value.toString()}`;
}

function keyStatus(isActive: boolean, deactivatedAt: bigint): string {
  if (isActive) return chalk.green("active");
  const ts = new Date(Number(deactivatedAt) * 1000).toISOString();
  return chalk.red(`retired @ ${ts}`);
}

/** "guardian", or "tee / <platform>". */
function keyClass(k: { processorClass: string; platform: string }): string {
  return k.platform ? `${k.processorClass} / ${k.platform}` : k.processorClass;
}

function sameId(a: string | null | undefined, b: string | null | undefined): boolean {
  return !!a && !!b && a.toLowerCase() === b.toLowerCase();
}

/**
 * The lines of a processor's standing beyond active/inactive: slashed-at if it was slashed, the
 * stake hold while one is running, the current hybrid key, and the keys it has retired.
 * Shared by `processor status` and `list`.
 */
function printProcessorStanding(info: ProcessorOnChainInfo): void {
  if (info.slashedAt > 0n) {
    console.log(chalk.dim("Slashed at:    ") + chalk.red(formatTimestamp(info.slashedAt)));
  }
  if (info.stakeLockedUntil > BigInt(Math.floor(Date.now() / 1000))) {
    console.log(
      chalk.dim("Stake hold:    ") +
        chalk.yellow(`until ${formatTimestamp(info.stakeLockedUntil)}`) +
        chalk.dim(" (a case against this processor is open; stake cannot be withdrawn before then)")
    );
  }

  const current = info.keys.find((k) => k.isActive && sameId(k.keyId, info.activeKeyId));
  console.log(
    chalk.dim("Hybrid key:    ") +
      (current
        ? `${current.keyId}  ${keyClass(current)}` + chalk.dim(`  registered ${formatTimestamp(current.addedAt)}`)
        : chalk.yellow("none registered"))
  );

  const retired = info.keys.filter((k) => !k.isActive);
  retired.forEach((k, i) => {
    console.log(
      chalk.dim(i === 0 ? "Retired keys:  " : "               ") +
        `${k.keyId}  ${keyClass(k)}  ` +
        chalk.red(`retired ${formatTimestamp(k.deactivatedAt)}`)
    );
  });
}

// ---------------------------------------------------------------------------
// Processor
// ---------------------------------------------------------------------------

export function printProcessorStatus(info: ProcessorOnChainInfo, stakes?: StakeRow[], claimed?: boolean | null): void {
  const statusBadge = info.isActive ? chalk.bgGreen.black(" ACTIVE ") : chalk.bgRed.white(" INACTIVE ");
  const claimedBadge =
    claimed === true  ? chalk.green("✔ claimed") :
    claimed === false ? chalk.yellow("✖ not claimed") :
                        chalk.dim("unknown");

  console.log();
  console.log(chalk.bold("Processor") + "  " + statusBadge);
  console.log(chalk.dim("Address:       ") + info.address);
  console.log(chalk.dim("Portal claim:  ") + claimedBadge);
  console.log(chalk.dim("Name:          ") + (info.metadata.name || chalk.dim("—")));
  console.log(chalk.dim("Description:   ") + (info.metadata.description || chalk.dim("—")));
  console.log(chalk.dim("URL:           ") + (info.metadata.url || chalk.dim("—")));
  console.log(chalk.dim("Tor:           ") + (info.metadata.tor || chalk.dim("—")));
  console.log(
    chalk.dim("Grace period:  ") +
      formatDuration(info.gracePeriodSeconds) +
      (info.pendingGracePeriodSeconds > 0n
        ? chalk.yellow(
            ` (pending: ${formatDuration(info.pendingGracePeriodSeconds)} from ${formatTimestamp(info.pendingGracePeriodRequestedAt)})`
          )
        : "")
  );

  printProcessorStanding(info);

  if (stakes !== undefined) {
    console.log();
    console.log(chalk.bold("Stake"));
    printStakeTable(stakes);
  }
}

/**
 * One processor's standing under the `list` table, which has no room for key ids.
 */
export function printProcessorListDetails(info: ProcessorOnChainInfo): void {
  const statusBadge = info.isActive ? chalk.bgGreen.black(" ACTIVE ") : chalk.bgRed.white(" INACTIVE ");
  console.log();
  console.log(chalk.bold("Processor") + "  " + statusBadge);
  console.log(chalk.dim("Address:       ") + info.address);
  printProcessorStanding(info);
}

export function printDatastreamStatus(info: DatastreamOnChainInfo, stakes?: StakeRow[]): void {
  const statusBadge = info.isActive ? chalk.bgGreen.black(" ACTIVE ") : chalk.bgRed.white(" INACTIVE ");

  console.log();
  console.log(chalk.bold("Datastream") + "  " + statusBadge);
  console.log(chalk.dim("Address:          ") + info.address);
  console.log(chalk.dim("Contract:         ") + info.contractAddress);
  console.log(chalk.dim("Name:             ") + (info.metadata.name || chalk.dim("—")));
  console.log(chalk.dim("Description:      ") + (info.metadata.description || chalk.dim("—")));
  console.log(chalk.dim("URL:              ") + (info.metadata.url || chalk.dim("—")));
  console.log(chalk.dim("Tor:              ") + (info.metadata.tor || chalk.dim("—")));
  console.log(
    chalk.dim("Grace period:     ") +
      formatDuration(info.gracePeriodSeconds) +
      (info.pendingGracePeriodSeconds > 0n
        ? chalk.yellow(
            ` (pending: ${formatDuration(info.pendingGracePeriodSeconds)} from ${formatTimestamp(info.pendingGracePeriodRequestedAt)})`
          )
        : "")
  );

  if (stakes !== undefined) {
    console.log();
    console.log(chalk.bold("Stake"));
    printStakeTable(stakes);
  }
}

// ---------------------------------------------------------------------------
// Key tables
// ---------------------------------------------------------------------------

/**
 * Render the on-chain hybrid key table.
 *
 * When `servedKeyId` is supplied (the key id the running processor reports on
 * its `/identity` endpoint) an extra "Served" column is added showing whether
 * the node serves each on-chain key. Omit it to skip the column (e.g. when the
 * endpoint could not be reached).
 */
export function printKeyTable(keys: KeyRecord[], servedKeyId?: string): void {
  if (keys.length === 0) {
    console.log(chalk.dim("No keys."));
    return;
  }

  const withServed = servedKeyId !== undefined;

  const t = new Table({
    head: [
      chalk.cyan("Key ID"),
      chalk.cyan("Class"),
      chalk.cyan("Registered"),
      chalk.cyan("Status"),
      ...(withServed ? [chalk.cyan("Served")] : []),
    ],
    style: { head: [], border: [] },
  });

  for (const k of keys) {
    const row = [
      k.keyId,
      keyClass(k),
      formatTimestamp(k.addedAt),
      keyStatus(k.isActive, k.deactivatedAt),
    ];
    if (withServed) {
      const served = sameId(k.keyId, servedKeyId);
      row.push(
        k.isActive
          ? served ? chalk.green("✔") : chalk.red("✖")
          : served ? chalk.red("✔ (retired!)") : chalk.dim("—"), // a retired key is not expected to be served
      );
    }
    t.push(row);
  }

  console.log(t.toString());
}

/**
 * Print the outcome of cross-checking the current on-chain hybrid key against
 * the key id the processor reports at its live `/identity` endpoint. Called
 * after `printKeyTable` in `keys list`.
 */
export function printKeyExposureCheck(report: KeysWithExposure): void {
  console.log();

  if (report.identityUrl === null) {
    printInfo(
      "No processor URL set on-chain or in PROCESSOR_URL — skipped /identity verification.",
    );
    return;
  }

  const endpoint = identityEndpoint(report.identityUrl);

  if (report.identity === null) {
    printError(
      `Could not get an identity from ${endpoint}` +
        (report.identityUnavailable ? ` (${report.identityUnavailable})` : "") +
        ` — skipped key verification.`,
    );
    return;
  }

  const served = report.identity.hybridKeyId;
  const matches = sameId(report.activeKeyId, served);

  if (matches && report.identityProblems.length === 0) {
    printSuccess(`The current on-chain hybrid key is the key served at ${endpoint}.`);
    return;
  }

  console.log(chalk.yellow.bold(`⚠  Key mismatch against ${endpoint}`));

  if (!matches) {
    if (report.activeKeyId === null) {
      console.log(
        chalk.yellow("  • Served by /identity but NOT registered on-chain: ") + served,
      );
    } else {
      console.log(chalk.yellow("  • Current on-chain key is NOT the key served: "));
      console.log(`      on-chain   ${report.activeKeyId}`);
      console.log(`      /identity  ${served}`);
    }
    if (report.servedRetiredKey) {
      console.log(
        chalk.yellow("  • The node serves a key that was retired on-chain at ") +
          formatTimestamp(report.servedRetiredKey.deactivatedAt) +
          chalk.yellow("; a retired key cannot be registered again."),
      );
    } else if (report.identityProblems.length === 0) {
      console.log(chalk.dim("    Run `registry-manager processor keys sync` to register the node's key."));
    }
  }
  for (const problem of report.identityProblems) {
    console.log(chalk.yellow("  • The node's identity is inconsistent: ") + problem);
  }
}

/**
 * Say where the hybrid key of a `register` / `keys sync` run comes from and what
 * registering it does. Only public material: a key id, never a secret.
 */
export function printHybridKeyPlan(plan: HybridKeyPlan): void {
  if (plan.key === null) {
    console.log(chalk.yellow.bold("⚠  No hybrid key to register"));
    console.log(chalk.yellow(`   ${plan.identityUnavailable ?? "the node gave no identity"},`));
    console.log(chalk.yellow("   and PROCESSOR_HYBRID_VERIFYING_KEY is not set."));
    return;
  }

  const source =
    plan.key.source === "identity"
      ? `${identityEndpoint(plan.identityUrl!)} (processor id, chain id and key id checked)`
      : "PROCESSOR_HYBRID_VERIFYING_KEY (not checked against a running node)";

  console.log(chalk.dim("Hybrid key:    ") + plan.key.keyId);
  console.log(chalk.dim("Source:        ") + source);
  console.log(chalk.dim("Class:         ") + keyClass(plan));
  if (plan.key.source === "env" && plan.identityUnavailable) {
    printInfo(`${plan.identityUnavailable}.`);
  }
  if (plan.classMismatch) {
    console.log(
      chalk.yellow(
        "⚠  PROCESSOR_CLASS / PROCESSOR_PLATFORM differ from what this key is registered with. " +
          "A key's class is fixed when it is registered; nothing is changed.",
      ),
    );
  }
}

// ---------------------------------------------------------------------------
// Stake table
// ---------------------------------------------------------------------------

export function printStakeTable(rows: StakeRow[]): void {
  if (rows.length === 0) {
    console.log(chalk.dim("No stake tokens available."));
    return;
  }

  const t = new Table({
    head: [
      chalk.cyan("Token"),
      chalk.cyan("Active Stake"),
      chalk.cyan("Pending Removal"),
      chalk.cyan("Withdrawable at"),
    ],
    style: { head: [], border: [] },
  });

  for (const r of rows) {
    const active  = r.active > 0n ? chalk.green(formatToken(r.active, r.token)) : chalk.dim("0");
    const pending = r.pending
      ? chalk.yellow(formatToken(r.pending.amount, r.token))
      : chalk.dim("—");
    const avail = r.pending
      ? formatWithdrawableAt(r.pending.withdrawableAt)
      : chalk.dim("—");

    t.push([r.label, active, pending, avail]);
  }

  console.log(t.toString());
}

// ---------------------------------------------------------------------------
// Spinners / simple progress
// ---------------------------------------------------------------------------

export function printSpinner(msg: string): () => void {
  const frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
  let i = 0;
  process.stdout.write("\n");
  const id = setInterval(() => {
    process.stdout.write(`\r${chalk.cyan(frames[i++ % frames.length])}  ${msg}`);
  }, 80);
  return () => {
    clearInterval(id);
    process.stdout.write("\r" + " ".repeat(msg.length + 4) + "\r");
  };
}

export function printSuccess(msg: string): void {
  console.log(chalk.green("✔") + "  " + msg);
}

export function printError(msg: string): void {
  console.error(chalk.red("✖") + "  " + msg);
}

/** JSON.stringify that survives bigint values and circular refs. */
function safeJson(value: unknown): string {
  const seen = new WeakSet<object>();
  try {
    return JSON.stringify(
      value,
      (_k, v) => {
        if (typeof v === "bigint") return v.toString();
        if (typeof v === "object" && v !== null) {
          if (seen.has(v)) return "[Circular]";
          seen.add(v);
        }
        return v;
      },
      2,
    );
  } catch {
    return String(value);
  }
}

/** Surface the non-standard fields ethers/JSON-RPC errors attach (code, reason, …). */
function pickErrorFields(err: Error): string[] {
  const fields = ["code", "shortMessage", "reason", "info", "data", "transaction", "receipt"];
  const rec = err as unknown as Record<string, unknown>;
  const parts: string[] = [];
  for (const f of fields) {
    if (rec[f] !== undefined) {
      const v = rec[f];
      parts.push(`${f}=${typeof v === "object" ? safeJson(v) : String(v)}`);
    }
  }
  return parts;
}

/**
 * Render an error with its full stack trace and the entire `cause` chain,
 * plus any ethers-specific fields. Use this instead of `printError(String(e))`
 * so failures show *where* they happened, not just the top-level message.
 */
export function printException(e: unknown, context?: string): void {
  const prefix = context ? `${context}: ` : "";

  if (!(e instanceof Error)) {
    printError(prefix + safeJson(e));
    return;
  }

  const short =
    (e as unknown as { shortMessage?: string }).shortMessage ?? e.message;
  printError(prefix + short);

  const lines: string[] = [];
  let current: unknown = e;
  let level = 0;
  while (current instanceof Error) {
    const indent = "  ".repeat(level);
    const label = level === 0 ? "" : `${indent}caused by: `;
    lines.push(label + (current.stack ?? `${current.name}: ${current.message}`));
    for (const field of pickErrorFields(current)) {
      lines.push(`${indent}  ${field}`);
    }
    current = (current as { cause?: unknown }).cause;
    level++;
    if (level > 12) {
      lines.push(`${indent}… (cause chain truncated)`);
      break;
    }
  }
  if (current !== undefined && !(current instanceof Error)) {
    lines.push(`${"  ".repeat(level)}caused by: ${safeJson(current)}`);
  }

  console.error(chalk.dim(lines.join("\n")));
}

export function printInfo(msg: string): void {
  console.log(chalk.blue("ℹ") + "  " + msg);
}

export function printClaimWarning(address: string, portalUrl: string): void {
  const border = chalk.yellow("─".repeat(60));
  console.log();
  console.log(border);
  console.log(chalk.yellow.bold("  ⚠  Processor not yet claimed"));
  console.log(chalk.dim("  Address: ") + address);
  console.log();
  console.log("  This processor has not been claimed in the Nihilium");
  console.log("  portal. Visit the link below to register and claim it:");
  console.log();
  console.log("  " + chalk.cyan.underline(`${portalUrl}/processors/claim?address=${address}`));
  console.log(border);
  console.log();
}

type SecretDestination =
  | { kind: "clipboard"; method: string; confirmed: boolean }
  | { kind: "file"; path: string };

/** The one thing an operator must know about PROCESSOR_STORAGE_KEY, wherever the secret went. */
export function printStorageKeyWarning(): void {
  console.log(chalk.red.bold(`⚠  Back up ${STORAGE_KEY_ENV} now, somewhere that survives this machine.`));
  console.log(chalk.red("   If it is lost, every package this processor ever issued is unrecoverable:"));
  console.log(chalk.red("   nothing sealed through this processor can be unsealed again. There is no recovery."));
  console.log(chalk.dim("   Never replace the storage key of a processor that has already issued packages."));
}

/**
 * Report freshly generated key-service secrets.
 *
 * Only the names are printed. The values left this process through the
 * clipboard (or a 0600 file) precisely so they stay out of terminal
 * scrollback and shell logs — do not add them to this output.
 */
export function printGeneratedSecrets(secrets: GeneratedSecret[], destination: SecretDestination): void {
  const names = secrets.map((s) => s.name);
  const one = secrets.length === 1;
  const lines = one ? `The ${names[0]}=… line` : "The NAME=value lines";

  console.log();
  console.log(chalk.bold(`Generated ${names.join(" and ")}`) + chalk.dim("  (32 random bytes each, hex)"));
  console.log();

  if (destination.kind === "file") {
    printSuccess(`${lines} ${one ? "was" : "were"} written to ${destination.path} (mode 0600).`);
    console.log();
    console.log(chalk.yellow(`⚠  The secret${one ? " was" : "s were"} not printed and exist${one ? "s" : ""} only in that file.`));
    console.log(chalk.dim(`   Move the line${one ? "" : "s"} into the .env of your processor node, then delete the file.`));
  } else {
    if (destination.confirmed) {
      printSuccess(`${lines} ${one ? "was" : "were"} copied to the clipboard via ${destination.method}.`);
    } else {
      printInfo(
        `${lines} ${one ? "was" : "were"} sent to the clipboard via ${destination.method} — ` +
          `verify the paste worked, as not every terminal honours it.`,
      );
    }
    console.log();
    console.log(chalk.yellow(`⚠  The secret${one ? " was" : "s were"} not printed and ${one ? "is" : "are"} not stored anywhere else.`));
    console.log(chalk.dim(`   Paste ${one ? "it" : "them"} now into the .env of your processor node.`));
    console.log(chalk.dim("   Clear your clipboard afterwards — it is readable by other apps."));
  }

  if (names.includes(STORAGE_KEY_ENV)) {
    console.log();
    printStorageKeyWarning();
  }

  console.log();
  console.log(chalk.dim("   Then start the processor node and register the hybrid key it derives from the seed:"));
  console.log(chalk.dim("     registry-manager processor register"));
}

export interface RegistryStakeListRow {
  kind: "Processor" | "Datastream";
  address: string;
  /** For a datastream: the IDataStream contract the operator registered. */
  contract?: string;
  name: string;
  active: boolean;
  gracePeriodSeconds: bigint;
  pendingGracePeriodSeconds: bigint;
  token: string;
  activeStake: bigint;
  pendingRemovalAmount: bigint;
  withdrawableAt: bigint;
}

export function printRegistryStakeList(rows: RegistryStakeListRow[]): void {
  if (rows.length === 0) {
    console.log(chalk.dim("No processors or datastreams found."));
    return;
  }

  const t = new Table({
    head: [
      chalk.cyan("Type"),
      chalk.cyan("Address"),
      chalk.cyan("Contract"),
      chalk.cyan("Name"),
      chalk.cyan("State"),
      chalk.cyan("Grace"),
      chalk.cyan("Pending Grace"),
      chalk.cyan("Token"),
      chalk.cyan("Active Stake"),
      chalk.cyan("Pending Removal"),
      chalk.cyan("Withdrawable @"),
    ],
    style: { head: [], border: [] },
  });

  for (const r of rows) {
    const state = r.active ? chalk.green("active") : chalk.red("inactive");
    const token = r.token === ZeroAddress ? "ETH" : shortHex(r.token, 6);
    const activeStake = formatToken(r.activeStake, r.token);
    const pending = r.pendingRemovalAmount > 0n
      ? formatToken(r.pendingRemovalAmount, r.token)
      : chalk.dim("—");
    const withdrawable = formatWithdrawableAt(r.withdrawableAt);

    t.push([
      r.kind,
      shortHex(r.address, 8),
      r.contract ? shortHex(r.contract, 8) : chalk.dim("—"),
      r.name || chalk.dim("—"),
      state,
      formatDuration(r.gracePeriodSeconds),
      r.pendingGracePeriodSeconds > 0n ? formatDuration(r.pendingGracePeriodSeconds) : chalk.dim("—"),
      token,
      activeStake,
      pending,
      withdrawable,
    ]);
  }

  console.log(t.toString());
}
