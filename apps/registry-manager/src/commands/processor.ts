/**
 * Processor registry subcommands
 *
 * Yargs module exported as { command, describe, builder, handler }.
 * All business logic is delegated to src/lib/processor.ts; all terminal
 * output goes through src/ui/.
 *
 * Commands:
 *   processor status
 *   processor register
 *   processor metadata update
 *   processor keys list
 *   processor keys sync
 *   processor keys deactivate <keyId>
 *   processor keys generate
 *   processor stake list
 *   processor stake add <token> <amount>
 *   processor stake signal <token> <amount>
 *   processor stake finalize <token>
 */

import type { Argv } from "yargs";
import { parseEther, ZeroAddress, Wallet } from "ethers";
import { getProcessorConfig, getNihiliumApiUrl, getNihiliumPortalUrl } from "../config";
import * as lib from "../lib/processor";
import { fetchProcessorClaimStatus } from "../lib/nihilium-api";
import {
  generateProcessorSecrets,
  generateSigningSeed,
  generateStorageKey,
  formatSecretsForEnv,
  writeSecretsToFile,
} from "../lib/keygen";
import { copyToClipboard } from "../lib/clipboard";
import {
  printProcessorStatus,
  printKeyTable,
  printKeyExposureCheck,
  printHybridKeyPlan,
  printGeneratedSecrets,
  printStakeTable,
  printSpinner,
  printSuccess,
  printError,
  printException,
  printInfo,
  printClaimWarning,
} from "../ui/output";
import {
  confirmStakeAdd,
  confirmStakeSignal,
  confirmStakeFinalize,
  confirmDeactivateKey,
  confirmReplaceKey,
  confirmMetadataUpdate,
} from "../ui/confirm";

// ---------------------------------------------------------------------------
// Top-level module export consumed by yargs .command(require(...))
// ---------------------------------------------------------------------------

export const command  = "processor <action>";
export const describe = "Manage your processor registry entry";

export function builder(yargs: Argv): Argv {
  return yargs
    .command(statusCmd)
    .command(registerCmd)
    .command(metadataCmd)
    .command(keysCmd)
    .command(stakeCmd)
    .demandCommand(1, "Specify an action: status | register | metadata | keys | stake")
    .strict();
}

// eslint-disable-next-line @typescript-eslint/no-unused-vars
export async function handler(_argv: unknown): Promise<void> {
  // handled by subcommands
}

// ---------------------------------------------------------------------------
// processor status
// ---------------------------------------------------------------------------

const statusCmd = {
  command:  "status",
  describe: "Show registration status, metadata, hybrid key, and stake",
  handler:  async () => {
    const cfg = getProcessorConfig();
    const address = new Wallet(cfg.ethPrivateKey).address;
    const stop = printSpinner("Fetching on-chain state…");
    try {
      const [info, stakes, claimStatus] = await Promise.all([
        lib.getProcessorStatus(cfg),
        lib.getStakes(cfg),
        fetchProcessorClaimStatus(getNihiliumApiUrl(), address),
      ]);
      stop();
      printProcessorStatus(info, stakes, claimStatus?.claimed ?? null);
      if (claimStatus !== null && !claimStatus.claimed) {
        printClaimWarning(address, getNihiliumPortalUrl());
      }
    } catch (e) {
      stop();
      printException(e);
      process.exit(1);
    }
  },
};

// ---------------------------------------------------------------------------
// processor register
// ---------------------------------------------------------------------------

const registerCmd = {
  command:  "register",
  describe: "Register this processor and the hybrid key its node serves at /identity (idempotent)",
  handler:  async () => {
    const cfg = getProcessorConfig();
    const address = new Wallet(cfg.ethPrivateKey).address;

    // The portal claim status is informational only — it must not gate on-chain
    // registration. Warn if unclaimed, but still register with the contract.
    const claimStatus = await fetchProcessorClaimStatus(getNihiliumApiUrl(), address);
    if (claimStatus !== null && !claimStatus.claimed) {
      printClaimWarning(address, getNihiliumPortalUrl());
    }

    // The key is resolved and checked before anything is sent: a node that runs as another
    // address or chain must not get its key registered under this processor.
    let stop = printSpinner("Checking the node's /identity…");
    let plan: lib.HybridKeyPlan;
    try {
      plan = await lib.planHybridKey(cfg);
      stop();
    } catch (e) {
      stop();
      printException(e, "Registration refused");
      process.exit(1);
    }
    printHybridKeyPlan(plan);

    if (plan.action === "replace") {
      const ok = await confirmReplaceKey(plan.info.activeKeyId!, plan.key!.keyId);
      if (!ok) { printInfo("Aborted."); return; }
    }

    stop = printSpinner("Registering processor…");
    try {
      await lib.registerProcessor(cfg, plan);
      stop();
      if (plan.key === null) {
        printSuccess("Processor registered, without a hybrid key.");
        printInfo(
          "Clients cannot use this processor until its hybrid key is registered. Start the node " +
            "(PROCESSOR_URL must reach it) and run `registry-manager processor keys sync`.",
        );
      } else if (plan.action === "current") {
        printSuccess("Processor registered; its hybrid key was already current.");
      } else {
        printSuccess(`Processor registered with hybrid key ${plan.key.keyId}.`);
      }
    } catch (e) {
      stop();
      printException(e, "Registration failed");
      process.exit(1);
    }
  },
};

// ---------------------------------------------------------------------------
// processor metadata
// ---------------------------------------------------------------------------

const metadataUpdateCmd = {
  command:  "update",
  describe: "Update on-chain metadata from configured env vars",
  handler:  async () => {
    const cfg = getProcessorConfig();

    const ok = await confirmMetadataUpdate(cfg.metadata);
    if (!ok) { printInfo("Aborted."); return; }

    const stop = printSpinner("Updating metadata…");
    try {
      await lib.updateProcessorMetadata(cfg, cfg.metadata);
      stop();
      printSuccess("Processor metadata updated.");
    } catch (e) {
      stop();
      printException(e);
      process.exit(1);
    }
  },
};

const metadataCmd = {
  command:  "metadata <action>",
  describe: "Update registry metadata",
  builder:  (y: Argv) =>
    y
      .command(metadataUpdateCmd)
      .demandCommand(1, "Specify an action: update")
      .strict(),
  handler: () => undefined,
};

// ---------------------------------------------------------------------------
// processor keys
// ---------------------------------------------------------------------------

const keysListCmd = {
  command:  "list",
  describe: "List the current hybrid key and check it against the node's /identity",
  builder:  (y: Argv) =>
    y.option("all", {
      alias:   "a",
      type:    "boolean",
      default: false,
      describe: "Show retired keys too",
    }),
  handler: async (argv: { all: boolean }) => {
    const cfg = getProcessorConfig();
    const stop = printSpinner("Loading keys and verifying /identity…");
    try {
      const report = await lib.getKeysWithExposureCheck(cfg, argv.all);
      stop();
      if (report.keys.length === 0) {
        printInfo(argv.all ? "No keys registered." : "No active key found.");
      } else {
        // Only render the "Served" column when the endpoint was reachable.
        printKeyTable(report.keys, report.identity?.hybridKeyId);
      }
      printKeyExposureCheck(report);
    } catch (e) {
      stop();
      printException(e);
      process.exit(1);
    }
  },
};

const keysDeactivateCmd = {
  command:  "deactivate <keyId>",
  describe: "Retire a hybrid key without replacing it",
  builder:  (y: Argv) =>
    y.positional("keyId", { type: "string", describe: "bytes32 key ID (0x…)" }),
  handler: async (argv: { keyId: string | undefined }) => {
    const keyId = argv.keyId!;
    const cfg = getProcessorConfig();
    const ok = await confirmDeactivateKey(keyId);
    if (!ok) { printInfo("Aborted."); return; }
    const stop = printSpinner("Deactivating key…");
    try {
      await lib.deactivateKey(cfg, keyId);
      stop();
      printSuccess(`Key ${keyId} deactivated.`);
    } catch (e) {
      stop();
      printException(e);
      process.exit(1);
    }
  },
};

const keysSyncCmd = {
  command:  "sync",
  describe: "Register the hybrid key the node serves at /identity as the current key (retires the previous one)",
  handler: async () => {
    const cfg = getProcessorConfig();
    let stop = printSpinner("Checking the node's /identity…");
    let plan: lib.HybridKeyPlan;
    try {
      plan = await lib.planHybridKey(cfg);
      stop();
    } catch (e) {
      stop();
      printException(e, "Key sync refused");
      process.exit(1);
    }

    if (!plan.info.isActive) {
      printError("This processor is not registered. Run `registry-manager processor register` first.");
      process.exit(1);
    }

    printHybridKeyPlan(plan);
    if (plan.key === null) {
      printError(
        "Nothing was sent. Start the node (PROCESSOR_URL must reach it), or set " +
          "PROCESSOR_HYBRID_VERIFYING_KEY to the hybrid_verifying_key it reports.",
      );
      process.exit(1);
    }
    if (plan.action === "current") {
      printSuccess("The on-chain hybrid key is already current. Nothing was sent.");
      return;
    }
    if (plan.action === "replace") {
      const ok = await confirmReplaceKey(plan.info.activeKeyId!, plan.key.keyId);
      if (!ok) { printInfo("Aborted."); return; }
    }

    stop = printSpinner("Registering hybrid key…");
    try {
      const keyId = await lib.syncHybridKey(cfg, plan);
      stop();
      printSuccess(`Hybrid key ${keyId} is now the current key.`);
    } catch (e) {
      stop();
      printException(e, "Key sync failed");
      process.exit(1);
    }
  },
};

const keysGenerateCmd = {
  command:  "generate",
  describe: "Generate PROCESSOR_SIGNING_SEED and PROCESSOR_STORAGE_KEY; the secrets go to the clipboard, never to the terminal",
  builder:  (y: Argv) =>
    y
      .option("only", {
        type:     "string",
        choices:  ["signing-seed", "storage-key"] as const,
        describe: "Generate just one of the two (e.g. a new signing seed, keeping the storage key)",
      })
      .option("out", {
        type:     "string",
        describe: "Write the secrets to this file (mode 0600) instead of the clipboard",
      }),
  handler: async (argv: { only?: "signing-seed" | "storage-key"; out?: string }) => {
    // No config is loaded here on purpose: generating secrets is the first thing a
    // new operator does, before .env has an ETH key or an RPC endpoint.
    const secrets =
      argv.only === "signing-seed" ? [generateSigningSeed()] :
      argv.only === "storage-key"  ? [generateStorageKey()] :
                                     generateProcessorSecrets();

    if (argv.out) {
      try {
        writeSecretsToFile(secrets, argv.out);
      } catch (e) {
        // The generated secrets are deliberately dropped rather than printed.
        printException(e, `Could not write ${argv.out}`);
        process.exit(1);
      }
      printGeneratedSecrets(secrets, { kind: "file", path: argv.out });
      return;
    }

    try {
      const result = await copyToClipboard(formatSecretsForEnv(secrets));
      printGeneratedSecrets(secrets, { kind: "clipboard", ...result });
    } catch (e) {
      // The generated secrets are deliberately dropped rather than printed.
      printException(e, "Could not copy the secrets to the clipboard");
      printInfo("Nothing was printed or saved — re-run with --out <file> to write the secrets to disk instead.");
      process.exit(1);
    }
  },
};

const keysCmd = {
  command:  "keys <action>",
  describe: "Manage the processor's hybrid key",
  builder:  (y: Argv) =>
    y
      .command(keysListCmd)
      .command(keysSyncCmd)
      .command(keysDeactivateCmd)
      .command(keysGenerateCmd)
      .demandCommand(1, "Specify an action: list | sync | deactivate | generate")
      .strict(),
  handler: () => undefined,
};

// ---------------------------------------------------------------------------
// processor stake
// ---------------------------------------------------------------------------

const stakeListCmd = {
  command:  "list",
  describe: "List stake for ETH and all allowed tokens",
  handler:  async () => {
    const cfg = getProcessorConfig();
    const stop = printSpinner("Loading stake…");
    try {
      const rows = await lib.getStakes(cfg);
      stop();
      printStakeTable(rows);
    } catch (e) {
      stop();
      printException(e);
      process.exit(1);
    }
  },
};

const stakeAddCmd = {
  command:  "add [token] <amount>",
  describe: "Deposit stake.  token defaults to ETH (0x000…)",
  builder:  (y: Argv) =>
    y
      .positional("token", {
        type:     "string",
        default:  ZeroAddress,
        describe: "ERC-20 address or omit / 0x000… for ETH",
      })
      .positional("amount", {
        type:     "string",
        describe: 'Amount: use ether units for ETH (e.g. "1.5") or raw units for ERC-20',
      }),
  handler: async (argv: { token: string | undefined; amount: string | undefined }) => {
    const cfg   = getProcessorConfig();
    const token = argv.token ?? ZeroAddress;
    const raw   = argv.amount!;
    const amount =
      token === ZeroAddress ? parseEther(raw) : BigInt(raw);

    const ok = await confirmStakeAdd(token, amount);
    if (!ok) { printInfo("Aborted."); return; }

    const stop = printSpinner("Submitting transaction…");
    try {
      await lib.addStake(cfg, token, amount);
      stop();
      printSuccess("Stake deposited.");
    } catch (e) {
      stop();
      printException(e);
      process.exit(1);
    }
  },
};

const stakeSignalCmd = {
  command:  "signal [token] <amount>",
  describe: "Signal intent to remove stake (starts grace period)",
  builder:  (y: Argv) =>
    y
      .positional("token", {
        type:     "string",
        default:  ZeroAddress,
        describe: "ERC-20 address or omit for ETH",
      })
      .positional("amount", { type: "string", describe: "Amount to remove" }),
  handler: async (argv: { token: string | undefined; amount: string | undefined }) => {
    const cfg   = getProcessorConfig();
    const token = argv.token ?? ZeroAddress;
    const raw   = argv.amount!;
    const amount =
      token === ZeroAddress ? parseEther(raw) : BigInt(raw);

    const ok = await confirmStakeSignal(token, amount);
    if (!ok) { printInfo("Aborted."); return; }

    const stop = printSpinner("Submitting transaction…");
    try {
      await lib.signalStakeRemoval(cfg, token, amount);
      stop();
      printSuccess("Stake removal signalled. Wait for grace period, then run `stake finalize`.");
    } catch (e) {
      stop();
      printException(e);
      process.exit(1);
    }
  },
};

const stakeFinalizeCmd = {
  command:  "finalize [token]",
  describe: "Withdraw a pending stake removal after the grace period",
  builder:  (y: Argv) =>
    y.positional("token", {
      type:     "string",
      default:  ZeroAddress,
      describe: "ERC-20 address or omit for ETH",
    }),
  handler: async (argv: { token: string }) => {
    const cfg   = getProcessorConfig();
    const token = argv.token ?? ZeroAddress;

    // Fetch the pending amount for the confirmation message
    let amount = 0n;
    try {
      const rows = await lib.getStakes(cfg);
      amount = rows.find((r) => r.token.toLowerCase() === token.toLowerCase())?.pending?.amount ?? 0n;
    } catch { /* continue even if lookup fails */ }

    const ok = await confirmStakeFinalize(token, amount);
    if (!ok) { printInfo("Aborted."); return; }

    const stop = printSpinner("Submitting transaction…");
    try {
      await lib.finalizeStakeRemoval(cfg, token);
      stop();
      printSuccess("Stake withdrawn.");
    } catch (e) {
      stop();
      printException(e);
      process.exit(1);
    }
  },
};

const stakeCmd = {
  command:  "stake <action>",
  describe: "Manage staked tokens",
  builder:  (y: Argv) =>
    y
      .command(stakeListCmd)
      .command(stakeAddCmd)
      .command(stakeSignalCmd)
      .command(stakeFinalizeCmd)
      .demandCommand(1, "Specify an action: list | add | signal | finalize")
      .strict(),
  handler: () => undefined,
};
