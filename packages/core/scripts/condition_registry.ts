#!/usr/bin/env ts-node
/**
 * condition_registry -- inspect and sync the on-chain ConditionVerifierRegistry.
 *
 * The registry (packages/registry/contracts/src/ConditionVerifierRegistry.sol) lists every contract
 * a processor needs to evaluate unseal conditions, and says explicitly how to treat each one:
 * CONDITION or DEPENDENCY, PURE (code only) or VIEW (reads the storage of declared stateDeps).
 * Nothing in deploy_static.ts registers anything -- a fresh registry is empty. This script is that
 * step, in the same shape as zkpassport_verifiers.mjs:
 *
 *   ts-node scripts/condition_registry.ts status          # our contracts, diffed against the registry
 *   ts-node scripts/condition_registry.ts sync            # dry run of the transactions to send
 *   ts-node scripts/condition_registry.ts sync --apply    # actually send them (committee key, see below)
 *   ts-node scripts/condition_registry.ts sync --calldata > sync.sh   # unsigned: sign them elsewhere
 *
 * SIGNING
 *   Only the registry committee can write. --apply signs with $COMMITTEE_PRIVATE_KEY, falling back to
 *   $PRIVATE_KEY (in .env.sepolia that is the core deploy wallet, which is not the committee). When the
 *   committee key should not live in an env file (hardware wallet, foundry keystore), use --calldata:
 *   it writes a bash script of `cast send` calls, in dependency order, to stdout, and runs nothing:
 *     SIGNER="--ledger" bash sync.sh            # or "--account <keystore name>", or "--interactive"
 *
 * WHAT GETS REGISTERED
 *   Every name in deployed-contracts-<chain>.json and known_deployed_contracts-<chain>.json, as
 *   classified in static_contracts.ts (REGISTRY_CLASSIFICATION). Aliases (ALIAS_NAMES) become
 *   setAlias calls; REGISTRY_SKIPPED names (datastreams, legacy) are reported and left out. A name
 *   in neither is an error: that is how a new verifier would otherwise never get registered.
 *
 * Options:
 *   --env <file>        env file to load, relative to packages/core (default: .env)
 *   --chain <id>        chain id (default: 11155111)
 *   --rpc <url>         JSON-RPC endpoint (default: $RPC_URL, else $SEPOLIA_RPC_URL on Sepolia, else chain_config.json,
 *                       else http://127.0.0.1:8545 on 31337)
 *   --registry <addr>   the ConditionVerifierRegistry (default: $CONDITION_VERIFIER_REGISTRY_ADDRESS,
 *                       else ConditionVerifierRegistry in packages/registry/deployments-<chain>.json)
 *   --send-rpc <url>    endpoint for sending transactions (default: --rpc)
 *   --wait-ms <n>       how long to wait for each transaction to be mined (default 180000)
 *   --deregister-stale  also deregister active entries that are no longer in our files
 *   --calldata          print the transactions as a `cast send` script instead of sending them
 *   --json              machine-readable output
 */

import fs from "node:fs";
import path from "node:path";
import { ethers } from "ethers";
import dotenv from "dotenv";
import {
    VERIFIER_CONFIGS, PROXY_CONFIGS, ALIAS_NAMES,
    REGISTRY_CLASSIFICATION, REGISTRY_SKIPPED, RegistryClass,
} from "./static_contracts";

const HERE = __dirname;
/** Package root, so paths do not depend on where the script was invoked from. */
const PACKAGE_ROOT = path.join(HERE, "..");

// ---------------------------------------------------------------------------------- arg parsing

const argv = process.argv.slice(2);
const command = (argv[0] && !argv[0].startsWith("--")) ? argv.shift()! : "status";
const flag = (name: string, fallback?: string): string | undefined => {
    const i = argv.indexOf(`--${name}`);
    return i === -1 ? fallback : argv[i + 1];
};
const has = (name: string) => argv.includes(`--${name}`);

// dotenv does not overwrite variables that are already set, so the repo's usual
// `dotenv -e .env.sepolia -- ...` wrapper still wins.
const envFile = flag("env", ".env")!;
const envPath = path.resolve(PACKAGE_ROOT, envFile);
const envResult = dotenv.config({ path: envPath });

const CHAIN = Number(flag("chain", "11155111"));

/** Fallback RPC: the chain's entry in scripts/chain_config.json (what deploy_static uses). */
function chainConfigUrl(chainId: number): string | undefined {
    try {
        const cfg = JSON.parse(fs.readFileSync(path.join(PACKAGE_ROOT, "scripts", "chain_config.json"), "utf8"));
        return (Object.values(cfg) as { url: string; chainId: number }[]).find(c => c.chainId === chainId)?.url;
    } catch { return undefined; }
}
const RPC = flag("rpc",
    process.env.RPC_URL
    || (CHAIN === 11155111 ? process.env.SEPOLIA_RPC_URL : undefined)
    || (CHAIN === 31337 ? "http://127.0.0.1:8545" : undefined)
    || chainConfigUrl(CHAIN));
const JSON_OUT = has("json");
const APPLY = has("apply");
const CALLDATA = has("calldata");
const DEREGISTER_STALE = has("deregister-stale");
const WAIT_MS = Number(flag("wait-ms", "180000"));

/** Keys exposed in git history (memory: leaked deploy keys). Never sign registry txs with them. */
const LEAKED_ADDRESSES = new Set([
    "0x91b24a8c70dc2cfc5fa26288f127b8bbdc09f224",
    "0x39a096e190d9e7a6ffe9f886ccf889e0284096be",
]);

const ROLE = { condition: 0, dependency: 1 } as const;
const KIND = { pure: 0, view: 1 } as const;
const ROLE_NAME = ["condition", "dependency"] as const;
const KIND_NAME = ["pure", "view"] as const;

const REGISTRY_ABI = [
    "function committee() view returns (address)",
    "function getAllEntries() view returns (address[])",
    "function getEntry(address) view returns (tuple(bool active, uint8 role, uint8 kind, bytes32 codeHash, address[] stateDeps, string name, string description))",
    "function addressOf(string) view returns (address)",
    "function register(address addr, uint8 role, uint8 kind, address[] stateDeps, string name, string description)",
    "function deregister(address addr)",
    "function setAlias(string name, address addr)",
];

// With --calldata, stdout is the generated script, so the human-readable report goes to stderr.
const log = (...a: unknown[]) => { if (!JSON_OUT) (CALLDATA ? console.error : console.log)(...a); };

const readJson = (file: string): any => {
    const p = path.resolve(HERE, file);
    return fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, "utf8")) : null;
};

/**
 * Retry a read a few times with backoff. Public RPCs answer a burst of eth_calls with errors that
 * carry no revert data even for getters that exist, so one failed read must not end the run.
 */
async function retry<T>(fn: () => Promise<T>, tries = 5): Promise<T> {
    for (let i = 1; ; i++) {
        try {
            return await fn();
        } catch (e) {
            if (i >= tries) throw e;
            await new Promise((r) => setTimeout(r, 400 * i));
        }
    }
}

const lc = (a: string) => a.toLowerCase();
const short = (a: string) => `${a.slice(0, 8)}…${a.slice(-4)}`;

// ----------------------------------------------------------------------------- our wanted set

type Wanted = RegistryClass & {
    name: string;
    address: string;
    /** stateDeps resolved to addresses, in declaration order. */
    depAddresses: string[];
};

type Alias = { name: string; target: string; targetName: string };

type WantedSet = {
    entries: Wanted[];
    aliases: Alias[];
    skipped: { name: string; address: string; reason: string }[];
};

/**
 * Every deployed or known name on this chain, classified. Throws on anything unclassified, on a
 * dependency that does not resolve on this chain, and on two canonical names sharing an address.
 */
function buildWanted(): WantedSet {
    // A config that is not classified would be deployed but never registered, on every chain.
    const configNames = [...VERIFIER_CONFIGS, ...PROXY_CONFIGS].map((c) => c.name);
    const unclassifiedConfigs = configNames.filter(
        (n) => !(n in REGISTRY_CLASSIFICATION) && !(n in REGISTRY_SKIPPED));
    if (unclassifiedConfigs.length) {
        throw new Error(
            `static_contracts.ts: ${unclassifiedConfigs.join(", ")} not in REGISTRY_CLASSIFICATION ` +
            `or REGISTRY_SKIPPED. Classify every verifier before registering.`);
    }

    const deployed = readJson(`deployed-contracts-${CHAIN}.json`) ?? {};
    const known = readJson(`known_deployed_contracts-${CHAIN}.json`) ?? {};
    const addressOf = new Map<string, string>();
    for (const [name, v] of Object.entries<any>(deployed)) addressOf.set(name, ethers.getAddress(v.address));
    for (const [name, v] of Object.entries<any>(known)) addressOf.set(name, ethers.getAddress(v));

    const aliasTarget = new Map<string, string>();
    for (const p of PROXY_CONFIGS) for (const a of p.aliases ?? []) aliasTarget.set(a, p.name);

    const set: WantedSet = { entries: [], aliases: [], skipped: [] };
    const unclassified: string[] = [];
    for (const [name, address] of addressOf) {
        if (ALIAS_NAMES.has(name)) {
            const targetName = aliasTarget.get(name)!;
            const target = addressOf.get(targetName);
            if (!target || lc(target) !== lc(address)) {
                throw new Error(`Alias ${name} -> ${address}, but ${targetName} is ${target ?? "not deployed"}`);
            }
            set.aliases.push({ name, target, targetName });
        } else if (name in REGISTRY_SKIPPED) {
            set.skipped.push({ name, address, reason: REGISTRY_SKIPPED[name] });
        } else if (name in REGISTRY_CLASSIFICATION) {
            set.entries.push({ ...REGISTRY_CLASSIFICATION[name], name, address, depAddresses: [] });
        } else {
            unclassified.push(name);
        }
    }
    if (unclassified.length) {
        throw new Error(
            `Unclassified contract(s) on chain ${CHAIN}: ${unclassified.join(", ")}. Add them to ` +
            `REGISTRY_CLASSIFICATION or REGISTRY_SKIPPED in static_contracts.ts.`);
    }

    const byName = new Map(set.entries.map((e) => [e.name, e]));
    const seen = new Map<string, string>();
    for (const e of set.entries) {
        const prior = seen.get(lc(e.address));
        if (prior) throw new Error(`${e.name} and ${prior} share address ${e.address}; make one an alias`);
        seen.set(lc(e.address), e.name);

        e.depAddresses = (e.stateDeps ?? []).map((dep) => {
            if (dep === "self") return e.address;
            const d = byName.get(dep);
            if (!d) throw new Error(`${e.name} depends on ${dep}, which is not deployed or known on chain ${CHAIN}`);
            return d.address;
        });
    }
    return set;
}

// ----------------------------------------------------------------------------------- diffing

type OnChain = {
    active: boolean;
    role: number;
    kind: number;
    codeHash: string;
    stateDeps: string[];
    name: string;
    description: string;
};

type State =
    | "OK"            // registered and identical
    | "NEW"           // not registered, or registered once and since deregistered
    | "CODE_CHANGED"  // registered, but the live code no longer matches the registered hash
    | "META_CHANGED"  // registered with a different role, kind, state deps or name
    | "NO_CODE";      // our file names an address with no code on this chain

type Row = Wanted & { state: State; liveCodeHash: string; onChain?: OnChain; detail?: string };
type StaleRow = OnChain & { address: string; replacedBy?: string };
type AliasRow = Alias & { ok: boolean; current: string };

async function readRegistry(registry: ethers.Contract): Promise<Map<string, OnChain>> {
    const all: string[] = await retry(() => registry.getAllEntries());
    const out = new Map<string, OnChain>();
    for (const addr of all) {
        const e = await retry(() => registry.getEntry(addr));
        out.set(lc(addr), {
            active: e.active,
            role: Number(e.role),
            kind: Number(e.kind),
            codeHash: e.codeHash,
            stateDeps: [...e.stateDeps].map((d: string) => ethers.getAddress(d)),
            name: e.name,
            description: e.description,
        });
    }
    return out;
}

function metaDiff(w: Wanted, c: OnChain): string | undefined {
    const diffs: string[] = [];
    if (c.role !== ROLE[w.role]) diffs.push(`role ${ROLE_NAME[c.role]} -> ${w.role}`);
    if (c.kind !== KIND[w.kind]) diffs.push(`kind ${KIND_NAME[c.kind]} -> ${w.kind}`);
    if (c.name !== w.name) diffs.push(`name ${c.name} -> ${w.name}`);
    const a = c.stateDeps.map(lc).join(",");
    const b = w.depAddresses.map(lc).join(",");
    if (a !== b) diffs.push(`stateDeps [${c.stateDeps.map(short)}] -> [${w.depAddresses.map(short)}]`);
    return diffs.length ? diffs.join("; ") : undefined;
}

async function diff(
    provider: ethers.Provider,
    registry: ethers.Contract,
    wanted: WantedSet,
): Promise<{ rows: Row[]; stale: StaleRow[]; aliases: AliasRow[] }> {
    const onChain = await readRegistry(registry);

    const rows: Row[] = [];
    for (const w of wanted.entries) {
        const code = await retry(() => provider.getCode(w.address));
        const liveCodeHash = code === "0x" ? ethers.ZeroHash : ethers.keccak256(code);
        const c = onChain.get(lc(w.address));
        let state: State;
        let detail: string | undefined;
        if (code === "0x") state = "NO_CODE";
        else if (!c || !c.active) {
            state = "NEW";
            if (c) detail = "previously registered, deregistered since";
        } else if (c.codeHash !== liveCodeHash) state = "CODE_CHANGED";
        else if ((detail = metaDiff(w, c))) state = "META_CHANGED";
        else state = "OK";
        rows.push({ ...w, state, liveCodeHash, onChain: c, detail });
    }

    // Active on-chain entries we no longer list. When one of our NEW entries carries the same name,
    // it is a redeployment: the old entry has to go first, or register() fails on "name taken".
    const ours = new Set(wanted.entries.map((w) => lc(w.address)));
    const newByName = new Map(rows.filter((r) => r.state === "NEW").map((r) => [r.name, r.address]));
    const stale: StaleRow[] = [];
    for (const [addr, c] of onChain) {
        if (!c.active || ours.has(addr)) continue;
        stale.push({ ...c, address: ethers.getAddress(addr), replacedBy: newByName.get(c.name) });
    }

    const aliases: AliasRow[] = [];
    for (const a of wanted.aliases) {
        const current: string = await retry(() => registry.addressOf(a.name));
        aliases.push({ ...a, current, ok: lc(current) === lc(a.target) });
    }
    return { rows, stale, aliases };
}

// ----------------------------------------------------------------------------------- planning

type Action = {
    label: string;
    method: "register" | "deregister" | "setAlias";
    args: unknown[];
    /** Read-only check that the action's effect is already on chain (for retry after a timeout). */
    done: (registry: ethers.Contract) => Promise<boolean>;
};

/**
 * Transactions in an order the contract accepts:
 *   1. deregister replaced, changed and (with --deregister-stale) stale entries
 *   2. register, dependencies before the VIEW entries that list them
 *   3. aliases, once their targets are active
 */
function plan(rows: Row[], stale: StaleRow[], aliases: AliasRow[]): Action[] {
    const actions: Action[] = [];
    const isActive = (addr: string) => async (r: ethers.Contract) => (await r.getEntry(addr)).active;
    const isInactive = (addr: string) => async (r: ethers.Contract) => !(await r.getEntry(addr)).active;

    for (const s of stale) {
        if (!s.replacedBy && !DEREGISTER_STALE) continue;
        const why = s.replacedBy ? `replaced by ${s.replacedBy}` : "stale";
        actions.push({ label: `deregister ${s.name} ${s.address} (${why})`, method: "deregister", args: [s.address], done: isInactive(s.address) });
    }
    for (const r of rows) {
        if (r.state !== "CODE_CHANGED" && r.state !== "META_CHANGED") continue;
        actions.push({ label: `deregister ${r.name} ${r.address} (${r.state})`, method: "deregister", args: [r.address], done: isInactive(r.address) });
    }

    // Topological order over stateDeps. A dep that is already active and staying put counts as
    // satisfied; "self" is always satisfied.
    const pending = rows.filter((r) => r.state === "NEW" || r.state === "CODE_CHANGED" || r.state === "META_CHANGED");
    const satisfied = new Set(rows.filter((r) => r.state === "OK").map((r) => lc(r.address)));
    while (pending.length) {
        const i = pending.findIndex((r) =>
            r.depAddresses.every((d) => lc(d) === lc(r.address) || satisfied.has(lc(d))));
        if (i === -1) {
            throw new Error(`Cannot order registrations; unresolved deps for ${pending.map((r) => r.name).join(", ")}`);
        }
        const r = pending.splice(i, 1)[0];
        satisfied.add(lc(r.address));
        actions.push({
            label: `register ${r.name} ${r.address} ${r.role}/${r.kind}` +
                (r.depAddresses.length ? ` deps [${r.depAddresses.map(short).join(", ")}]` : ""),
            method: "register",
            args: [r.address, ROLE[r.role], KIND[r.kind], r.depAddresses, r.name, r.description],
            done: isActive(r.address),
        });
    }

    for (const a of aliases) {
        if (a.ok) continue;
        actions.push({
            label: `setAlias ${a.name} -> ${a.targetName} ${a.target}`,
            method: "setAlias",
            args: [a.name, a.target],
            done: async (reg) => lc(await reg.addressOf(a.name)) === lc(a.target),
        });
    }
    return actions;
}

// ------------------------------------------------------------------------------------ output

function render(rows: Row[], stale: StaleRow[], aliases: AliasRow[], skipped: WantedSet["skipped"]) {
    const w = Math.max(...rows.map((r) => r.name.length), 10);
    log(`\nentries (${rows.length}):`);
    for (const r of rows) {
        const deps = r.depAddresses.length
            ? `  deps [${(r.stateDeps ?? []).join(", ")}]`
            : "";
        log(`  ${r.state.padEnd(13)} ${r.name.padEnd(w)} ${r.address}  ${r.role}/${r.kind}${deps}` +
            (r.detail ? `\n${" ".repeat(17)}${r.detail}` : ""));
    }
    if (aliases.length) {
        log(`\naliases (${aliases.length}):`);
        for (const a of aliases) {
            log(`  ${(a.ok ? "OK" : "ALIAS_MISSING").padEnd(13)} ${a.name.padEnd(w)} -> ${a.targetName}` +
                (a.ok ? "" : ` (currently ${a.current === ethers.ZeroAddress ? "unset" : a.current})`));
        }
    }
    if (stale.length) {
        log(`\non chain but not in our files (${stale.length}):`);
        for (const s of stale) {
            log(`  ${(s.replacedBy ? "REPLACED" : "STALE").padEnd(13)} ${s.name.padEnd(w)} ${s.address}` +
                (s.replacedBy ? `  -> ${s.replacedBy}` : "  (deregistered only with --deregister-stale)"));
        }
    }
    if (skipped.length) {
        log(`\nskipped (${skipped.length}):`);
        for (const s of skipped) log(`  ${"SKIPPED".padEnd(13)} ${s.name.padEnd(w)} ${s.address}  ${s.reason}`);
    }
}

// --------------------------------------------------------------------------------------- main

function resolveRegistryAddress(): string | undefined {
    const override = flag("registry") ?? process.env.CONDITION_VERIFIER_REGISTRY_ADDRESS;
    if (override) return override;
    const deployments = readJson(`../../registry/deployments-${CHAIN}.json`);
    return deployments?.ConditionVerifierRegistry?.address;
}

/**
 * The plan as a self-contained bash script of `cast send` calls. Each call waits for its receipt
 * (cast's default), so dependencies are mined before the VIEW entries that list them. cast estimates
 * gas before sending, so a revert costs nothing; it is retried with a backoff because a load-balanced
 * RPC can still answer from a block before the previous transaction.
 */
function castScript(actions: Action[], registry: ethers.Contract, registryAddress: string, committee: string): string {
    const q = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
    const lines = [
        "#!/usr/bin/env bash",
        `# ConditionVerifierRegistry ${registryAddress} on chain ${CHAIN}: ${actions.length} transaction(s).`,
        `# Generated by packages/core/scripts/condition_registry.ts sync --calldata on ${new Date().toISOString()}.`,
        `# Must be signed by the committee ${committee}. Re-run \`status\` afterwards.`,
        `#   SIGNER="--ledger" bash this.sh      (or "--account <keystore name>", or "--interactive")`,
        "set -euo pipefail",
        `RPC_URL="\${RPC_URL:-${RPC}}"`,
        `: "\${SIGNER:?set SIGNER, e.g. SIGNER=--ledger}"`,
        `REGISTRY=${registryAddress}`,
        `COMMITTEE=${committee}`,
        "",
        "# Refuse to sign as anyone but the committee.",
        `FROM=$(cast wallet address $SIGNER)`,
        `[ "$(echo "$FROM" | tr A-F a-f)" = "$(echo "$COMMITTEE" | tr A-F a-f)" ] || { echo "signer $FROM is not the committee $COMMITTEE" >&2; exit 1; }`,
        "",
        "send() {",
        "  local label=$1 data=$2",
        "  for attempt in 1 2 3; do",
        '    echo ">> $label (attempt $attempt)"',
        '    if cast send --rpc-url "$RPC_URL" $SIGNER "$REGISTRY" "$data"; then return 0; fi',
        "    sleep $((20 * attempt))",
        "  done",
        '  echo "FAILED: $label" >&2; exit 1',
        "}",
        "",
    ];
    for (const a of actions) {
        const data = registry.interface.encodeFunctionData(a.method, a.args);
        lines.push(`send ${q(a.label)} ${data}`);
    }
    lines.push("", `echo "done: ${actions.length} transaction(s)"`, "");
    return lines.join("\n");
}

async function main() {
    if (command !== "status" && command !== "sync") {
        throw new Error(`Unknown command "${command}" (status | sync)`);
    }
    if (!RPC) throw new Error(`No RPC for chain ${CHAIN}; pass --rpc or set RPC_URL`);

    log(envResult.error
        ? `env: no ${envFile} at ${envPath} (using the ambient environment)`
        : `env: loaded ${envPath}`);
    // Host only: a provider URL often carries an API key in its path or query.
    log(`chain ${CHAIN} via ${(() => { try { return new URL(RPC).host; } catch { return "(rpc)"; } })()}`);

    const wanted = buildWanted();
    if (wanted.entries.length === 0) {
        throw new Error(`Nothing to register: no deployed or known contracts for chain ${CHAIN}`);
    }

    const registryAddress = resolveRegistryAddress();
    if (!registryAddress) {
        throw new Error(
            `No ConditionVerifierRegistry for chain ${CHAIN}: pass --registry, set ` +
            `CONDITION_VERIFIER_REGISTRY_ADDRESS, or record it in packages/registry/deployments-${CHAIN}.json`);
    }
    // No request cache: ethers otherwise answers an identical request made within 250 ms from
    // memory, and on a chain that mines instantly that hands the next send a nonce already used.
    const provider = new ethers.JsonRpcProvider(RPC, CHAIN, { staticNetwork: true, cacheTimeout: -1 });
    if ((await provider.getCode(registryAddress)) === "0x") {
        throw new Error(`No contract at ${registryAddress} on chain ${CHAIN}`);
    }
    const registry = new ethers.Contract(registryAddress, REGISTRY_ABI, provider);
    const committee: string = await retry(() => registry.committee());
    log(`registry ${registryAddress} (committee ${committee})`);

    const { rows, stale, aliases } = await diff(provider, registry, wanted);
    const noCode = rows.filter((r) => r.state === "NO_CODE");
    const actions = noCode.length ? [] : plan(rows, stale, aliases);

    if (JSON_OUT) {
        console.log(JSON.stringify({
            chain: CHAIN, registry: registryAddress, committee,
            entries: rows.map(({ onChain, ...r }) => r),
            aliases, stale, skipped: wanted.skipped,
            actions: actions.map((a) => a.label),
        }, null, 2));
    } else {
        render(rows, stale, aliases, wanted.skipped);
    }

    if (noCode.length) {
        throw new Error(
            `No code at ${noCode.map((r) => `${r.name} ${r.address}`).join(", ")} -- stale deployment files?`);
    }

    if (command === "status") {
        log(actions.length
            ? `\n${actions.length} transaction(s) needed. Run \`sync\` to see them.`
            : `\nIn sync.`);
        return;
    }

    if (actions.length === 0) { log(`\nNothing to do -- the registry matches our contracts.`); return; }
    log(`\n${actions.length} transaction(s):`);
    for (const a of actions) log(`  ${a.label}`);

    if (CALLDATA) {
        if (APPLY) throw new Error("--calldata and --apply are exclusive");
        process.stdout.write(castScript(actions, registry, registryAddress, committee));
        log(`\nWrote ${actions.length} transaction(s) as a cast script to stdout. Run it with ` +
            `SIGNER="--ledger" (or --account <name>, --interactive); it signs as the committee ${committee}.`);
        return;
    }
    if (!APPLY) {
        log(`\nDry run. Re-run with --apply to send these transactions, or --calldata to sign them elsewhere.`);
        return;
    }
    const signerKey = process.env.COMMITTEE_PRIVATE_KEY || process.env.PRIVATE_KEY;
    if (!signerKey) {
        throw new Error(
            `--apply needs COMMITTEE_PRIVATE_KEY (or PRIVATE_KEY). Looked in ${envPath}` +
            `${envResult.error ? " (not found)" : " (loaded, but it sets neither)"}. ` +
            `Pass --env .env.sepolia, or use --calldata to sign with a hardware wallet or keystore.`);
    }

    const sendRpc = flag("send-rpc", RPC)!;
    const sendProvider = sendRpc === RPC ? provider : new ethers.JsonRpcProvider(sendRpc, CHAIN, { staticNetwork: true, cacheTimeout: -1 });
    const wallet = new ethers.Wallet(signerKey, sendProvider);
    if (LEAKED_ADDRESSES.has(lc(wallet.address))) {
        throw new Error(`Refusing to send from ${wallet.address}: that key is known to be compromised`);
    }
    if (lc(wallet.address) !== lc(committee)) {
        throw new Error(
            `Wallet ${wallet.address} is not the registry committee (${committee}). Set ` +
            `COMMITTEE_PRIVATE_KEY to the committee's key, or use --calldata to sign elsewhere.`);
    }
    log(`\nsending as ${wallet.address}`);
    const writable = registry.connect(wallet) as ethers.Contract;

    // The nonce is read fresh for every send, never counted locally: the Sepolia wallet may be
    // shared with other services (see zkpassport_verifiers.mjs). After a failure or timeout, the
    // outcome is decided by reading the registry before trying again.
    let ok = 0;
    for (const a of actions) {
        let done = false;
        for (let attempt = 1; attempt <= 3 && !done; attempt++) {
            // Load-balanced public RPCs (publicnode) can answer eth_call from a backend a block or
            // more behind the one that confirmed the previous tx, so a dep registered a moment ago
            // reads as missing. Back off before retrying instead of failing three times at once.
            if (attempt > 1) await new Promise((r) => setTimeout(r, 20_000 * (attempt - 1)));
            try {
                // staticCall first: a revert here must not spend a nonce.
                await writable[a.method].staticCall(...a.args);
                const nonce = await sendProvider.getTransactionCount(wallet.address, "pending");
                const tx = await writable[a.method](...a.args, { nonce });
                log(`  ${a.label}\n    tx ${tx.hash} (nonce ${nonce})`);
                await tx.wait(1, WAIT_MS);
                done = true;
            } catch (e: any) {
                if (await a.done(registry).catch(() => false)) { done = true; break; }
                log(`  ${a.label}\n    attempt ${attempt} failed: ${(e.shortMessage || e.message).slice(0, 160)}`);
            }
        }
        if (done) ok++;
        else {
            // Later actions may depend on this one (deps before VIEW entries); stop here.
            log(`  FAILED after 3 attempts; stopping.`);
            break;
        }
    }
    log(`\n${ok}/${actions.length} applied. Re-run \`status\` to confirm.`);
    if (ok !== actions.length) process.exitCode = 1;
}

main().catch((e) => { console.error(`\nerror: ${e.message}`); process.exitCode = 1; });
