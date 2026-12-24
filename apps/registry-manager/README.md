# registry-manager

CLI for managing Nihilium processor and datastream registry entries.

Published to npm as `@nihilium-pq/registry-manager`; the command is `nihilium-pq-registry` (also `registry-manager`).

## Install & run (published package)

No clone or build required — with Node.js ≥ 20 installed:

```bash
# Run without installing (downloads + caches on first use)
npx @nihilium-pq/registry-manager <command> [options]

# ...or install once, globally
npm install -g @nihilium-pq/registry-manager
nihilium-pq-registry <command> [options]
```

Configuration is read from a `.env` file in the **current working directory**
(see [Configuration](#configuration)), so run the CLI from a directory that
contains your `.env`:

```bash
npx @nihilium-pq/registry-manager init testnet   # writes .env.example (mode 0600) with fresh key-service secrets
cp .env.example .env                 # then fill it in
npx @nihilium-pq/registry-manager processor status
```

## What a processor is

A processor is two things, and this CLI manages the on-chain record of both:

- **One staked Ethereum address** (`PROCESSOR_PRIVATE_KEY`). It registers, stakes, and signs
  the commitment on every package the processor issues.
- **A key service** with a hybrid verifying key (ECDSA P-521 + ML-DSA-87). The processor node
  derives the key from `PROCESSOR_SIGNING_SEED` and reports the public half at
  `<PROCESSOR_URL>/identity`. The registry stores the key's id (`keccak256` of the encoded key)
  and publishes the key in an event. A second secret, `PROCESSOR_STORAGE_KEY`, wraps the one-time
  private keys that travel inside sealed packages.

> **Back up `PROCESSOR_STORAGE_KEY`.** If it is lost, every package the processor ever issued
> is unrecoverable: nothing sealed through it can be unsealed again. There is no recovery, and
> the key must never be replaced on a processor that has already issued packages.

The CLI never derives the hybrid key itself. It reads it from the running node and registers
it only if the node reports the address of `PROCESSOR_PRIVATE_KEY` as its `processor_id`, the
chain of `RPC_URL` as its `chain_id`, and a `hybrid_key_id` that is the hash of its
`hybrid_verifying_key`. Otherwise it refuses and sends nothing.

A datastream operator is its Ethereum address. It has no separate key.

## Local development

```bash
cd apps/registry-manager
npm install
npm run dev -- init testnet   # writes .env.example (mode 0600)
cp .env.example .env
# edit .env with your keys and addresses
```

## Configuration

All configuration is via environment variables, loaded from `.env` in the current directory.

| Variable | Required | Description |
|---|---|---|
| `RPC_URL` | yes | JSON-RPC endpoint (e.g. Arbitrum Sepolia) |
| `CHAIN_ID` | no | Chain ID, defaults to `11155111` (Sepolia). Selects the built-in registry addresses |
| `PROCESSOR_PRIVATE_KEY` | processor cmds | Ethereum private key of the staked identity |
| `PROCESSOR_CLASS` | optional | Where the hybrid key is held, as the operator states it: `guardian` (default) or `tee` |
| `PROCESSOR_PLATFORM` | optional | Enclave platform tag for `PROCESSOR_CLASS=tee` (e.g. `tdx`), at most 31 characters |
| `PROCESSOR_HYBRID_VERIFYING_KEY` | optional | The node's `hybrid_verifying_key` (2725 bytes of hex), used only when `/identity` cannot be reached |
| `PROCESSOR_REGISTRY_ADDRESS` | processor cmds | Deployed `ProcessorRegistry` contract address |
| `PROCESSOR_NAME` | optional | Human-readable name shown in the registry |
| `PROCESSOR_DESCRIPTION` | optional | |
| `PROCESSOR_URL` | optional | Public HTTPS endpoint of the node; the hybrid key is read from `<PROCESSOR_URL>/identity` |
| `PROCESSOR_TOR` | optional | Tor `.onion` endpoint |
| `PROCESSOR_GRACE_PERIOD_SECONDS` | optional | Seconds between signal and withdraw, default `86400` (1 day) |
| `DATASTREAM_PRIVATE_KEY` | datastream cmds | Ethereum private key of the operator account (the operator's whole identity) |
| `DATASTREAM_REGISTRY_ADDRESS` | datastream cmds | Deployed `DatastreamRegistry` contract address |
| `DATASTREAM_CONTRACT_ADDRESS` | datastream register only | Your deployed `IDataStream` contract |
| `DATASTREAM_NAME` | optional | |
| `DATASTREAM_DESCRIPTION` | optional | |
| `DATASTREAM_URL` | optional | |
| `DATASTREAM_TOR` | optional | |
| `DATASTREAM_GRACE_PERIOD_SECONDS` | optional | Default `43200` (12 hours) |

`*_REGISTRY_ADDRESS` can be omitted if the chain is listed in `@nihilium-pq/registry`'s built-in address book.

The CLI does not read the two key-service secrets. They belong in the `.env` of the
**processor node** (32 random bytes of hex each, with or without `0x`); `init` and
`processor keys generate` only create them:

| Variable | Read by | Description |
|---|---|---|
| `PROCESSOR_SIGNING_SEED` | processor node | Seed of the hybrid signing key. A new seed is a new key: register it with `processor keys sync` |
| `PROCESSOR_STORAGE_KEY` | processor node | Wraps the one-time private keys inside sealed packages. **If lost, every package the processor ever issued is unrecoverable** |

## Running

### Development (ts-node, no build needed)

```bash
npm run dev -- <command> [options]
# e.g.
npm run dev -- processor status
```

### Production (bundled)

`npm run build` uses esbuild to bundle the CLI and its entire dependency graph
(including the `@nihilium-pq/*` workspace packages) into a single self-contained
`dist/cli.js` with a `#!/usr/bin/env node` shebang. This is what gets published,
which is why `npx @nihilium-pq/registry-manager` needs no dependency installation.

```bash
npm run build
node dist/cli.js <command> [options]
# or, if installed globally / via `npm link`:
nihilium-pq-registry <command> [options]
```

### Publishing

`prepublishOnly` type-checks and rebuilds the bundle automatically:

```bash
npm publish            # public npm registry
# For a private registry, point npm at it, e.g.:
#   npm publish --registry https://npm.your-org.example
```

## Commands

### Setup

```
init <network> [--output <path>] [--force]
    Write an example environment file (default .env.example, mode 0600) for a
    network. PROCESSOR_SIGNING_SEED and PROCESSOR_STORAGE_KEY are generated
    into the file; they are never printed.

list [--all]
    List the configured processor and every registered datastream with stake
    and window periods, followed by the processor's standing: slashed-at,
    stake hold, current hybrid key and retired keys.
```

### Processor

```
processor status
    Show registration status (active or not), metadata, slashed-at if the
    processor was slashed, the stake hold while a case against it is open,
    the current hybrid key id with its class/platform, retired keys with
    their retirement time, and stake.

processor register
    Register this processor and the hybrid key its node serves at /identity.
    Safe to run multiple times — an already-registered processor or key is
    skipped. The node's identity is checked before anything is sent (see
    "What a processor is"); on a mismatch the command refuses. If the node
    cannot be reached and PROCESSOR_HYBRID_VERIFYING_KEY is not set, only the
    record is registered and the command says the key is still missing.

processor keys list [--all]
    Show the current hybrid key and compare its id with the hybrid_key_id the
    node reports at /identity. Pass --all to include retired keys.

processor keys sync
    Make the hybrid key the node serves at /identity the processor's current
    key. Same checks as `register`. A new key retires the previous one
    (prompts for confirmation): packages signed under the old key stay
    attributable to this processor, but a retired key can never be
    registered again.

processor keys deactivate <keyId>
    Retire a hybrid key without replacing it (prompts for confirmation).
    keyId is the 0x-prefixed bytes32 keccak256 of the encoded hybrid key.

processor keys generate [--only signing-seed|storage-key] [--out <file>]
    Generate PROCESSOR_SIGNING_SEED and PROCESSOR_STORAGE_KEY (32 random bytes
    of hex each). Nothing secret is printed — the NAME=value lines are copied
    straight to your system clipboard so they never reach the terminal,
    scrollback or shell history. Paste them into the .env of the processor
    node, start the node, then run `processor register`.

    Use --only signing-seed to rotate the signing key and keep the storage
    key. Do not generate a new storage key for a processor that has issued
    packages: without the old key they cannot be unsealed.

    Clipboard support: wl-copy, xclip or xsel on Linux, pbcopy on macOS,
    clip on Windows/WSL, with an OSC 52 terminal escape as fallback over SSH.
    On a headless box with none of those, use --out <file> to write the lines
    to a 0600 file instead. Nothing is printed if the copy fails.

processor stake list
    Show active stake and any pending removals for ETH and
    all committee-approved ERC-20 tokens.

processor stake add [token] <amount>
    Deposit stake. Omit token (or use 0x000…) for ETH.
    Amount is in ether units for ETH, raw units for ERC-20.
    Prompts for confirmation before submitting.

processor stake signal [token] <amount>
    Signal that you want to remove <amount> of stake.
    Starts the grace period. Funds are not moved yet.

processor stake finalize [token]
    Withdraw the pending removal after the grace period has elapsed.
```

### Datastream

Mirrors the processor commands, without `keys` (a datastream operator is its
Ethereum address and has no key to register), and with one addition:

```
datastream register
    Requires DATASTREAM_CONTRACT_ADDRESS to be set — this is the
    address of your deployed IDataStream contract that the operator
    entry points to. An operator holds exactly one contract, and a
    contract can belong to one operator only: re-running with the same
    contract is a no-op, while a different contract, a contract another
    operator already registered, or an address without code is refused
    before any transaction is sent.
```

The other datastream commands read the operator's contract from the chain and
do not need DATASTREAM_CONTRACT_ADDRESS. `list` enumerates every registered
datastream (with its contract) read-only, without DATASTREAM_PRIVATE_KEY.

All other `datastream` subcommands (`status`, `metadata update`,
`stake list/add/signal/finalize`) work identically to their processor counterparts.

## Typical workflows

### First-time registration

```bash
# 1. Create the environment file; it holds fresh key-service secrets
npm run dev -- init testnet && cp .env.example .env
# 2. Fill in PROCESSOR_PRIVATE_KEY, PROCESSOR_URL, ...; back up PROCESSOR_STORAGE_KEY
# 3. Start the processor node with the same PROCESSOR_PRIVATE_KEY,
#    PROCESSOR_SIGNING_SEED and PROCESSOR_STORAGE_KEY, reachable at PROCESSOR_URL
# 4. Register the processor and the hybrid key the node serves
npm run dev -- processor register
# 5. Verify
npm run dev -- processor status
npm run dev -- processor keys list
```

### Rotating the hybrid signing key

```bash
# New seed only: the storage key stays (see the warning above)
npm run dev -- processor keys generate --only signing-seed

# Paste the PROCESSOR_SIGNING_SEED line into the node's .env and restart the node,
# then register the key it now serves. The previous key is retired.
npm run dev -- processor keys sync
```

### Staking

```bash
# Deposit 2 ETH
npm run dev -- processor stake add 2.0

# Later: begin removal of 1 ETH (grace period starts now)
npm run dev -- processor stake signal 1.0

# After grace period has passed:
npm run dev -- processor stake finalize
```

### Staking an ERC-20

```bash
# List what tokens are allowed
npm run dev -- processor stake list

# Deposit 1000 tokens (raw units)
npm run dev -- processor stake add 0xTokenAddress 1000

# The CLI will request ERC-20 approval automatically before depositing.
```

## Architecture

The app has three layers, making it straightforward to promote to a web dashboard later:

```
src/lib/       — pure async functions, zero terminal I/O (reusable by Express routes)
src/commands/  — yargs handlers: call lib, pass results to ui/
src/ui/        — all chalk / cli-table3 / inquirer code in one place
```

To plug the same business logic into an Express API, import functions from `src/lib/` directly and skip the `src/ui/` layer.
