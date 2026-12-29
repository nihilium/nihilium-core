

# DISCLAIMER
This repo is a product of almost 7 years of trial and error and thus has artifacts of such endeavour.
- some namings are still odd due to a history of concept changes
- some tests are not working or hold old code reference
- not every package works outright
- Release 2.0 moved the proof system from BN254 to BLS12-381. The current branch replaces the sealing construction (opening proof, homomorphic encryption, combinatorial threshold) with one-time P-521 + ML-KEM-1024 keys per seal (see *Cryptography* below); seals of earlier versions cannot be opened by it.


However, it does show the code that produces the results from the paper. 
If you want a walkthrough, contact us, we are actively looking for capable people willing to solve a big problem.


What still needs to be done:
- Deployment: this version is deployed on Sepolia only (`packages/core/scripts/deployed-contracts-11155111.json`, `packages/registry/deployments-11155111.json`). The committee still has to register the new `OpeningVerifier` in the condition verifier registry; until then the slashing contract refuses every replay, so no processor should stake. No processor is registered in the new processor registry yet. The other public networks carry the previous protocol version (2.x).
- Key persistence for processors that hold their keys in an enclave. Until then the enclave's key routes are for development builds only.
- A watcher in the processor service that answers slashing cases by itself (today an operator answers through `SlashingClient`).
- Massive cleanup

A demo application (password recovery) using the protocol can be found here:
https://recovery.nihilium.io

# Manual relevant locations

The seal cryptography (one-time P-521 + ML-KEM-1024 keys per seal) can be found in: /apps/tee-verifier/crates/seal-crypto (wasm wrapper: /packages/seal-crypto)

The opening of a seal is checked on-chain by: /packages/core/contracts/proofs/OpeningVerifier.sol

Starting point for full circle test is: /packages/core/test/full.test.ts

Starting point for the dispute path (wrong release, forced execution, early release) is: /packages/registry/test/disputes.anvil.ts

# Nihilium Core

Conditional release of secrets. A client seals a secret to a set of staked processors so that chosen groups of them (any k of n, or any structure the client lists) can release it once conditions hold that are checked on-chain: a time, a proof of identity, a reply to an email, or any chain of verifier contracts the client composes. A processor never learns what it holds or for whom, and an unseal attempt is visible on-chain before any key moves.

For each seal a processor makes a fresh pair of one-time keys (P-521 and ML-KEM-1024, so the seal stays confidential if either the curve or the lattice assumption fails), binds them to the hash of the client's conditions, and signs the result. At unsealing it releases the private halves, but only after it has replayed the client's condition path against the chain. Releasing early, releasing wrong keys, and refusing are each punishable from on-chain evidence. Processors can keep their keys in an enclave that verifies the chain itself.

## Cryptography

| | |
|---|---|
| Proof system | Groth16 on **BLS12-381**, arkworks end to end (`packages/groth16-ark`): setup, keys, proving (wasm, single- and multi-threaded), verification, Solidity verifier generation. Circom is used only as the compiler. |
| On-chain verification | EIP-2537 BLS12-381 precompiles (Prague). Every target chain must have them; `deploy_static.ts` checks before deploying. |
| Curve in circuits | **Bandersnatch** (twisted Edwards over the BLS12-381 scalar field) remains only as a circuit gadget, used by the Groth16 smoke-test circuit. No key of the protocol lives on it. |
| Hash | **Poseidon2**, HorizenLabs BLS12-381 instance (t = 3), in the `p2-sponge-v1` sponge with a domain id per use |
| Sealing | One-time P-521 + ML-KEM-1024 keys per seal, hybrid-signed packages (Rust crate `nihilium-seal`, `apps/tee-verifier/crates/seal-crypto`; wasm in `packages/seal-crypto`) |
| Registry keys | A processor is a staked Ethereum address plus the hybrid verifying key (ECDSA P-521 + ML-DSA-87) of its key service; the registry stores the key's id, `keccak256` of the encoded key (`packages/registry`). A datastream operator is its Ethereum address. No key of the protocol is on Bandersnatch |
| Off-chain implementation | Rust (`packages/seal-crypto`, `packages/crypto-rs`), compiled to wasm for Node and browsers |
| Parameters | One registry under `params/`; `nihilium-codegen` generates the Rust, circom, Solidity and TypeScript constants from it. `params/README.md` describes how to switch parameters repo-wide. |

The ZKEmail and ZKPassport integrations use their upstream circuits, which stay on BN254.

The circuit keys in the repository come from a deterministic **development** setup (`INSECURE_DEV_SETUP = true` in the verifiers): anyone can forge proofs for them. Production keys come from the multi-party ceremony in `packages/groth16-ark/CEREMONY.md` (`ark-ceremony`); `deploy_static.ts` refuses development-setup verifiers on mainnets, and on testnets unless `ALLOW_INSECURE_DEV_SETUP=1`.

## Repository Structure

This is an **NPM workspaces monorepo** (`privacy-accounts`), with a Cargo workspace (root `Cargo.toml`) for the Rust crates.

### Packages

#### `packages/zkp-circuits` — `@nihilium-pq/zkp-circuits`

Zero-knowledge proof circuits with TypeScript wrappers.

**Circom circuits** (compiled for BLS12-381 by `scripts/build_circuit.sh`, proven with arkworks Groth16):

| Circuit | File(s) | Purpose |
|---|---|---|
| `hash_tie` | `HashTie.circom` | Ties a preimage to its Poseidon2 digest (truncated to 248 bits for the ZKEmail subject) |

Gadgets live in `circom-circuits/lib/` (Bandersnatch, Poseidon2 sponge, bit decomposition for the 255-bit field). `build_circuit.sh` writes the Solidity verifiers to `packages/core/contracts/proofs/`. Circuit artifacts (witness wasm, `.arkkey`, `.arkvk`, prover wasm) are pinned to IPFS for browser use (`scripts/README.md`).

Also exports `cryptoTools`, a typed wrapper over `@nihilium-pq/crypto-rs`: Poseidon2 hashing (`hashTools`), the hash-tie digest, random field elements and byte helpers.

#### `packages/crypto-rs` — `@nihilium-pq/crypto-rs`

The Poseidon2 / Bandersnatch cryptography in Rust, compiled to wasm (`pkg-web` with the wasm inlined so it initialises synchronously, and `pkg-node`): Poseidon2 and the sponge, Groth16 verification, the Bandersnatch point arithmetic the circuit tests use as their reference (`lib/bandersnatch.circom` is still part of the Groth16 smoke circuit), and the witness input and reference outputs of the `hash_tie` circuit. (Sealing itself is `nihilium-seal`, see `packages/seal-crypto`.) The `nihilium-cli` binary generates the golden vectors in `params/vectors/`. `codegen/` is `nihilium-codegen`.

#### `packages/groth16-ark` — `@nihilium-pq/groth16-ark`

The arkworks Groth16 toolchain on BLS12-381: circom `.r1cs` parser, `ark-setup` (deterministic development setup), `vk2sol` (Solidity verifier from our own template), `r1cs-check` (constraint satisfaction), the EIP-2537 512-byte proof codec, and the wasm prover (single-threaded, and multi-threaded on cross-origin isolated pages).

#### `packages/core` — `@nihilium-pq/core`

Core protocol library covering data streams, processors, and client interactions. Built with Hardhat (Solidity 0.8.27; tests on a Prague EVM for the EIP-2537 precompiles) and TypeScript.

**Smart Contracts** (in `contracts/`):

| Contract | Purpose |
|---|---|
| `EmpheralMerkleTreeKeccak` | On-chain balanced Merkle tree with timestamped leaf insertion |
| `ChainedProofV2` | Generic chained proof verification engine |
| `NihiliumRecoveryRegister` | Recovery key registration |
| `Interfaces` (`IVerifier`, `IDataStream`) | Shared interfaces for verifiers and data streams |
| `proofs/*` | Individual proof verifiers: `OpeningVerifier`, `hash_tie`, `MerkleTreeProof`, `TopLevelMerkleProof`, `KeccakTreeEntry`, `KeccakPreImage`, `SmallerThan`, `GreaterOrEqualThen`, `Between`, `TimeDelayProof`, `ManualChoice`, `VerifyECDSA`, `VerifyEDDSA`, `AdditionProof`, `ValueInjection`, `Poseidon2`, `TestVerifyAlwaysTrue`, `IVerifier` |

**Source modules** (in `src/lib/`):

- **`data_stream/`** — `EVMDataStreamNonZK` (server-side stream management), `DataStreamClient` (HTTP client for querying proofs), `EVMDataStreamWatcher`
- **`persistence/`** — `DataStreamFilePersistence` for file-based Merkle tree state
- **`processor/`** — `Processor`, the operator service: signs package commitments with the staked identity, replays a request's condition path before any release, signs release receipts. Its keys live behind a `KeyBackend`: `LocalKeyBackend` (in process) or `EnclaveKeyBackend` (the key service of `apps/tee-verifier`)
- **`seal/`** — wire types and what both ends must compute alike: EIP-712 types, the opening step's signals (which carry the hash of the requester's reply key), the request hash, access structures, and the rule that a path proves its reveal value published
- **`contract_wrappers/`** — `ChainedProofWrapperV2`, `EmpheralMerkleTreeWrapper`, `LocalVMExecutor` (in-memory Hardhat EVM for testing)
- **`client/`** — `NihiliumSealingClient` and `NihiliumUnsealingClient` (resumable, over an access structure), built on the per-processor `ClientSingleShareSealingProcess` / `ClientSingleShareUnsealingProcess`
- **`vault/`** — encrypting to a seal's public key, decrypting with the recovered vault seed
- **`unseal_conditions/`** — Composable unseal condition system:
  - **Proofs** (13 standard + 2 ZK): opening, Merkle, top-level tree, keccak tree entry, smaller-than, greater-or-equal, time delay, manual choice, EDDSA verify, ECDSA verify, addition, value injection, Poseidon2; plus ZK email and hash tie
  - **Modules** (17): before/after time, time delay, opening, inclusion proof, exclusion claim, adjacent data selection, hash preimage, hash tie, manual choice, value injection, verify ECDSA, verify EDDSA, ZKEmail; plus dummy stubs for ZKPassport
  - **Collections** — `UnsealConditionCollection` and `UnsealConditionTemplate` for composing modules into chained proof instructions
  - **Replay protection** — the opening step carries the hash of the requester's reply key, and a processor releases to that key only. Modules declare how they relate to it (`replay_protection`), request-scoped inputs are wired to the opening step by default, and a template reports per path whether someone who has seen a request could resend it with a key of their own (`replayProtection()`, `allPathsReplayProtected()`). A path of public steps only is never protected
  - **Templates** — Pre-built templates (e.g. `reveal_only_template`)

**Network support**: Anvil (31337), Ganache (1337), Sepolia (11155111), Arbitrum Sepolia (421614), Arbitrum One (42161); every target chain needs the EIP-2537 BLS12-381 precompiles, and custom chains. Deployed contract addresses are tracked in `scripts/deployed-contracts-*.json`.

Supports both browser and Node.js environments. The main integration test is `packages/core/test/full.test.ts`.

#### `packages/registry` — `@nihilium-pq/registry`

On-chain registries for processors, datastreams and condition verifiers (Foundry), with a TypeScript client. A processor registers the hybrid verifying key (ECDSA P-521 + ML-DSA-87) of its key service: the registry stores the key's id and publishes the key in an event. A datastream operator is its Ethereum address. See `packages/registry/test/README.md`.

#### `packages/client-sdk` — `@nihilium-pq/client-sdk`

Browser-focused SDK wrapping `@nihilium-pq/core`:

- Re-exports the client surface of `@nihilium-pq/core`
- Adds endpoint selection (`getDatastreams`, `getProcessors`, `getProcessorEndpoint`)
- Resolves a registry entry to a processor endpoint, accepting the processor's hybrid key only if it hashes to the registered key id
- Provides high-level helpers: `NihiliumClient`, `getDefaultSealingClient`, `getDefaultUnsealingClient`, `preload_circuits`, and the ZKEmail scenario
- Built with Vite for browser bundling

### Applications

#### `apps/datastream-server`

Express HTTP server managing an encrypted data stream backed by `EVMDataStreamNonZK`.

| Endpoint | Method | Description |
|---|---|---|
| `/postData` | POST | Submit an array of encrypted data hex strings |
| `/proof/:value` | GET | Retrieve global + local Merkle proofs for a value |
| `/isProvable/:value` | GET | Check if a value exists in the tree |
| `/globalTreeIndex` | GET | Current global tree index |
| `/latestGlobalLeafProof` | GET | Latest global leaf proof (used for time proofs) |
| `/address` | GET | Data stream contract address |
| `/identity` | GET | Server identity (address, chain ID, public keys) |
| `/health` | GET | Health check |

Configured via CLI flags (`--private-key`, `--contract-address`, `--rpc-url`, `--chain-id`, `--port`) or environment variables. Default port: **3006**.

`--rpc-url` / `RPC_URL` takes a comma-separated list of JSON-RPC endpoints: the first carries all traffic and the rest are rotating fallbacks, used in order while an earlier endpoint errors out (see [Multi-endpoint RPC](#multi-endpoint-rpc)).

#### `apps/processor`

Express HTTP server: the operator service of a processor, around the `Processor` class. See `apps/processor/README.md`.

| Endpoint | Method | Description |
|---|---|---|
| `/identity` | GET | Staked identity, hybrid verifying key and its id, chain ID, pinned contracts |
| `/request_seal` | POST | A package of one-time public keys for the request's commitments (paid when payment verification is on) |
| `/request_unseal` | POST | Releases the package's one-time private keys if the request's condition path holds, encrypted to the reply key the path was proven for; never paid, never authorised; the request is stored before any key is released (10 MB body limit) |
| `/status` | GET | API status check |
| `/health` | GET | Health check |

Configured by environment variables (`PROCESSOR_PRIVATE_KEY`, `PROCESSOR_SIGNING_SEED`, `PROCESSOR_STORAGE_KEY` or `PROCESSOR_KEY_SERVICE_URL`, `RPC_URL`, `CHAIN_ID`, `PORT`); see `apps/processor/.env.example`. Default port: **3006**.

`--rpc-url` / `RPC_URL` accepts the same comma-separated endpoint list as the datastream server.

#### `apps/test-ui`

React 18 testing interface built with Material-UI and `@nihilium-pq/client-sdk`. Used for demonstrating and testing the end-to-end privacy flow in the browser.

### Docker

The `docker/` directory provides Docker Compose configurations for both services:

- `Dockerfile.datastream` / `docker-compose.datastream.yml` — builds and runs the datastream server with persistent volume for stream data; env vars: `PRIVATE_KEY`, `CONTRACT_ADDRESS`, `RPC_URL` (comma-separated list supported), `CHAIN_ID`
- `Dockerfile.processor` / `docker-compose.processor.yml` — builds and runs the processor server; env vars: `PROCESSOR_PRIVATE_KEY`, `PROCESSOR_SIGNING_SEED`, `PROCESSOR_STORAGE_KEY` (or `PROCESSOR_KEY_SERVICE_URL`), `RPC_URL` (comma-separated list supported), `CHAIN_ID`
- Both services expose port **3006**, include health checks, and run as non-root users

### Multi-endpoint RPC

A provider that hangs or errors out used to be able to stall a whole datastream: ethers gives each request a
300 s deadline, and the publish loop waits inside it. Both servers now take an endpoint list and fail over.

```bash
RPC_URL="https://primary.example/rpc,https://backup1.example/rpc,https://backup2.example/rpc"
```

- The **first endpoint carries all traffic**. The others are used in order only while an earlier one is failing, and traffic returns to the primary once it recovers.
- Only faults that mean "this endpoint cannot answer" move traffic off it: connection errors, timeouts, HTTP 5xx and 429, unparseable bodies, and JSON-RPC errors that come from the node rather than the request — internal errors (`-32603`, `-32005`) and messages such as `rate limit`, `header not found`, `missing trie node`. A revert, a bad nonce or a fee rejection is a real answer, so it stays on the endpoint that gave it instead of being replayed elsewhere.
- Each attempt has a hard deadline (`RPC_TIMEOUT_MS`, default 15000) and a failing endpoint is then skipped for a cooldown (`RPC_COOLDOWN_MS`, default 30000, doubling per consecutive failure up to 5 minutes). A throttled endpoint gets at most two requests before failover rather than being retried until the deadline.
- When **every** endpoint is cooling down, one request still goes out — to the endpoint that recovers soonest — so a request never pays every outstanding timeout at once.
- Every endpoint is checked for the configured chain id at startup and before it is first used, and an endpoint on another network is never used. The chain id is configured, so ethers is pinned to it and would otherwise never ask.
- Requests are not merged into JSON-RPC batches, because a batch can only be answered by one endpoint as a whole. Signed transactions go to **every** endpoint instead of failing over sequentially: an endpoint can accept a transaction and never propagate it, which would strand an insert. If nobody accepts, the rejection handed back is the primary's, since the caller branches on the reason.
- A null `eth_getTransactionReceipt` / `eth_getTransactionByHash` is confirmed against the other usable endpoints before it is reported, because the insert may have been mined through a fallback. Endpoints that are cooling down are not asked — the pending-transaction poll runs every 3 s and must not queue behind a known-bad endpoint.
- Both servers' `/health` routes report per-endpoint state under `rpc` — host only, never the URL, which carries the provider key — and stay HTTP 200 so an RPC outage is visible without restarting the container.

Implemented by `createRpcProvider` / `FailoverJsonRpcProvider` in `packages/core/src/lib/rpc_provider.ts`. A single `RPC_URL` value behaves as before, plus the timeout and the chain id check.

## Getting Started

### Prerequisites

- **Node.js** 18+
- **Rust** (stable) — for the Rust crates, the circuit toolchain (`ark-setup`, `vk2sol`, `r1cs-check`) and the golden vectors (`nihilium-cli`)
- **wasm-pack** + **nightly Rust** (`rust-src`, `wasm32-unknown-unknown`) — only to rebuild the `crypto-rs` / `groth16-ark` wasm after changing their Rust source
- **circom** 2.x — only to recompile circuits (built artifacts are pinned to IPFS)
- **Foundry** (`forge`, `anvil`) — for the registry contracts and tests
- **Docker** (optional) — for containerised deployment

### Installation

```bash
# Install all workspace dependencies
npm install

# Build all libraries (zkp-circuits → core → client-sdk); stops at the first failing package
npm run build-lib
```

`build-lib` needs no Rust toolchain. The Rust-generated JavaScript it depends on is committed:

- `packages/groth16-ark/pkg-web`, `pkg-web-mt` and `pkg-node` are the arkworks prover glue and wasm, exactly what npm publishes. The browser SDK bundles the glue but loads the prover wasm from IPFS, so the two must come from the same build. After changing the Rust source, run `npm run build -w @nihilium-pq/groth16-ark` (wasm-pack, nightly for the multi-threaded build), re-pin with `packages/zkp-circuits/scripts/upload_to_pinata.js`, and commit the regenerated `pkg-*` directories. `publish-lib` refuses to publish if the built wasm differs from the pinned copies.
- `packages/crypto-rs/pkg-web` and `pkg-node` are the crypto wasm and its glue. After changing the Rust source, run `npm run build -w @nihilium-pq/crypto-rs` and commit them. `npm run check:generated` checks that the generated constants and golden vectors match `params/`.

### Running Tests

```bash
# Rust: crypto, Groth16 toolchain, codegen; then the generated files against params/
cargo test --workspace --release
npm run check:generated

# Circuits and TypeScript crypto (equivalence with the Rust reference, negative cases)
cd packages/zkp-circuits && npx ts-mocha -p test/tsconfig.json --timeout 600000 'test/circuits/*.test.ts' test/*.test.ts

# Core end to end (seal → publish reveal value → condition path through ChainedProofV2 → key release → vault seed), on Hardhat
cd packages/core && npm test

# Registry and slashing contracts, clients, and the dispute path end to end on anvil
cd packages/registry && npm test

# Seal cryptography and the enclave verifier with key release (needs anvil + forge)
cd apps/tee-verifier && cargo test --workspace

# SDK, build, guards
cd packages/client-sdk && npm test
npm run build-lib
npm run check:legacy-crypto && npm run license-check
```

### Running Services

#### Datastream Server
```bash
cd apps/datastream-server
npm run dev -- \
  --private-key="YOUR_PRIVATE_KEY" \
  --contract-address="CONTRACT_ADDRESS" \
  --rpc-url="https://primary.example/rpc,https://backup1.example/rpc" \
  --chain-id=31337
```

#### Processor Server
```bash
cd apps/processor
cp .env.example .env   # then set PROCESSOR_PRIVATE_KEY, PROCESSOR_SIGNING_SEED, PROCESSOR_STORAGE_KEY
npm run dev -- \
  --rpc-url="https://primary.example/rpc,https://backup1.example/rpc" \
  --chain-id=31337
```

#### Test UI
```bash
cd apps/test-ui
npm start
```

## Architecture

```
┌─────────────┐    seal/unseal     ┌─────────────┐    on-chain verify    ┌──────────────────┐
│  Client SDK │◄──────────────────►│  Processor   │◄────────────────────►│  Smart Contracts │
│  (browser)  │                    │  (Express)   │                      │  (EVM)           │
└──────┬──────┘                    └──────────────┘                      │                  │
       │                                                                 │  ChainedProofV2  │
       │  proofs                   ┌──────────────┐    post/query        │  EmpheralMerkle  │
       └──────────────────────────►│  Datastream   │◄──────────────────►│  Proof Verifiers │
                                   │  Server       │                     └──────────────────┘
                                   └──────────────┘
```

1. **Clients** use the SDK to compose unseal conditions, collect a package of one-time keys from each processor, and encrypt a vault seed to those keys so that the chosen groups of processors can release it
2. **Datastream servers** anchor published values in on-chain Merkle trees and serve inclusion proofs over HTTP; publishing a seal's reveal value there is what starts an unseal, visibly
3. **Processors** hold no secret of any client. At unsealing they replay the client's condition path against the chain and, if it holds, release the one-time private keys of their package, encrypted to the requester
4. **Smart contracts** verify condition paths (`ChainedProofV2` and the verifier contracts), register processors and data streams, and take a processor's stake on evidence of a wrong release, an early release or a refusal
5. **ZKP circuits** (Circom, Groth16 on BLS12-381) remain for conditions that need them, such as the hash tie behind the ZKEmail and ZKPassport conditions

## Key Technologies

- **P-521, ML-KEM-1024, ML-DSA-87** (RustCrypto) — the seal cryptography, in one Rust crate used natively by the enclave and through wasm everywhere else
- **Circom** — circuit language for the hash tie
- **arkworks** — Groth16 on BLS12-381 (setup, proving, verification, verifier generation) and the Poseidon2 hashing the circuits use, compiled to wasm
- **Hardhat** — Solidity compilation, testing, and deployment
- **ethers.js v6** — blockchain interaction
- **Express** — HTTP servers for datastream and processor
- **wasm-bindgen / wasm-pack** — Rust ↔ JavaScript bridge for all cryptography
- **Foundry** — registry contracts and tests
- **Vite** — browser builds for zkp-circuits, core, and client-sdk

## License

Apache 2.0 — see [LICENSE](LICENSE) for details.
