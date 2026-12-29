# tee-verifier: in-TEE Ethereum chain verifier for ChainedProofV2

A standalone Rust service that runs in a TDX confidential VM (dstack). It decides whether
a `ChainedProofV2` unseal condition holds at a **finalized** Ethereum block. It trusts only:

- its own measured image, and
- Ethereum consensus, as checked by an in-TEE light client.

Every response is an EIP-712-signed envelope. The signing key is bound to the image by
the TDX quote, and the image is admitted through an on-chain, timelocked `ImageRegistry`.

This implements spec v0.3 ("In-TEE Ethereum Chain Verifier for ChainedProofV2"), with the
decisions and deviations listed below.

## Layout

This directory is its own Cargo workspace, with its own `Cargo.lock` and pinned toolchain.
It is not part of the repository's root workspace or the npm workspaces.

| Path | Crate | What |
|---|---|---|
| `crates/policy` | `tee-policy` | `PolicyConfig` per network (cargo feature), `policy_hash`, fork schedules, pinned addresses and code hashes |
| `crates/abi` | `tee-abi` | `sol!` interfaces: ChainedProofV2 subset, ConditionVerifierRegistry, DatastreamRegistry, ImageRegistry |
| `crates/proofdb` | `tee-proofdb` | revm `DatabaseRef` over `eth_getProof`/`eth_getCode`, verified against the header's state root |
| `crates/header` | `tee-header` | helios consensus-core light client, beacon fetcher, trusted time, multi-source check, EIP-2935 ancestry |
| `crates/evaluator` | `tee-evaluator` | `evaluate_condition`: steps in revm, touch inspector, eligibility, outcome; image self-check read |
| `crates/attest` | `tee-attest` | `Attester` (dstack TDX + mock), `report_data`, TD quote parsing, RTMR3 replay, `imageId` |
| `crates/envelope` | `tee-envelope` | EIP-712 `Envelope`, payload ABI types, signer/verifier, axum middleware (feature `server`) |
| `crates/client-verifier` | `tee-client-verifier` | spec §10 client checks and the `cpv2-verify` CLI |
| `bin/tee-service` | `tee-service` | `/status`, `/attestation`, availability gate, image self-check, key-release hook |
| `tests/integration` | | anvil-backed integration, property and malicious-RPC tests |
| `contracts/` | | Foundry: `ImageRegistry.sol`, its tests and deploy script, test fixtures |
| `build/` | | pinned builder, in-container cargo config, compose template, VM configs, OS image lock |
| `xtask/` | | release pipeline (separate workspace, so its dependencies stay out of the image's lockfile) |

## Trust and data flow

1. **Consensus.**
   - At boot, the light client checks the pinned weak-subjectivity checkpoint against trusted time: the strict majority of HTTPS `Date` headers from the policy's time sources.
   - It bootstraps from that checkpoint and follows finality updates.
   - Every new finalized root must be confirmed by `min_beacon_agreement` independent beacon sources.
2. **Execution header.**
   - Since Gloas (ePBS, active on Sepolia), the light-client header carries only the execution *block hash*.
   - Every `VerifiedExecHeader` is therefore an RPC header whose `hash_slow()` equals that trusted hash (spec deviation 1).
   - Older blocks are reached through EIP-2935: the history contract's storage slot is proven at the head, then the RPC header is checked against it.
3. **State.** `ProofDb` serves revm from `eth_getProof`/`eth_getCode`, verified against the header's `state_root`. Any RPC or proof failure is `Unavailable`, never `DoesNotHold`.
4. **Evaluation.**
   - Execution starts from the canonical state (empty, plus `initiator`), and each `Step` calls the matching `_dryrun_*` function on the pinned ChainedProofV2.
   - `ignore_proof` is always `false`.
   - Every touched contract must be eligible at that block.
   - `Holds` requires all of: the path hash (`current_hash` after the last step) leads to `expected_unseal_root` along `path_proof`, no pending prepared proof, and matching `required_outputs`.
5. **Availability.**
   - Every 30 s, the service reads `ImageRegistry.isAcceptable(own imageId)` at the finalized head, through the same proofdb/revm path.
   - Until that read succeeds, every route except `/status` answers an enveloped `503`, and `evaluate_condition` returns `Unavailable(ImageRevoked)`. The same happens after the image is revoked, and when finality stalls for 30 min.
6. **Responses.**
   - Every body is a `SignedEnvelope`: `payload_abi` (authoritative), a JSON rendering (never authoritative), the request hash, the client nonce, and the finalized `anchor_block`.
   - It is signed by the ephemeral key that the quote's `report_data` binds.
   - `?fresh_quote=<nonce>` (rate-limited) attaches a quote with `report_data[32..64] = keccak256(nonce || envelope_digest)`.

## Key release

`bin/tee-service/src/key_release.rs` is the key service of a Nihilium processor, run inside the enclave. It holds the hybrid signing key packages are signed with and the storage key that wraps the one-time private keys travelling inside packages. The operator service outside (`apps/processor` with `PROCESSOR_KEY_SERVICE_URL`) holds neither.

| Route | Does |
|---|---|
| `GET /key/identity` | The hybrid verifying key and its id. The envelope is signed by the enclave's attested key, so a client that verifies the envelope and its quote knows the hybrid key lives in this image. |
| `POST /key/package` | Fresh one-time P-521 and ML-KEM-1024 keys for a set of commitments, wrapped and signed. |
| `POST /key/release` | The one-time private keys of a package, encrypted to the requester's reply key: the key the condition path was proven for, and no other. |

A release happens only if all of this holds, checked by the enclave itself:

1. The package is this enclave's (its wrapped keys open under the storage key with the body as associated data) and the request's openings are the package's.
2. The package is for the chain of the image's policy.
3. The condition path starts with the opening step: the pinned OpeningVerifier, required to hold, on exactly this package's commitments and the hash of the request's reply key, verified before anything else can touch its inputs. Later steps can take that hash from there, so a path with a step only its requester could produce does not verify for another reply key: the operator in front of the enclave cannot resend a request it has seen with a key of its own. A path of public steps only has no such step and can be redone by whoever has seen its openings.
4. The path shows the package's reveal value published in a data stream, through the pinned inclusion verifiers (entry hash, round tree, value tree, accumulator). That the data stream is registered is the evaluator's rule.
5. The path holds at the **finalized** head and its hash is under the package's unseal root.

A request with an empty reply key asks for a release in the clear (for a forced execution, where the keys are posted on-chain). It is served only if its path was proven for the reserved requester value that stands for that; the answer then carries `clear: true` and the 130 key bytes. A path proven for a reply key can never be answered this way.

The four verifier addresses are part of the measured policy (`opening_verifier`, `keccak_tree_entry`, `merkle_tree_proof`, `top_level_merkle_proof`); a policy without them is not release-ready and releases nothing.

**Status.** The key routes are served by `dev` builds only, with key material drawn at boot. A restart loses it, and with it every package issued before. A release image serves no key routes until the enclave can recover its keys across restarts (key persistence through recovery seals: not built). The Sepolia policy pins the four verifiers (`OpeningVerifier` `0x52D3…3F13`, deployed 2026-12-29); no image built from it has been proposed to the ImageRegistry.

## Decisions (agreed) and deviations from spec v0.3

- **Datastream eligibility.** `ValidateDataRoot` targets must satisfy `DatastreamRegistry.contractRegistered`.
- **Other touched contracts.**
  - Any other touched contract must be an active CVR entry whose registered code hash equals its proven code hash, or a registered datastream.
  - `PrepareNextProof` verifiers must satisfy `isRegistered && verifyIntegrity`, as `SlashingAuthority` does.
  - Exempt: ChainedProofV2, the registries, and precompiles.
  - The inspector refuses `BLOBHASH`/`BLOBBASEFEE`.
- **Commitment.** `ConditionSpec.expected_unseal_root: B256` is the unseal root of a seal package: the Keccak Merkle root over the hashes of the condition paths the package is bound to. `ConditionSpec.path_proof` places the evaluated path under it (an empty proof means the root is the path hash itself). Nothing is reduced into a field.
- **Image identity.** One `imageId` per dstack VM config, using the §8.1 formula, with platform `1` = TDX and `255` = mock (tests only).
- **Build.** A builder container pinned by digest, plus the Rust `xtask`. No Nix.
- **Deviation 1 (Gloas).** The execution header is authenticated by hash (above), not by an execution-payload Merkle branch.
- **Deviation 2.** `BLOCKHASH` reads the EIP-2935 history storage in B's own proven state.
- **Deviation 3.** The separate `image-id` crate was merged into `tee-attest`, because the service and the client share it.
- **Deviation 4 (envelope JSON).**
  - `payload_type` is the `bytes32` tag `keccak256("CPV2/<Name>/v1")`.
  - `attestation.event_log` and `attestation.vm_config` are the dstack JSON, verbatim.
- **Deviation 5.** Unknown routes answer an enveloped `404` (ungated). There is no public evaluate endpoint (spec §0).
- **Deviation 6 (build configuration).**
  - The measured build's cargo configuration lives in `build/cargo-config.toml` and is applied only inside the builder. `.cargo/config.toml` only defines the `xtask` alias, so dev builds and tests run normally.
  - OCI layers are uncompressed tar.
  - `buildManifestHash = sha256(manifest.json bytes)`.

## Known limitations

- `initiator` is not hashed into `current_hash`, so it does not bind the unseal root.
- `DatastreamRegistry` registration is monotonic but has no code-hash pin.
- The 60-root datastream ring buffer means `Holds` is a fact about block B. Choose B while the root is still known.
- ChainedProofV2's hashing quirks (missing length delimiters, mask > 255) are mirrored faithfully, not fixed.

## Running

```sh
# Unit, integration (needs anvil + forge on PATH) and property tests
cargo test --workspace

# Contracts
(cd contracts && forge test)

# Live Sepolia (needs an RPC that serves eth_getProof >= ~100 blocks behind head;
# geth-based public RPCs with a short proof window do not)
SEPOLIA_RPC=https://sepolia.rpc.thirdweb.com cargo test --workspace -- --ignored

# Dev service: mock attester, policy without deployed registries allowed.
# A dev binary is a different image and is never registered.
ATTESTER=mock EXEC_RPC_URL=https://sepolia.rpc.thirdweb.com \
  cargo run -p tee-service --features dev

# Verify a running service end to end (DCAP, imageId, registry, signature, nonce)
cargo run -p tee-client-verifier --bin cpv2-verify -- http://host:8080 \
  --rpc $SEPOLIA_RPC [--path /attestation] [--fresh] [--registry 0x...]
```

## Reproducible release

```sh
cargo xtask checkpoint          # refresh ws_checkpoint (max age 14 days); review + commit
cargo xtask release --commit <sha>
cargo xtask verify-release --commit <sha> --manifest <published manifest.json>
cargo xtask propose-calldata --manifest dist/release/<sha>/manifest.json
```

`release` runs these steps in a clean detached worktree:

1. **`vendor`:** `cargo vendor --locked`, and the vendor tree hash.
2. **`build`:**
   - runs `docker run --network=none` in the pinned builder, with `SOURCE_DATE_EPOCH` set to the commit time and `GIT_COMMIT` passed explicitly;
   - builds with `cargo build --release --locked --frozen --offline`, targeting `x86_64-unknown-linux-musl` with `x86-64-v2`.
3. **`oci`:** a deterministic single-layer image.
4. **`compose`:** `app-compose.json` referencing `image@digest`. Its sha256 is dstack's compose hash.
5. **`measure`:**
   - fetches the pinned dstack OS image and checks its sha256;
   - for each `build/vm-configs/*.json`, uses `dstack-mr` to compute MRTD/RTMR0-2, then the `imageId`.
6. **`manifest`:** `dist/manifest.json`.

`release` refuses to produce a release-ready manifest while any of the following hold (use `--allow-unready` for dry runs):

- the policy has unset contracts;
- `build/release.json` still has the placeholder image repository;
- the tree is dirty.

Pushing without re-encoding keeps the digest:
`skopeo copy --preserve-digests oci:dist/release/<sha>/oci:<version> docker://<repo>:<version>`.

`build/vm-configs/` must hold the exact `VmConfig` the VMM uses. A running service reports it in every envelope (`attestation.vm_config`), and `cargo xtask measure` must reproduce that service's `imageId` from it.

## Open items (outside this app, each needs an explicit go)

- **Image proposal.** DatastreamRegistry (`0xD609…268e`, the v0.6 deployment of 2026-12-24) and ImageRegistry (`0x6988…5757`, governance and guardian `0x15c0…9094`, `DELAY` 1 day) are deployed on Sepolia and pinned in the policy (`contracts/deployments-11155111.json`, `packages/registry/deployments-11155111.json`). The release's `imageId` must be proposed by governance (`cargo xtask propose-calldata`, signed by `0x15c0…9094`), and the service is acceptable 24 h later.
- **ZKPassport/ZKEmail sub-calls.** Their inner verifiers, DKIMRegistry and self-calls must be active CVR entries, or those conditions are `NotEligible`.
- **Image repository.** Set `build/release.json:image_repo`.
- **Env delivery for `EXEC_RPC_URL`.**
  - The template has `kms_enabled: false`. Decide how this value reaches the CVM: an encrypted env via a key provider, or baked into the compose (which changes the compose hash).
  - The pinned dstack 0.5.16 image declares `sealed_env: true`; check whether that covers this case without KMS.
  - The value is untrusted either way.
- **VM configs.** Replace `build/vm-configs/tdx-2cpu-4g.json` with the deployment's real `VmConfig`.
- **Checkpoint.** Refresh `ws_checkpoint` within 14 days of any release.
