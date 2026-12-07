# Circuit build and upload scripts

| Script | Does |
|---|---|
| `compile_circuit.sh <src> <out>` | `circom --r1cs --wasm --sym --prime bls12381` with `circom-circuits/lib` on the include path |
| `build_circuit.sh <name>` | compile, then `ark-setup` (keys), then `vk2sol` (verifier contract), then copy the verifier to `packages/core/contracts/proofs/` |
| `upload_to_pinata.js <name>` | pin a built circuit's artifacts to IPFS and write `src/ipfsrefs/<name>.json` |

## Build

```bash
cargo build --release -p groth16-ark            # from the repo root: ark-setup, vk2sol, r1cs-check
./scripts/build_circuit.sh opening_proof
./scripts/build_circuit.sh hash_tie
```

`build_circuit.sh` runs `ark-setup dev`. That is a deterministic
single-party setup from a fixed seed. Its keys and verifiers are marked **INSECURE-DEV**:
- `INSECURE_DEV_SETUP = true` in the contract
- a flag in the `.arkvk` header

Anyone can recompute the toxic waste from the seed and forge proofs. Such keys are fine for
development, never for production. The deploy and upload scripts refuse them where it matters (see
below).

## Upload to IPFS (Pinata)

1. Copy `.env.example` to `.env` in `packages/zkp-circuits` and add the Pinata credentials:
   ```
   PINATA_API_KEY=...
   PINATA_SECRET_API_KEY=...
   ```
2. Build the circuit (above) and `@nihilium/groth16-ark` (`npm run build -w @nihilium/groth16-ark`).
   The prover wasm pinned here must come from the same build as the glue bundled into the SDK.
3. Check what would be uploaded, then upload:
   ```bash
   node scripts/upload_to_pinata.js opening_proof --dry-run
   npm run upload:opening_proof
   npm run upload:hash_tie
   ```

Files pinned, from `circom-circuits/build/<name>/` and `packages/groth16-ark`:

| Source | Pinned as |
|---|---|
| `<name>.sol` | `verifier.sol` |
| `<name>_js/<name>.wasm` | `wasm.wasm` (witness calculator) |
| `<name>.arkkey` | `arkkey.arkkey` (proving key + constraint matrices) |
| `<name>.arkvk` | `arkvk.arkvk` (verifying key) |
| `groth16-ark/pkg-web/groth16_ark_bg.wasm` | `ark_prover.wasm` |
| `groth16-ark/pkg-web-mt/groth16_ark_bg.wasm` | `ark_prover_mt.wasm` |

The script refuses to run in two cases:
- The `.arkvk` was built for a different parameter suite than `params/suite.toml`.
- The keys are INSECURE-DEV and you did not pass `--allow-insecure-dev`.

It writes `src/ipfsrefs/<name>.json`:

```json
{
  "circuitName": "opening_proof",
  "suiteId": 1,
  "insecureDevSetup": false,
  "files": {
    "verifier.sol": "Qm...",
    "wasm.wasm": "Qm...",
    "arkkey.arkkey": "Qm...",
    "arkvk.arkvk": "Qm...",
    "ark_prover.wasm": "Qm...",
    "ark_prover_mt.wasm": "Qm..."
  }
}
```

The proving key is the largest file and can take a few minutes to upload.
