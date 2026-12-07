# params/ — the cryptographic parameter registry

Every cryptographic constant in Nihilium comes from this directory. Nothing else in the repo hard-codes a
field modulus, curve constant, Poseidon2 round constant or domain separator. They are all **generated** from
here by `nihilium-codegen`.

| File | Contents |
|---|---|
| `suite.toml` | The active suite: its id, its name, which field/curve/hash it uses, and the dlog chunking. |
| `field/*.toml` | Circuit / Groth16 scalar field (BLS12-381 Fr). |
| `curve/*.toml` | Embedded curve (Bandersnatch, twisted Edwards form, prime-order subgroup). |
| `hash/poseidon2/<source>/` | Vendored Poseidon2 instance, pinned by sha256. Includes the upstream KATs and `SOURCE.md`. |
| `domains.toml` | Sponge domain ids (field-level separation) and string tags (byte-level separation). |
| `vectors/*.json` | Golden test vectors, produced by `nihilium-cli vectors` from a seeded RNG. |

## Generated files (never edit by hand)

`cargo run -p nihilium-codegen` writes:

- `packages/crypto-rs/src/params/generated.rs`
- `packages/zkp-circuits/circom-circuits/lib/generated/params.circom`
- `packages/core/contracts/lib/generated/NihiliumParams.sol`
- `packages/core/contracts/lib/generated/Poseidon2Lib.sol`
- `packages/zkp-circuits/src/generated/params.ts`

`npm run check:generated` fails CI if any of them, or `vectors/`, is stale.

## Current suite: `NIH-BLS12381-BANDERSNATCH-P2T3-v1` (id 1)

- **Proof system:** Groth16 on BLS12-381, verified on-chain through the EIP-2537 precompiles.
- **Embedded curve:** Bandersnatch, using the prime-order subgroup (cofactor 4). Every untrusted point is
  checked by witnessing `Q` with `P == 4·Q`.
- **Hash:** Poseidon2, HorizenLabs reference instance for BLS12-381, t = 3, R_F = 8, R_P = 56, x^5. Pinned to
  commit `055bde3f4782731ba5f5ce5888a440a94327eaf3`.
- **Sponge `p2-sponge-v1`** (our own spec; HorizenLabs only defines the permutation):
  - The state is `[0, 0, IV]`, where `IV = suite_id·2^128 + domain_id·2^64 + n` and `n` is the number of
    inputs.
  - Inputs are absorbed two per permutation (rate 2) by field addition into `s0` and `s1`. If the final
    block has a single element, `s1` gets nothing added.
  - The output is `s0` after the last permutation.
  - Every input must be canonical (`< p`); non-canonical inputs are rejected, never reduced.
  - Because the input length is in the IV, no padding is needed.
- **String tags:** `nihilium/<suite name>/<tag>/v1`, used by HKDF, the DLEQ/PoK challenges and similar.
  Each one is bound to the suite, so a proof made under one suite cannot be replayed under another.

## Switching parameters repo-wide

Other projects are making the same migration and will settle on shared parameter sets. Adopting one is a suite
switch:

1. Vendor the new instance under `hash/<kind>/<source>/` with `SOURCE.md`, the licence, the KATs and the
   sha256.
2. Bump `suite.toml`: a new `id` and `name`, and the new paths. Update `domains.toml` only if the domain set
   changes.
3. Run `cargo run -p nihilium-codegen`, then `cargo run --release -p nihilium-crypto --bin nihilium-cli -- vectors`.
4. Run `cargo test --workspace --release`. The KATs and curve constants are checked against arkworks.
5. Run the circuit equivalence tests in `packages/zkp-circuits` (`test/circuits/*.test.ts`).
6. Rebuild the circuits, redo the setup and regenerate the verifiers with
   `packages/zkp-circuits/scripts/build_circuit.sh <circuit>`. The circuits change, so production keys need a new
   phase-2 ceremony on the new r1cs (`packages/groth16-ark/CEREMONY.md`). Phase 1 can be reused unless the curve
   changes or a circuit outgrows its size.
7. Run every test layer listed in the root README, including `packages/core/test/full.test.ts`.
8. Re-pin the circuit artifacts to IPFS and commit the new ipfsrefs.
9. Redeploy the static contract set (deploy and verify together, from `scripts/static_contracts.ts`) and
   the registries.
10. Re-register every processor and datastream key; the PoK challenge is bound to the suite id.

A change of curve or field, rather than only the hash, also needs the generic circom gadgets in
`circom-circuits/lib/` (`compare_const`, `bitify255`) and the EIP-2537 codec reviewed, because those depend on
the bit sizes.
