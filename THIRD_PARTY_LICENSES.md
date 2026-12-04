# Third-party licenses

`nihilium-core` is licensed under the **Apache License 2.0** (see [`LICENSE`](LICENSE)).

Everything that leaves this repository — the `@nihilium/client-sdk` and `@nihilium/groth16-ark` npm
tarballs, the browser bundle inside them, and their production dependency graphs — must be under a
permissive license. `scripts/check-licenses.mjs` enforces this and runs as part of
`npm run publish-lib`; it fails the publish if either check trips.

## 1. Distributed code

| Component | License | How it ships |
|---|---|---|
| `@nihilium/client-sdk` | Apache-2.0 | npm tarball (`dist/`) |
| `@nihilium/core` | Apache-2.0 (declared `ISC` in its manifest — see *Open items*) | inlined into the client-sdk bundle |
| `@nihilium/zkp-circuits` | Apache-2.0 | inlined into the client-sdk bundle |
| `@nihilium/groth16-ark` | MIT | npm tarball + prover wasm pinned to IPFS |
| `@noble/curves`, `@noble/hashes` | MIT | bundled / declared |
| `@zk-kit/baby-jubjub`, `@zk-kit/eddsa-poseidon`, `@zk-kit/utils` | MIT | bundled / declared |
| `poseidon-lite`, `poseidon2-evm` | MIT | bundled / declared |
| `fixed-merkle-tree` | MIT | bundled / declared |
| `ethers`, `axios`, `crypto-js`, `@ethereumjs/*`, `@openzeppelin/contracts` | MIT | declared |

Run `node scripts/check-licenses.mjs --json` for the resolved production graph rather than trusting
this table; the table names the notable members, the script reads the lockfile.

## 2. Build-time-only tools — GPL-3.0, never shipped

These are **GPL-3.0** and are used only on a developer machine or in a build, to compile circuits and
to check the in-repo replacements against a reference. None of them is a `dependency` or
`peerDependency` of a published package, and none of their code is inlined into a bundle. They are
declared under `devDependencies` so that installing `@nihilium/client-sdk` never fetches them.

| Tool | License | Used for |
|---|---|---|
| `circom` (compiler) | GPL-3.0 | compiling `packages/zkp-circuits/circom-circuits/**` to r1cs / wasm |
| `circomlib` (.circom templates) | GPL-3.0 | circuit sources included by the above |
| `snarkjs` | GPL-3.0 | powers-of-tau ceremony, zkey generation, `vkey.json` emission; differential test oracle |
| `circom_runtime` | GPL-3.0 | differential test oracle for the witness calculator |
| `circomlibjs` | GPL-3.0 | differential test oracle for MiMC7 |
| `ffjavascript` | GPL-3.0 | differential test oracle for the BigInt / scalar helpers |
| `circom_tester` | GPL-3.0 | circuit unit tests |

The generated artifacts of that toolchain — `circom-circuits/build/**` (r1cs, zkey, witness-calculator
wasm), `contracts/proofs/*.sol` and `contracts/mimc7.json` — are circuit descriptions and binary data
consumed at build or prove time, not linked into the SDK.

## 3. In-repo replacements for GPL code

Each of these was written against a published algorithm or a documented binary interface, **not** by
translating the GPL sources, and each is pinned by a differential test against the reference:

| Replaces | Replacement | Parity evidence |
|---|---|---|
| `circom_runtime` `WitnessCalculatorBuilder` | `packages/zkp-circuits/src/witness/calculator.ts` | `test/ark-backend.test.ts` — `.wtns` bytes identical to live `circom_runtime` output on both circuits |
| `snarkjs.groth16.verify` | `packages/zkp-circuits/src/groth16/verify.ts` | `test/ark-backend.test.ts` — same verdict as `snarkjs.groth16.verify` on valid, tampered and malformed proofs |
| `ffjavascript` `Scalar` / `utils` | `packages/zkp-circuits/src/utils/scalar.ts` | `test/scalar.test.ts` — element-wise vs ffjavascript, plus pinned BabyJub key-derivation vectors |
| `circomlibjs` `buildMimc7` | `packages/core/src/lib/mimc7.ts` | `test/mimc7.test.ts` — fixed vectors, the historical `ZERO` constant, and Merkle roots/paths |

The oracle lives in `packages/zkp-circuits/test/helpers/snarkjs-oracle.ts`. That file is the only
place shipped-adjacent code is allowed to reach the reference implementations, and
`test/ark-backend.test.ts` asserts that no module under `src/` imports them.

## 4. Open items for the maintainers

These are licensing *declarations*, not code, and were left for the owner to decide:

1. **`packages/core/package.json` declares `"license": "ISC"`** while the repository is Apache-2.0.
   The package is `private`, so it never ships on its own, but it is inlined into the client-sdk
   bundle and the declaration is misleading.
2. **`@nihilium/groth16-ark` declares MIT** in both `package.json` and `Cargo.toml` but ships no MIT
   license text. It does ship `LICENSE-ark-circom-MIT`, which covers the `CircomReduction` logic
   derived from ark-circom; the crate's own license text is still missing.
3. **The root `LICENSE` still carries the unfilled Apache appendix placeholder**
   `Copyright [yyyy] [name of copyright owner]`.
4. **Source maps.** `client-sdk` emits `.map` files that embed the sources they were built from.
   They no longer contain GPL code, but shipping them means shipping the SDK's internals verbatim.
   Decide whether that is intended.
