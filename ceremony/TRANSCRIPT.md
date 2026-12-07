# Ceremony transcript: opening_proof and hash_tie (suite NIH-BLS12381-BANDERSNATCH-P2T3-v1)

This file records the trusted-setup ceremony that produced the production Groth16 keys for `opening_proof` and
`hash_tie`. The tool and the protocol are described in `packages/groth16-ark/CEREMONY.md`.

## Trust assumption: read this first

This ceremony had **one human contributor** in each phase: the coordinator's machine, using the operating system's
random source. Each phase was then closed with a public random beacon.

The beacon makes the final parameters unpredictable to anyone who did not know the human contribution's secret. It
does **not** replace an honest contributor. The keys are secure only if that one machine really discarded its
secrets: `ark-ceremony` keeps them only in memory and never writes them to disk.

That is a single-party trust assumption. Before the keys protect significant value, more independent contributors
should be added to both phases. Each new contribution goes on top of the latest `*_final.bin`. Then a new beacon closes
the phase, and the keys, verifiers and IPFS artifacts are re-exported and redeployed. Adding contributors to phase 1
means redoing phase 2 for every circuit.

## Environment

| | |
|---|---|
| Date | 2026-12-06 (UTC) |
| Base commit | `f7d0757`, plus the uncommitted working tree of the BLS12-381 migration branch at the time |
| circom | 2.1.9 (r1cs compilation is deterministic) |
| rustc | 1.90.0 (1159e78c4 2025-09-14) |
| Tool | `ark-ceremony`, built with `cargo build --release -p groth16-ark --features native,parallel --bins` |
| Beacon iterations | 2^30 SHA-256 (`--iterations-exp 30`) |

## Circuits

| Circuit | r1cs sha256 | Constraints |
|---|---|---|
| opening_proof | `299d621040fd6503c8b23e2e5025bd17da136a5707d8c144a68fb4a5951d2b14` | 52,548 |
| hash_tie | `6c932f765e9ec905c7ebfad5fe7f2a45a0cdd1213f25ca3df146da337643f166` | 749 |

Each r1cs is built by `packages/zkp-circuits/scripts/build_circuit.sh <circuit>`.

## Phase 1: powers of tau, 2^16

| # | Contributor | Contribution hash (SHA-512) |
|---|---|---|
| 1 | coordinator machine (OS randomness) | `67c12ff9360862a664959b34c94b2afaf85ab7dc730674e37e6acf7ae1b70d408ad9a13f981b49203ec189e9f3daa0301671bcff3628eb6e4a638bb1790b6350` |
| 2 | random beacon (see below) | `00b93ef617f4fd56743d88a94a997a156f2e16969f55513eae906138478864fa0160af312b1d6147abd766c0dda6d71d2c4a8c1f8cd22172d5274c38b629bb33` |

**Beacon.** The source is the hash of Ethereum mainnet block **26573454**. It was committed to at
2026-12-06T20:07:03Z, when the latest block was 26573444, so the block was ten blocks in the future.

- Block hash: `0x09f5e16863e265f5057c35a504d855cbb02fd25416754f56f2f81685e78d9eb5`. Three independent RPC providers
  agreed on it.
- Beacon value: the 32-byte block hash.

```
ark-ceremony phase1-beacon --in phase1_0001.bin --out phase1_final.bin \
  --beacon 09f5e16863e265f5057c35a504d855cbb02fd25416754f56f2f81685e78d9eb5 --iterations-exp 30
```

## Phase 2: per circuit (BGM17, δ)

**Beacon (both circuits).** The source is the hash of Ethereum mainnet block **26573484**. It was committed to at
2026-12-06T20:13:11Z, when the latest block was 26573474, after phase 1 had been finalized.

- Block hash: `0x049d35df94fb44770d0a731a00db86565990ab194e2469fd2911cf12ddca9ad1`. Three independent RPC providers
  agreed on it.
- Beacon value: the block hash followed by the circuit name in hex, so each circuit gets a distinct beacon.

### opening_proof

Circuit/phase-1 hash (`cs_hash`):
`79dfd335272e11c077010a247ab603b560ca4b81348dbcb6942b2da14bf09ca6223b1af8596dd69c2cf05b7b3455cf194f5165e35f4db096423493fc892d5e47`

| # | Contributor | Contribution hash (SHA-512) |
|---|---|---|
| 1 | coordinator machine (OS randomness) | `2d4629e11bce1786e792bbb4995bae1539e138520e5a17aca4d19078da04cfc74922381550894a12450c5df6318f41f49027d8b56cf6670fbed69b5afc95cca2` |
| 2 | random beacon | `335c19f5c135553680143aec78c37dc0662c1d6cb6b0840db1ae64e9c18a18dd0cbcaf37c5c19e664ad824c7fd512d5f96a709086e30f0192ec2d2117484909c` |

Beacon value: `049d35df94fb44770d0a731a00db86565990ab194e2469fd2911cf12ddca9ad16f70656e696e675f70726f6f66`

### hash_tie

Circuit/phase-1 hash (`cs_hash`):
`a3b980c37d6982ca33c43a3fca57b7871457a199daea0871a696ffb71319526544bea6fc5b4a1112dea1e86e9f573f98ddee3760357d67ad3b95bc6b03afa8e7`

| # | Contributor | Contribution hash (SHA-512) |
|---|---|---|
| 1 | coordinator machine (OS randomness) | `f6afa3fb1bf17663cc208cbca377dd0cae2b7430d39c0922ab1b7b79bf5b5a014b8b92f21ad592d9fbba604981144790dd8cfae8342a52e234552bcd68f89e50` |
| 2 | random beacon | `514a2ae3a520d395229cc6428fe5d5db6b30f5a074c170d6ccb15e1fbc8dc777ca2c3698cafccc08dfe3674b191d61197534924cb5ab704239bd472fbc583666` |

Beacon value: `049d35df94fb44770d0a731a00db86565990ab194e2469fd2911cf12ddca9ad1686173685f746965`

## Transcript files

The files are not committed: they are tens of MB each and are listed in `ceremony/.gitignore`. They are to be
published separately. Anyone can re-verify the keys from the final files plus the r1cs.

| File | sha256 |
|---|---|
| phase1_0000.bin (initial) | `c2ab90af00b9fd610680e9c3c7eac84089006b67c6b17795e3f7e62bc4a95373` |
| phase1_0001.bin | `5e94ead25054ca624e3cc51d9d341f9377582658079f22c384fb93dbef838b17` |
| **phase1_final.bin** | `ed79b76153dd8c579881e224388592e29847c942303f6a5056ab3aeb36c034ee` |
| opening_proof_0000.bin (initial) | `59e1d196fa5e0c98e4d43259bbf846687d01be04f3397b215d92df0892280342` |
| opening_proof_0001.bin | `da2d32846b019135c5c9cc7644487f0a87d4135bdc1293e94e0dbbc1315c3e3d` |
| **opening_proof_final.bin** | `ebd0d5d89db4315af4210cf0f780cc3f0645a11829c94e753bfac705279b4db0` |
| hash_tie_0000.bin (initial) | `29b4b2ade24e72944f38b33283b4c5ac8dc272487524abf1b8db713f8d0655f9` |
| hash_tie_0001.bin | `b370d21182e148945d0a3df0cf8ee466a58ab0080b9a6cf8f8737d926d93d796` |
| **hash_tie_final.bin** | `dd73e45f452afb6348fcc3acf309d378cae07ea21dc3b7004245f1aaac8ca19c` |

## Outputs

`build_circuit.sh <circuit> --phase1 phase1_final.bin --phase2 <circuit>_final.bin` produced these outputs, all marked
`INSECURE_DEV_SETUP = false`:

| File | sha256 |
|---|---|
| `packages/zkp-circuits/circom-circuits/build/opening_proof/opening_proof.arkvk` | `e7884cd59e47c2cb9d2faeda565629348a433556d028e6c2e6265db2fca276cc` |
| `packages/zkp-circuits/circom-circuits/build/hash_tie/hash_tie.arkvk` | `80975b607cdd92a850e4b01fc544c60ddbf8ca0ac056d3b0e8bcedaa93a5fcc8` |
| `packages/core/contracts/proofs/opening_proof.sol` | `8d1bd5dfe9e94d290b9c2a4a62cec3de11f3d55b5103e66e8a6dbedb999180cc` |
| `packages/core/contracts/proofs/hash_tie.sol` | `a9a56599865e8cb35071b1c74a452b81270a7e0751c15d87d70ba4f1ffbe290e` |

## How to verify

```bash
cargo build --release -p groth16-ark --features native,parallel --bins
packages/zkp-circuits/scripts/build_circuit.sh opening_proof   # and hash_tie; check the r1cs sha256 above
target/release/ark-ceremony phase1-verify --in phase1_final.bin
target/release/ark-ceremony phase2-verify --phase1 phase1_final.bin --r1cs opening_proof.r1cs --in opening_proof_final.bin
target/release/ark-ceremony phase2-verify --phase1 phase1_final.bin --r1cs hash_tie.r1cs --in hash_tie_final.bin
```

Each command prints the contribution hashes, which must match the tables above.

To check the beacon contributions, recompute them yourself:
1. Look up each block's hash.
2. Run `phase*-beacon` on the `_0001` file with the beacon value above.
3. Check that the output's sha256 equals the `_final` file's.

The beacon step is deterministic, so this reproduces the final files exactly.

To check the keys, export from the final files into a scratch directory, then compare the `.arkvk` with the committed
one:

```bash
target/release/ark-ceremony export --phase1 phase1_final.bin --r1cs opening_proof.r1cs --in opening_proof_final.bin --out-dir /tmp/x --name opening_proof
```
