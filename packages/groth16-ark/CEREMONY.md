# Trusted-setup ceremony

The Groth16 keys of `opening_proof` and `hash_tie` need a trusted setup. Whoever knows the setup's secrets (the
"toxic waste") can forge proofs. For `opening_proof` that means unsealing any seal. The keys in the repository come
from `ark-setup dev`, a deterministic setup whose secrets anyone can recompute. They are marked INSECURE-DEV and must
not be deployed to production. The deploy script refuses them on mainnets.

`ark-ceremony` runs a multi-party setup instead. The result is secure if **at least one contributor in each phase
was honest**: they used fresh randomness and kept no copy of their secret. Nobody has to trust the coordinator or any
other single participant.

## Structure

| Phase | What | Contributors update | Shared by |
|---|---|---|---|
| 1 | Powers of tau on BLS12-381 for domains up to 2^16 (`opening_proof` has 52,548 constraints; `hash_tie` 749) | τ, α, β | every circuit |
| 2 | Circuit-specific (BGM17), one per circuit | δ | one circuit |

Each phase ends with a **random beacon** contribution: SHA-256 applied 2^k times to a public value that nobody could
know in advance, such as a future Ethereum block hash or a drand round announced beforehand. The beacon is
reproducible by anyone, so it adds no trust assumption. Its only job is to make the last human contribution
unpredictable.

Every file holds the current parameters plus one record per contribution: the contributor's updated key points and a
proof of knowledge of their secret, bound to the transcript so far. One file is enough to verify the whole ceremony
up to that point. A phase-2 file is bound to the exact r1cs and phase 1 it was started from (`cs_hash`).

## Commands

Build once: `cargo build --release -p groth16-ark --features native,parallel --bins` (binary in `target/release/`).

```bash
# coordinator: start phase 1
ark-ceremony phase1-new --power 16 --out phase1_0000.bin

# each contributor, in turn, on the latest file
ark-ceremony phase1-contribute --in phase1_0003.bin --out phase1_0004.bin --entropy "<anything typed at random>"
#   -> prints "phase1 contribution 4: <hash>"; the contributor publishes this hash

# coordinator, after the last contribution: beacon, then verify
ark-ceremony phase1-beacon --in phase1_0010.bin --out phase1_final.bin --beacon <hex> --iterations-exp 30
ark-ceremony phase1-verify --in phase1_final.bin

# phase 2, per circuit, on the r1cs built by scripts/build_circuit.sh
ark-ceremony phase2-new --phase1 phase1_final.bin --r1cs opening_proof.r1cs --out opening_proof_0000.bin
ark-ceremony phase2-contribute --in opening_proof_0000.bin --out opening_proof_0001.bin --entropy "..."
ark-ceremony phase2-beacon --in opening_proof_0005.bin --out opening_proof_final.bin --beacon <hex> --iterations-exp 30
ark-ceremony phase2-verify --phase1 phase1_final.bin --r1cs opening_proof.r1cs --in opening_proof_final.bin

# keys, verifier and IPFS artifacts from the ceremony instead of the dev setup
packages/zkp-circuits/scripts/build_circuit.sh opening_proof --phase1 phase1_final.bin --phase2 opening_proof_final.bin
```

`build_circuit.sh` verifies the transcript before exporting. The exported keys have `INSECURE_DEV_SETUP = false`.

Every contributor should run `*-verify` on the file they received before contributing, and should check that their
own hash appears in the final verification output.

## Rules for contributors

- Contribute on a machine you control. Ideally it is offline during the contribution, and you wipe or power it off
  afterwards. The secret lives only in memory; `ark-ceremony` never writes it to disk.
- `--entropy` is mixed with the operating system's random source. It is a safeguard against a broken random source,
  not a replacement for one.
- Publish your contribution hash somewhere that others can tie to you (a signed message, a post).
- Contributions are strictly sequential: always contribute to the latest file, never to an older one.

## Timings and sizes

Measured on a 24-thread machine (phase 1 at 2^16):

| Step | Time | Memory | File |
|---|---|---|---|
| phase 1 contribution / beacon | 15–19 s | 145 MB | 36 MB |
| phase 1 verify | 7 s | 140 MB | |
| phase 2 new / verify / export, `opening_proof` | 91–93 s | 640 MB | 30 MB |
| phase 2 contribution / beacon, `opening_proof` | 5 s | 100 MB | 30 MB |
| phase 2 new / verify / export, `hash_tie` | 11 s | 140 MB | 0.5 MB |
| phase 2 contribution, `hash_tie` | 0.1 s | 4 MB | 0.5 MB |

Contributors need minutes, not hours. On a laptop, expect a few times longer than the table. The beacon adds
2^k SHA-256 iterations; k = 30 takes a few minutes on one core.

## Files to keep and publish

- `phase1_final.bin` and each `<circuit>_final.bin`: the full transcript. Anyone can re-verify the keys from these
  plus the r1cs.
- the r1cs of each circuit (its hash is bound into the phase-2 transcript), and the circom version that built it
- the list of contributors with their contribution hashes, and the beacon value and the source it came from

## Phase 1 source

This tool runs phase 1 itself. The alternative is to import the Zcash Sapling powers of tau (BLS12-381, 2^21, 87+
contributors), which would give phase 1 a much larger set of contributors. Its transcript is about 100 GB
(<https://archive.org/details/transcript_201804>) and would have to be verified in full before being truncated to
2^16. There is no importer for that format yet.
