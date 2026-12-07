# Poseidon2 — HorizenLabs reference instance for BLS12-381 Fr

Vendored verbatim from the Poseidon2 authors' reference implementation:

- Repository: https://github.com/HorizenLabs/poseidon2
- Commit:     `055bde3f4782731ba5f5ce5888a440a94327eaf3`
- File:       `plain_implementations/src/poseidon2/poseidon2_instance_bls12.rs`
- License:    MIT (`LICENSE-MIT`, copied from the same commit)
- sha256:     `648d7fbc7be21aac9fae3e30e79f547081daefbe1cd93930713ee31ea90adfcb`

Instances in that file (all `d = 5`, `R_F = 8`):

| t | R_P | internal matrix              | constants used here |
|---|-----|------------------------------|---------------------|
| 2 | 56  | [[2,1],[1,3]]                | RC2 (KAT only)      |
| 3 | 56  | J + diag(1,1,2)              | RC3 (active suite)  |
| 4 | 56  | J + diag(MAT_DIAG4_M_1)      | RC4, MAT_DIAG4_M_1 (KAT only) |
| 8 | 57  | J + diag(MAT_DIAG8_M_1)      | not used            |

Permutation (from `poseidon2.rs` at the same commit): external linear layer first; 4 full rounds
(add round-constant vector, x^5 on every lane, external matrix); 56 partial rounds (add `rc[r][0]`
to lane 0, x^5 on lane 0, internal matrix); 4 full rounds. External matrix for t=3 is circ(2,1,1);
t=4 uses the `matmul_m4` 4x4 matrix.

`kat.json` holds the upstream known-answer tests (`poseidon2_tests_bls12::kats`, input
`[0, 1, ..., t-1]`). `nihilium-codegen` refuses to run if the vendored file's sha256 differs from the
value above, and the Rust crate checks every KAT on each test run.

The repository defines only the permutation. The sponge built on top of it (`p2-sponge-v1`) is a
Nihilium specification; see `params/README.md`.
