# Known-answer vectors

Published test vectors, cut down to the parameter sets this crate uses. `tests/kat.rs` runs the
pinned library versions against them.

| File | Source | Contents |
|---|---|---|
| `mlkem1024.json` | NIST ACVP | ML-KEM-1024 key generation, encapsulation, decapsulation, encapsulation-key checks |
| `mldsa87.json` | NIST ACVP | ML-DSA-87 key generation, verification, deterministic signing (external interface, pure) |
| `p521.json` | NIST ACVP, Wycheproof | ECDSA P-521 with SHA-512 verification, key generation, ECDH including invalid points |
| `symmetric.json` | Wycheproof | HKDF-SHA-512, AES-256-GCM with 96-bit nonces |

Sources:

- NIST ACVP: `usnistgov/ACVP-Server`, commit `3adf0837732eab0f801b387692b2db2166687208`, the
  `internalProjection.json` files under `gen-val/json-files/`.
- Wycheproof: `C2SP/wycheproof`, commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`, `testvectors_v1/`.

To regenerate, download the files named at the top of `trim.py` and run it.
