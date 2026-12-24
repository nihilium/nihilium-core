# Registry tests

## Run

```bash
cd packages/registry
npm test                 # forge tests, then the client and dispute tests on anvil
forge test -vv           # forge tests only
npm run test:clients     # ProcessorClient / DatastreamClient / ConditionVerifierClient on a local anvil chain
npm run test:disputes    # the whole dispute path on anvil; needs @nihilium-pq/core built (hardhat compile + build:lib)
```

## What is covered

| Suite | Covers |
|-------|--------|
| `P521.t.sol`, `MLKEM1024.t.sol` | The two on-chain key checks the slashing authority calls: is this scalar the private key of this P-521 point, is this encapsulation key the one ML-KEM-1024 key generation yields for this seed. Vectors from independent reference implementations; gas bounds |
| `ProcessorRegistry.t.sol` | The registry's own rules: an address registers once; a hybrid key is stored by its hash and published in an event; rotation retires the old key but keeps its owner; a key cannot be taken by another processor; only the slashing authority holds and takes stake; a slash takes active and pending stake and retires the processor. `DatastreamRegistry`: slashing by operator |
| `SlashingAuthority.t.sol` | The three cases with stake that really moves, on real key material from the vectors of the Rust crate `nihilium-seal`: wrong release (either half, and what is not evidence), early release (undefended, defended by an on-chain replay, replays that do not defend), forced execution (answered, unanswered, never shown), bonds, the stake hold, the optional verifier registry. The EIP-712 digests equal the crate's |
| `ConditionVerifierRegistry.t.sol` | The condition registry: PURE/VIEW shape rules (PURE has no state deps, VIEW needs them, deps must be registered, no duplicates), DEPENDENCY entries never pass `isRegistered`, `verifyIntegrity` failing on changed own or dependency code and on a deregistered dependency (but not on storage changes), history kept across deregister/re-register (`wasRegisteredAt`, `getHistory`), names and aliases (a redeployment takes over an inactive holder's name, never an active one), committee-only access |
| `clients.anvil.ts` | The TS clients on anvil: register, hybrid key id registration, rotation and retirement, idempotent calls. `ConditionVerifierClient`: PURE/VIEW registration, aliases, deregistration, and the registry rebuilt from events matching the views |
| `disputes.anvil.ts` | Nothing mocked between the parties: real processors, a real data stream, the clients of `@nihilium-pq/core` and the contracts. A 2-of-3 seal; a wrong release caught by the client, reported and slashed; a refusal answered through forced execution (the condition path replayed on-chain, the keys posted, the seal opened with them); an early-release claim defended with the processor's stored request |

## Who signs what

A processor is its staked Ethereum address. It signs (EIP-712, domain `Nihilium` / `0.6` / chain id, no verifying
contract) the commitment to every package, `SealPackage(bytes32 packageHash)`, and the receipt of every release,
`ReleaseReceipt(bytes32 packageHash,bytes32 keysHash,bytes32 requestHash)`. Those two signatures are all the slashing
authority checks of a processor's keys. The hybrid key (ECDSA P-521 + ML-DSA-87) that also signs packages is checked
by clients only; the registry stores its keccak256 so a client can check the key a processor hands it.
