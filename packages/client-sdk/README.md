# @nihilium-pq/client-sdk

Browser/Node SDK for the Nihilium protocol: seal a secret to a set of processors so that chosen
groups of them (any **k of n**, or any structure you list) can release it once on-chain conditions
hold, then recover it through one such group (unsealing). This package is a thin, configured wrapper over
`@nihilium-pq/core` — it selects processors/datastreams from the registry and wires them into the two
high-level clients, `NihiliumSealingClient` and `NihiliumUnsealingClient`.

> The low-level single-share process classes are **not** part of the public API. Use the clients
> below.

## Install

```bash
npm install @nihilium-pq/client-sdk
```

`@nihilium-pq/client-sdk` re-exports everything from `@nihilium-pq/core`, so you can import the clients,
`types`, `createRevealOnlyCollection`, `NETWORK_IDS`, the vault functions, the payment providers,
and the state stores directly from it.

## Browser and Node

The package ships two builds, selected automatically by the `browser` / `node` export conditions.
The client surface is identical; `default` resolves to the browser build, so existing consumers and
bundlers are unaffected.

|  | Browser (`default`) | Node |
|---|---|---|
| Entry | `src/index.ts` | `src/index.node.ts` |
| Dependencies | all inlined — standalone | published deps external, `@nihilium-pq/*` inlined |
| Extra surface | — | `./server` (`NihiliumServerPayment`) |

Both re-export `src/common_index.ts`, the shared surface, mirroring the layout of `@nihilium-pq/core`.

The split exists because a single browser bundle cannot run under Node: browser entries of
dependencies may create workers from `blob:` URLs that Node's `Worker` cannot load — a failure that
appears only when proving, never at import. The Node build resolves the `node`
condition instead and leaves published dependencies external so they run their own environment
logic rather than being re-plumbed by a bundler.

`./server` is node-only on purpose: `NihiliumServerPayment` holds an API key and must not be
reachable from browser code.

It is the server half of `NihiliumPaymentProvider`. The browser posts `{ processorAddress, requestId }`
to your server at `PROCESSOR_TOKEN_PATH` (`/api/request-processor-token`). Your server checks its
own caller, then asks Nihilium:

```ts
import { NihiliumServerPayment } from "@nihilium-pq/client-sdk/server";

const payment = new NihiliumServerPayment("https://api.nihilium.io", process.env.NIHILIUM_API_KEY!);

app.post("/api/request-processor-token", async (req, res) => {
  if (!isSignedIn(req)) return res.status(403).end();   // the route spends your credits
  const { processorAddress, requestId } = req.body;
  res.json(await payment.getProcessorToken(processorAddress, requestId));
});
```

In the browser, send the credential that `isSignedIn` checks:

```ts
new NihiliumPaymentProvider("https://your-server.example", {
  headers: () => ({ Authorization: `Bearer ${session.token}` }),
});
```

The token is bound to one processor and one request body, and the processor accepts it once, so the
browser can hold it safely.

### Maintaining the Node build

Its externals are derived, not hand-listed. After changing dependencies:

```bash
npm run build:js:node && npm run deps:node
```

`deps:node` reports every external the bundle reaches for and fails if one is undeclared. A package
whose ESM/CJS interop breaks under Node's resolver (verify with `node -e "import('pkg')"`) belongs
in the `INLINE` list in `vite.config.node.mjs` instead.

## Concepts

- **Seal** → produces a `NihiliumSeal`. Each processor returns a *package*: a one-time P-521 key and
  a one-time ML-KEM-1024 key, bound to the hash of your unseal conditions and signed twice (by the
  processor's key service and by its staked Ethereum identity). The client encrypts a fresh *vault
  seed* to those keys, once per qualifying group. **Sealing calls a paid endpoint**
  (`/request_seal`); supply a `PaymentProvider` for authorized processors.
- **Unseal** → each processor of a qualifying group releases its one-time private keys once it has
  verified your condition path on-chain; the client opens the seal with them. **Unsealing is never
  paid and takes no authorisation.**
- **Vault** → the seal carries the vault's public key. Anything encrypted to it opens only with the
  vault seed, which exists again only after an unseal.
- **Access structure** → who can open the seal. A number `k` means any k of the processors;
  otherwise list the qualifying groups yourself (`{ subsets: [[0], [1, 2]] }`: processor 0 alone,
  or 1 and 2 together).
- Store the `NihiliumSeal` yourself (it is JSON-serializable); you need it to unseal later. It holds
  the openings of your commitments: whoever has it can start an unseal, so keep it private.
- Both clients are **resumable**: they persist progress to an injectable state store (browser
  `localStorage` by default, in-memory otherwise), so a crash mid-flight can continue without
  re-charging processors.
- **Whose key is it?** A package is only worth something if its key service key is the one the
  processor registered. `selectProcessors` therefore takes the key from the processor and accepts it
  only if it hashes to the `hybridKeyId` of its registry entry; an entry without one is refused
  unless you pass `allowUnregisteredProcessorKeys` (local development only).

## Quick start

```ts
import {
  NihiliumClient,
  createRevealOnlyCollection,
  encryptForVault,
  NETWORK_IDS,
} from "@nihilium-pq/client-sdk";

const client = new NihiliumClient({
  apiUrl: "https://api.nihilium.io", // registry / endpoint-selection API
  network: NETWORK_IDS.SEPOLIA,
});

// 1) Choose an unseal policy. The built-in reveal-only template unseals as soon as the reveal
//    value is published to the datastream.
const { collection, template } = createRevealOnlyCollection(NETWORK_IDS.SEPOLIA);

// 2) Seal across 3 processors, any 2 of which can open the seal.
const sealing = await client.sealingClient({
  template,
  threshold: 2,
  processorCount: 3,
  // payment: new NihiliumPaymentProvider("https://your-server.example"),  // for paid processors
});
const seal = await sealing.start_sealing(0n /* metadata root, optional commitment */);

// 3) Put data in the vault. This needs only the seal, now or at any later time.
const blob = await encryptForVault(seal.vault_public_key!, "the secret to protect");

// Persist the seal and the blob: you need both to get the secret back.
const stored = JSON.stringify({ seal, blob });

// 4) Later: unseal through any 2 of the processors and decrypt.
const unsealing = await client.unsealingClient(JSON.parse(stored).seal, { collection });
await unsealing.start_unsealing([0, 1]); // any qualifying group of processor indices
console.log(await unsealing.decrypt_vault_blob_to_string(blob)); // "the secret to protect"
```

## Sealing

```ts
const sealing = await client.sealingClient({
  template,                 // an UnsealConditionTemplate (e.g. from createRevealOnlyCollection)
  threshold: 2,             // k: any k of the processors can open the seal
  processorCount: 3,        // n: processors to seal across (default: threshold)
  filter: { jurisdiction: ["US", "NL"], minStake: 10n ** 18n }, // optional processor selection
  payment: paymentProvider, // optional PaymentProvider; omit for unauthenticated processors
});

const seal = await sealing.start_sealing(metadataRoot);
```

- Returns an unstarted `NihiliumSealingClient`; call `start_sealing(metadataRoot)` to run it. The
  client generates the vault seed itself and drops it once the seal exists.
- Instead of `threshold`, pass `access: { subsets: [[0], [1, 2]] }` for a structure that is not a
  threshold. Each wrap of the vault seed costs 48 bytes plus the member list, so a 2-of-3 seal is
  about 5 KB of ciphertext and large thresholds grow with the number of k-subsets; the client
  refuses more than 20,000 of them.
- `data_stream_mapping` is auto-derived for single-datastream templates like reveal-only. For
  multi-datastream templates pass it explicitly:
  `start_sealing(metadataRoot, {}, { myStreamId: dataStreamAddress })`.
- Progress: `sealing.on(event => …)`, `sealing.get_status()`, `sealing.is_done()`, `sealing.get_seal()`.
- The client refuses a package that does not carry your commitments, names another processor or
  chain, or lacks either valid signature.

### Replay protection of the conditions

Released keys are encrypted to the requester's one-time reply key, and a processor releases only
to the key a condition path was proven for: the first step of every path carries that key's hash.
Whether this stops a second party that has seen a request (a relay, or the operator in front of a
processor's enclave) from resending it with a key of its own depends on the conditions:

- A path with a step that only the requester, or the party you named, can produce is protected
  when that step is bound to the key hash. ZKEmail (through its hash tie), a passport claim and a
  signature by an address fixed at sealing are bound by default.
- A path of public steps only (the reveal value published, a time delay) is **not** protected:
  everything on it can be redone by whoever has seen the request.

Check before sealing, per path, and show the reasons to the user:

```ts
if (!allPathsReplayProtected(template)) {
  for (const path of template.replayProtection().filter((p) => !p.protected)) {
    console.warn(`path ${path.path_name ?? path.path_index}: ${path.reason}`);
  }
}
```

`sealing.onWarning(w => …)` reports the same when `start_sealing` is called, and
`sealingClient({ …, requireReplayProtection: true })` refuses to seal such a template. The report
is stored in the seal's template, so `allPathsReplayProtected(seal.shared_unseal_template)` works
on a stored seal. It reads what each module declares about itself; it is not a proof.

## Unsealing

```ts
const unsealing = await client.unsealingClient(seal, { collection });
const vaultSeed = await unsealing.start_unsealing([0, 1]); // a qualifying group; omit for the first one
```

- Uses the processors and datastreams recorded in the seal (processor `i` ↔ `seal.packages[i]`).
- `start_unsealing` publishes the chosen reveal values to the datastream (batched), waits for them
  to become provable, produces the condition paths, and asks each processor to release its keys.
- What it returns is the vault seed (32 bytes, hex). Use `decrypt_vault_blob` /
  `decrypt_vault_blob_to_string` for data encrypted to the vault.
- Progress: `unsealing.get_status()`, `unsealing.is_done()`, `unsealing.get_access_structure()`.
- **A processor that releases wrong keys** makes `start_unsealing` throw a `WrongReleaseError`. Its
  `evidence` (also in `unsealing.get_wrong_releases()`) is what the slashing contract takes
  (`SlashingClient.reportWrongRelease` in `@nihilium-pq/registry`). Try another qualifying group.
- One reply key is used for a whole unseal, with every processor, and is kept in the unsealing
  state: the condition paths are proven for it. A resume uses the same key. An unseal started
  from scratch draws a new one, so steps that need an outside party (an email, a passport scan)
  are needed again.
- **A processor that does not answer** can be forced: `unsealing.build_unseal_request(i, { public: true })`
  gives a request to replay on-chain (`SlashingClient.openForcedExecution` and `replayPath`); the keys the
  processor then has to post go in with `unsealing.provide_released_keys(i, keys)`, and
  `unsealing.resume()` finishes the unseal. The request has to be built for this: it is proven for a
  release in the clear, and the posted keys are readable by everyone. A request made for your reply key
  cannot be forced on-chain, by you or by anyone who saw it.

## Resumability

Both clients persist state at every step. Inject a store and re-run to resume:

```ts
import { InMemorySealingStateStore } from "@nihilium-pq/client-sdk";

const store = new InMemorySealingStateStore(); // or your own ClientStateStore; localStorage in-browser
sealing.set_state_store(store);

try {
  await sealing.start_sealing(metadataRoot);
} catch {
  // A new client with the same store (and same inputs) picks up where it left off:
  const resumed = await client.sealingClient({ template, threshold: 2, processorCount: 3 });
  resumed.set_state_store(store);
  const seal = await resumed.start_sealing(metadataRoot); // no re-charge of completed processors
}
```

A resumed seal uses the same vault seed it started with. Unsealing works the same way with an
`InMemoryUnsealingStateStore`: processors that already released are not asked again.

## Zero-config helpers

For the default reveal-only policy and registry defaults:

```ts
import { getDefaultSealingClient, getDefaultUnsealingClient } from "@nihilium-pq/client-sdk";

const sealing = await getDefaultSealingClient({ threshold: 2, processorCount: 3 });
const seal = await sealing.start_sealing(metadataRoot);

const unsealing = await getDefaultUnsealingClient(seal);
const vaultSeed = await unsealing.start_unsealing([0, 1]);
```

## Scenarios

A **scenario** is a ready-made seal/unseal policy plus the client that drives it — unseal conditions,
proof production and the external services they talk to, wrapped so a caller only supplies the inputs
that are actually theirs. Each one lives under its own subpath:

```ts
import { … } from "@nihilium-pq/client-sdk/scenarios/zkemail";
```

The subpath is the path to use. These symbols are also re-exported from the package root for
compatibility, but the root surface is the protocol itself — scenarios are namespaced so the set can
grow without the root growing with it.

## Scenario: ZKEmail

Seal a value behind a **recovery email**: to unseal, the owner replies to a mail from the recovery
service, and a ZK proof of that reply satisfies the unseal conditions. The unseal path is
`[opening → HashTie → ZKEmail]`, compiled from `zk-email-full.json`; the only user input it needs is a
hash of the recovery address, so the address itself is never published.

Sealing mints a **vault seed**: the seed is what the k-of-n threshold protects and is then discarded,
and the vault's public key is published on the seal. Your value is encrypted *to that public
key*, which is why more data can be added to the same vault later with no unseal and no network — see
[Encrypting into the vault later](#encrypting-into-the-vault-later).

### 1. Check the address before you seal

```ts
import { checkEmailDomain, domainVerdict } from "@nihilium-pq/client-sdk/scenarios/zkemail";

const check = await checkEmailDomain("https://zkemail.nihilium.io", "user@example.com");

switch (domainVerdict(check)) {
  case "eligible":
    break;                       // the registry holds a DKIM key for it — safe to seal
  case "needs_registration":     // provable, but the service must observe the current key first
  case "unverified":             // no DKIM record found; recovery would be a guess
    throw new Error(
      `Send any email from this address to recovery@nihilium.io to register ${check.domain}, ` +
      `then check again — or use an address at another domain.`);
  case "unsupported":
    throw new Error(`${check.domain} cannot be proven against; it is not recoverable.`);
}
```

Only the **domain** is sent, never the full address. Do this before sealing: a seal made against an
address that cannot be proven produces a vault nobody can ever open, and that failure only surfaces at
recovery time, when nothing can be done about it. Read the verdict through `domainVerdict` rather than
the raw flags — a response with every flag `false` means *no record found*, not approval.

### 2. Seal

```ts
import { ZKEmailSealingClient } from "@nihilium-pq/client-sdk/scenarios/zkemail";
import { NETWORK_IDS, NihiliumPaymentProvider } from "@nihilium-pq/client-sdk";

const sealing = await ZKEmailSealingClient.create({
  email: "user@example.com",
  threshold: 3,                  // k — processors required to recover
  processorCount: 5,             // n — processors to seal across (default: threshold)
  network: NETWORK_IDS.SEPOLIA,
  emailServiceUrl: "https://zkemail.nihilium.io", // recorded on the seal, so a recovery needs nothing else
  payment: new NihiliumPaymentProvider("https://your-server.example"),
});

const seal = await sealing.seal("my-super-secret-password");
await fs.writeFile("vault.nh", JSON.stringify(seal));   // the seal is all a recovery needs
```

`create()` selects processors and datastreams from the registry and initializes them; pass `processors`
/ `dataStreams` explicitly to override that (which is how you point every package at one processor for
local testing). `seal()` returns a `NihiliumSeal` carrying `vault_public_key`, the encrypted value and
the recovery email — nothing else has to be stored alongside it.

**Showing progress.** Sealing is one paid call and one local check per processor, then one
encryption. Subscribe to report on it:

```ts
const sealing = await ZKEmailSealingClient.create({
  …,
  // Structured — drive a progress bar from this.
  onSealProgress: (e) => console.log(`${e.completed}/${e.total}`, e.stage, e.processor_index),
  // Human-readable, derived from the same events: "Requesting keys from processor 2 of 5..."
  onProgress: (message) => console.log(message),
});
```

`completed` is derived from persisted state, so a **resumed** seal reports the work already done rather
than restarting at zero. Steps are counted, not time-weighted.

### 3. Unseal

```ts
import { ZKEmailUnsealingClient, ZKEmailUnsealPhase } from "@nihilium-pq/client-sdk/scenarios/zkemail";

const seal = JSON.parse(await fs.readFile("vault.nh", "utf8"));

const unsealing = await ZKEmailUnsealingClient.fromSeal(seal, {
  network: NETWORK_IDS.SEPOLIA,
  onPhase: (phase) => {
    if (phase === ZKEmailUnsealPhase.AwaitingEmailReply) {
      showBanner("Check your inbox and reply to the recovery email.");
    }
  },
  onProgress: (message) => console.log(message),
});

const recovered = await unsealing.unseal();   // "my-super-secret-password"
```

`fromSeal` resolves the processors, datastreams and contract address map recorded in the seal, so it
takes no positional arguments and no `emailServiceUrl` (the seal carries one; pass it to override).
`unseal()` runs the whole flow — recovery-email exchange, proof production across k processors, and
decryption of the vault blob.

Drive UI off `onPhase`, not the progress strings, which are free to be reworded. The phases are
`Preparing → AwaitingEmailReply → Proving → Unsealing → Done`. **`AwaitingEmailReply` is unbounded** —
it waits on a human — so it is the one phase to show as indeterminate.

To fail fast on a seal whose domain has since become unrecoverable:

```ts
const verdict = domainVerdict(await unsealing.checkRecoveryEmailDomain());
```

### Encrypting into the vault later

The published `vault_public_key` means anyone holding the seal can add data to the vault without an
unseal, without the recovery email, and without touching the network:

```ts
import { encryptForVault } from "@nihilium-pq/client-sdk";

// Any time after sealing — no unseal, no key material, no network.
const blob = await encryptForVault(seal.vault_public_key!, "a second secret");

// Recoverable only by a real k-of-n unseal, with the same client that recovered the value.
await unsealing.unseal();
const secondSecret = await unsealing.decrypt_vault_blob_to_string(blob);
```

`decrypt_vault_blob` returns the raw `Uint8Array` for non-text payloads. Both require a finished
unseal: that is what puts the vault seed back in memory.

### Resuming a ZKEmail flow

The ZKEmail clients inherit the state stores described in [Resumability](#resumability), and persist the
scenario's own work too: a resumed unseal reuses the same email subject rather than sending a second
recovery email, and a resumed seal re-embeds the same ciphertext rather than re-encrypting under a fresh
ephemeral key.

### Notes

- Seals made by earlier protocol versions (2.x: composite keys, opening proofs) are a different
  format and cannot be opened by this client.
- `hashEmailAddress(address)` is exported for callers that need the value the circuit commits to. It
  rejects addresses over 256 bytes rather than truncating, since a truncated hash produces a proof that
  will never verify.

## Endpoint selection

- `new NihiliumClient({ apiUrl })` sets the registry API for that client, or call `setApiEndpoint(url)`
  to set the module-level default used by the helpers.
- `client.selectProcessors(filter, count)` / `client.selectDataStreams(filter, count)` resolve raw
  endpoints if you want to build a client manually. `selectProcessors` fetches each processor's
  hybrid verifying key from its `/identity` and accepts it only if it hashes to the registry
  entry's `hybridKeyId` and the processor reports the entry's Ethereum address.
- Filters support `jurisdiction`, `excludeJurisdiction`, `minStake`, `tor`, and a custom `where`
  predicate.
