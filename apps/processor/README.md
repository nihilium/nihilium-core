# Processor Web Service

The operator service of a Nihilium processor: it answers seal and unseal requests and keeps a durable record of both.

At sealing it returns a package of one-time public keys (P-521 and ML-KEM-1024), signed by the key service and by the staked Ethereum identity. At unsealing it checks that the request's condition path holds on-chain, stores the request, and only then releases the package's one-time private keys, encrypted to the requester.

## Features

- Express.js web server
- TypeScript support
- CORS enabled
- Quorum evidence store (W-of-N backend acks before slashable HTTP responses)
- Environment variable configuration

## Installation

```bash
cd apps/processor
npm install
```

## Development

```bash
npm run dev
npm run build
npm start
npm run test:build
```

## API Endpoints

- `GET /health` - Health check (includes evidence backend probe status)
- `GET /status` - API status
- `GET /identity` - Staked identity, hybrid verifying key and its id, pinned contracts
- `POST /request_seal` - Seal (paid when payment verification is on; evidence persisted before 200)
- `POST /request_unseal` - Unseal (never paid, never authorised; the request is persisted before any key is released; a request that does not hold gets 400). Keys are released only to the reply key the request's condition path was proven for. A request without a reply key (a release in the clear) gets 400: it is answered on-chain, in a forced execution.

## Evidence quorum store

Seal and unseal responses are **slashable**. The service persists to **N** configured backends and continues **only after at least W backends ack** durably (e.g. `3/3` or `3/5`). If quorum is not met, the client receives **503** and no success body.

Three kinds of record are written:

| `op` | Written | Contents |
|------|---------|----------|
| `seal` | before the seal response is sent | the request, the package and both signatures |
| `unseal` | after the request is verified, **before** any key is released | the full request (openings, condition path, proofs) and its hash |
| `release` | after the release | the receipt: hash of the released keys and its signature |

The `unseal` record is the operator's defence if a release is later challenged as early: it shows the conditions that held. Released keys are never stored.

| Mode | `EVIDENCE_QUORUM` | `EVIDENCE_BACKENDS` |
|------|-------------------|---------------------|
| Local dev (default) | `1/1` (unset) | unset → `data/evidence` |
| Single host 3/3 | `3/3` | 3 local paths |
| Multi-backend 3/5 | `3/5` | 5 backends (local and/or S3) |

### Environment variables

```
# W-of-N (required acks / total backends)
EVIDENCE_QUORUM=3/5

# JSON array; length must equal N
EVIDENCE_BACKENDS=[
  {"type":"local","path":"/data/e0","id":"e0"},
  {"type":"local","path":"/data/e1","id":"e1"},
  {"type":"s3","bucket":"my-bucket","region":"eu-west-1","prefix":"evidence/","id":"s3-eu"},
  {"type":"s3","bucket":"other","region":"us-east-1","endpoint":"https://...","id":"s3-us"},
  {"type":"local","path":"/data/e4","id":"e4"}
]

# Optional AES-256-GCM encryption at rest (64 hex chars = 32 bytes)
EVIDENCE_ENCRYPTION_KEY=

# If true, /health returns 503 when fewer than W backends are probe-healthy
EVIDENCE_HEALTH_STRICT=false
```

S3 backends use standard AWS credentials (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, etc.).

**Local vs Docker paths:** Use relative paths such as `data/e0` when running from `apps/processor` on your machine. Use absolute `/data/e0` only inside Docker (see `.env.example`). Paths starting with `/data` on the host require root and will fail with `EACCES`.

### Stored payload

Each record contains: `id` (SHA-256 of canonical JSON), `op`, `at`, `request`, `response`, `meta` (chain id, processor id, hybrid key id, package hash, and the request hash for `unseal` and `release`). Local backends use atomic write + `fsync` + rename under `records/`.

### Failure behavior

- Quorum not met → `503` with `{ error: "evidence_quorum_not_met", acked, required, total, failures }`
- Do not treat a failed persist as success; the processor must not return slashable output without durable evidence.

## Processor registration

Registering the processor is a separate process; use the registry-manager project.

## Core environment variables

```
PORT=3006
NODE_ENV=development
RPC_URL=https://sepolia-rollup.arbitrum.io/rpc
CHAIN_ID=421614
PROCESSOR_PRIVATE_KEY=0x...     # staked Ethereum identity
PROCESSOR_SIGNING_SEED=...      # 32 bytes hex: hybrid signing key of the key service
PROCESSOR_STORAGE_KEY=...       # 32 bytes hex: wraps one-time keys; losing it loses every package
```

The contract addresses (`ChainedProofV2`, `OpeningVerifier` and the data stream inclusion verifiers) come from the deployment file of `@nihilium-pq/core` for `CHAIN_ID`; the service refuses to start if one is missing. See `.env.example` for the full list.

## Docker

See `docker/docker-compose.processor.yml` for a `3/3` example with volume `processor_evidence` mounted at `/data`.
