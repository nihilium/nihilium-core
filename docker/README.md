# Docker Setup for Privacy Accounts

This directory contains Docker configurations for the privacy-accounts project.

## Services

### Processor Service

### Building the Processor Image

To build the processor Docker image:

```bash
# From the project root directory
docker build -f docker/Dockerfile.processor -t privacy-accounts-processor .
```

### Running with Docker

```bash
# Run the processor container
docker run -p 3006:3006 \
  -e PROCESSOR_PRIVATE_KEY=staked_identity_private_key \
  -e PROCESSOR_SIGNING_SEED=32_bytes_hex \
  -e PROCESSOR_STORAGE_KEY=32_bytes_hex \
  -e "RPC_URL=https://primary.example/rpc,https://backup1.example/rpc" \
  -e CHAIN_ID=11155111 \
  privacy-accounts-processor
```

### Running with Docker Compose

1. Copy the environment template and fill in your values:
```bash
cp docker/docker-compose.processor.yml docker-compose.yml
```

2. Edit the environment variables in the docker-compose.yml file

3. Start the service:
```bash
docker-compose up -d
```

4. Check logs:
```bash
docker-compose logs -f processor
```

5. Stop the service:
```bash
docker-compose down
```

### Datastream Service

#### Building the Datastream Image

To build the datastream Docker image:

```bash
# From the project root directory
docker build -f docker/Dockerfile.datastream -t privacy-accounts-datastream .
```

#### Running with Docker

```bash
# Run the datastream container
docker run -p 3006:3006 \
  -e PRIVATE_KEY=your_private_key \
  -e CONTRACT_ADDRESS=datastream_contract_address \
  -e "RPC_URL=https://primary.example/rpc,https://backup1.example/rpc" \
  -e CHAIN_ID=1337 \
  -v datastream_data:/app/apps/datastream-server/server-stream \
  privacy-accounts-datastream
```

#### Running with Docker Compose

1. Copy the environment template and fill in your values:
```bash
cp docker/docker-compose.datastream.yml docker-compose.yml
```

2. Edit the environment variables in the docker-compose.yml file

3. Start the service:
```bash
docker-compose up -d
```

4. Check logs:
```bash
docker-compose logs -f datastream
```

5. Stop the service:
```bash
docker-compose down
```

## Environment Variables

### Processor Environment Variables

The processor requires the following environment variables:

- `PROCESSOR_PRIVATE_KEY`: Ethereum private key of the staked identity. It signs the commitment on every package and the receipt of every release
- `PROCESSOR_SIGNING_SEED`: 32 bytes of hex; seed of the hybrid signing key (ECDSA P-521 + ML-DSA-87) of the key service
- `PROCESSOR_STORAGE_KEY`: 32 bytes of hex; wraps the one-time private keys inside sealed packages. Back it up: if it is lost, no package this processor ever issued can be unsealed
- `PROCESSOR_KEY_SERVICE_URL`: instead of the two secrets, the base URL of an enclave key service (`apps/tee-verifier`); the processor then holds no key that decrypts anything
- `PROCESSOR_DATA_STREAMS`: optional — comma-separated data stream contracts this processor accepts a publication in (default: any)
- `RPC_URL`: JSON-RPC endpoint(s). Comma-separated for a primary plus rotating fallbacks, e.g. `https://primary.example/rpc,https://backup1.example/rpc`; the first entry carries all traffic and every entry is checked against `CHAIN_ID` at startup, so a fallback on another network is never used
- `RPC_TIMEOUT_MS`: optional — hard deadline for one request against one endpoint (default: 15000)
- `RPC_COOLDOWN_MS`: optional — how long a failing endpoint is skipped; doubles per consecutive failure up to 5 minutes (default: 30000)
- `CHAIN_ID`: Chain ID for the Ethereum node. The contract addresses (`ChainedProofV2`, `OpeningVerifier`, the data stream inclusion verifiers) are read from the deployment file of `@nihilium-pq/core` for this chain; the service does not start if one is missing
- `PORT`: Port to run the server on (default: 3006)

### Datastream Environment Variables

The datastream service requires the following environment variables:

- `PRIVATE_KEY`: Private key for the wallet (must be the contract owner)
- `CONTRACT_ADDRESS`: Datastream contract address
- `RPC_URL`: JSON-RPC endpoint(s). Comma-separated for a primary plus rotating fallbacks, e.g. `https://primary.example/rpc,https://backup1.example/rpc`; the first entry carries all traffic and every entry is checked against `CHAIN_ID` at startup, so a fallback on another network is never used
- `RPC_TIMEOUT_MS`: optional — hard deadline for one request against one endpoint (default: 15000)
- `RPC_COOLDOWN_MS`: optional — how long a failing endpoint is skipped; doubles per consecutive failure up to 5 minutes (default: 30000)
- `CHAIN_ID`: Chain ID for the Ethereum node (default: 1337)
- `PORT`: Port to run the server on (default: 3006)

## API Endpoints

### Processor Endpoints

- `/health` - Health check endpoint

### Datastream Endpoints

- `/postData` - POST endpoint to add data to the stream
- `/proof/:value` - GET endpoint to retrieve proof for a value
- `/isProvable/:value` - GET endpoint to check if a value is provable
- `/globalTreeIndex` - GET endpoint to get the global tree index
- `/address` - GET endpoint to get the wallet address

## Health Check

- **Processor**: Uses the `/health` endpoint that returns:
```json
{
  "status": "ok",
  "timestamp": "2024-01-01T00:00:00.000Z"
}
```

- **Datastream**: Uses the `/address` endpoint for health checking (returns the wallet address)

## Security Notes

- The Dockerfile creates a non-root user (`processor`) for security
- Make sure to use environment variables or Docker secrets for sensitive data
- The default port 3006 is exposed, ensure proper firewall configuration in production 