import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import { router as apiRouter } from './routes/api';
import { Processor, LocalKeyBackend, EnclaveKeyBackend, deployedProtocolContracts, createRpcProvider, parseRpcEndpoints } from '@nihilium-pq/core';
import { buildPaymentVerifier } from './payment';
import yargs from 'yargs';
import { hideBin } from 'yargs/helpers';
import { ethers } from 'ethers';
import { createEvidenceStore } from './evidence';
dotenv.config();
const app = express();

/** A required 32-byte secret from the environment, as 0x-prefixed hex. Never logged. */
function secret32(name: string): string {
  const raw = (process.env[name] ?? '').trim();
  const hex = raw.startsWith('0x') ? raw.slice(2) : raw;
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error(`${name} must be set to 32 bytes of hex (64 characters). Generate one with: openssl rand -hex 32`);
  }
  return '0x' + hex;
}

/** The address of a deployed protocol contract on `chainId`; fails with the contract's name if it is missing. */
function contractAddress(chainId: number, name: string): string {
  const address = deployedProtocolContracts[chainId]?.[name]?.address as string | undefined;
  if (!address) {
    throw new Error(`${name} is not deployed on chain ${chainId} (no entry in the core deployment file)`);
  }
  return address;
}

async function main() {
  // Three secrets, none with a fallback: the process fails if one is missing.
  //   PROCESSOR_PRIVATE_KEY   the staked Ethereum identity; signs package commitments and release receipts
  //   PROCESSOR_SIGNING_SEED  seed of the hybrid (ECDSA P-521 + ML-DSA-87) key packages are signed with
  //   PROCESSOR_STORAGE_KEY   wraps the one-time private keys that travel inside sealed packages;
  //                           losing it makes every package this processor ever issued unrecoverable
  // The last two are the key service, held by this process (a non-TEE guardian). They are replaced
  // by PROCESSOR_KEY_SERVICE_URL when the key service is an enclave.
  const envProcessorPrivateKey = process.env.PROCESSOR_PRIVATE_KEY;

  const argv = await yargs(hideBin(process.argv))
        .option('processor-private-key', {
            alias: 'ppk',
            type: 'string',
            description: 'Private key of the staked Ethereum identity',
            required: !envProcessorPrivateKey,
        })
        .option('rpc-url', {
            alias: 'rpc',
            type: 'string',
            description: 'RPC URL for the Ethereum node; a comma-separated list uses the first as primary and the rest as rotating fallbacks',
            required: !process.env.RPC_URL,
        })
        .option('port', {
            alias: 'p',
            type: 'number',
            description: 'Port to run the server on',
        })
        .option('chain-id', {
            alias: 'cid',
            type: 'number',
            description: 'Chain ID for the Ethereum node',
            required: !process.env.CHAIN_ID,
        }).argv;

  const processorPrivateKey = (argv.processorPrivateKey || envProcessorPrivateKey) as string;
  const chainId = Number(argv.chainId || process.env.CHAIN_ID);
  // Where the key service runs. With PROCESSOR_KEY_SERVICE_URL it is an enclave (apps/tee-verifier)
  // and this process holds no key that decrypts anything; the two secrets must then NOT be set here.
  const keyServiceUrl = (process.env.PROCESSOR_KEY_SERVICE_URL ?? '').trim();
  if (keyServiceUrl && (process.env.PROCESSOR_SIGNING_SEED || process.env.PROCESSOR_STORAGE_KEY)) {
    throw new Error('PROCESSOR_KEY_SERVICE_URL is set: the key service is an enclave, so PROCESSOR_SIGNING_SEED and PROCESSOR_STORAGE_KEY must not be set in this process.');
  }
  const backend = keyServiceUrl
    ? new EnclaveKeyBackend(keyServiceUrl)
    : new LocalKeyBackend(secret32('PROCESSOR_SIGNING_SEED'), secret32('PROCESSOR_STORAGE_KEY'));

  // The contracts this processor pins. A condition path must start with the opening step and must
  // prove the reveal value published in a data stream, through these verifiers.
  const config = {
    chained_proof: contractAddress(chainId, 'ChainedProofV2'),
    opening_verifier: contractAddress(chainId, 'OpeningVerifier'),
    anchor: {
      keccak_tree_entry: contractAddress(chainId, 'KeccakTreeEntry'),
      merkle_tree_proof: contractAddress(chainId, 'MerkleTreeProof'),
      top_level_merkle_proof: contractAddress(chainId, 'TopLevelMerkleProof'),
    },
    // Optional allow-list of data stream contracts; unset accepts any data stream a path names.
    data_streams: (process.env.PROCESSOR_DATA_STREAMS ?? '').split(',').map((s) => s.trim()).filter(Boolean)
      .map((a) => ethers.getAddress(a)),
  };

  const rpcUrls = parseRpcEndpoints(argv.rpcUrl || process.env.RPC_URL);

  const port = Number(argv.port || process.env.PORT || 3006);

  if (rpcUrls.length === 0) {
      throw new Error("Missing required configuration: RPC URL.");
  }
  // Hosts only: provider URLs can carry API keys.
  console.log(`chain ${chainId}, ChainedProofV2 ${config.chained_proof}, OpeningVerifier ${config.opening_verifier}`);

  // Primary endpoint carries all traffic, the rest are rotating fallbacks. The network is static so
  // ethers trusts the configured chain id instead of performing an eth_chainId roundtrip (and throwing
  // "network changed") against whichever endpoint happens to answer.
  const provider = createRpcProvider(rpcUrls, chainId);
  // Check every endpoint up front: a fallback on the wrong network is worse than no fallback, and the
  // static network the provider pins means ethers would never ask.
  for (const endpoint of await provider.verifyEndpoints()) {
      console.log(`RPC endpoint ${endpoint.host}: ` +
          (endpoint.wrongChain ? 'WRONG CHAIN, will not be used'
              : endpoint.healthy ? 'ok' : `unavailable (${endpoint.lastError})`));
  }
  const wallet = new ethers.Wallet(processorPrivateKey, provider);

  // Create Express app


  // Middleware
  app.use(cors({ origin: '*' })); // Allow all origins
  // inflate: false rejects compressed bodies (415) before decoding. Express 5's body-parser
  // decodes br/zstd, which exposes the Brotli decoder (CVE-2026-111497) to unauthenticated input.
  app.use(express.json({ limit: '50mb', inflate: false }));
  app.use(express.urlencoded({ extended: true, limit: '50mb', inflate: false }));
  const processor = new Processor(
    backend,
    wallet,
    { ...config, data_streams: config.data_streams.length > 0 ? config.data_streams : undefined });
  app.locals.processor = processor;
  const id = await processor.identity();
  console.log(`Processor ${id.processor_id}, hybrid key id ${id.hybrid_key_id}, key service: ${keyServiceUrl ? 'enclave' : 'this process'}`);
  const paymentVerifier = buildPaymentVerifier(process.env, wallet.address);
  if (paymentVerifier) {
    console.log(`Payment verification enabled (${paymentVerifier.name}), processor ID: ${wallet.address}`);
    app.locals.paymentVerifier = paymentVerifier;
  } else {
    console.warn('Payment verification disabled — NIHILIUM_JWKS_URL not set');
  }
  app.locals.evidenceStore = await createEvidenceStore();
  console.log(`Evidence store quorum: ${app.locals.evidenceStore.quorumLabel}`);
  // Routes
  app.use('/', apiRouter);

  // Allow larger POST requests by increasing the body size limit


  const healthStrict = process.env.EVIDENCE_HEALTH_STRICT === 'true';

  // Health check endpoint
  app.get('/health', async (req, res) => {
    const evidence = await app.locals.evidenceStore.checkHealth();
    // Hosts only: provider URLs carry API keys and this route is unauthenticated — and it is what the
    // container healthcheck probes, so RPC state stays informational and never changes the status code.
    const endpoints = provider.getEndpointHealth();
    const payload = {
      status: evidence.healthy ? 'ok' : 'degraded',
      timestamp: new Date().toISOString(),
      evidence,
      rpc: {
        endpoints: endpoints.length,
        healthy: endpoints.filter(e => e.healthy).length,
        primaryHealthy: endpoints[0]?.healthy ?? false,
        detail: endpoints,
      },
    };
    if (healthStrict && !evidence.healthy) {
      res.status(503).json(payload);
      return;
    }
    res.status(200).json(payload);
  });

  // Start server
  app.listen(port, () => {
    console.log(`Server running on port ${port} in ${process.env.NODE_ENV} mode`);
  });

  return app;
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
