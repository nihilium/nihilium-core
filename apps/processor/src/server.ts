import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import { router as apiRouter } from './routes/api';
import { Processor, deployedProtocolContracts, NETWORK_IDS, createRpcProvider, parseRpcEndpoints, cryptoTools } from '@nihilium/core';
import { buildPaymentVerifier } from './payment';
//Only for debugging purposes
//import { Processor, deployedProtocolContracts, NETWORK_IDS } from '../../../packages/privacy-lib/src/index';
//import { Processor, deployedProtocolContracts, NETWORK_IDS } from '@nihilium/core/src/index';
import yargs from 'yargs';
import { hideBin } from 'yargs/helpers';
import { ethers } from 'ethers';
import { createEvidenceStore } from './evidence';
dotenv.config();
const app = express();
const PORT = process.env.PORT || 3000;

// Processor key secrets: hex strings of at least 16 bytes (32 recommended) from which the Bandersnatch
// signing and HE keys are derived (HKDF-SHA512, reduced mod the subgroup order; see crypto-rs `keys`).
// Throws with the env var name/index on failure.
function assertValidKeySecret(secret: string, label: string, purpose: 'signing' | 'he'): void {
  const hex = secret.startsWith('0x') ? secret.slice(2) : secret;
  if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0) {
    throw new Error(`${label} is not a hex string.`);
  }
  try {
    cryptoTools.deriveKeypair('0x' + hex, purpose);
  } catch (e) {
    throw new Error(`${label} is not a valid key secret: ${(e as Error).message}`);
  }
}

// Parses a comma-separated list of key secrets, validating every entry. registry-manager stores these
// as lists; the node uses the first.
function parseKeySecretList(raw: string | undefined, label: string, purpose: 'signing' | 'he'): string[] {
  const keys = (raw ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  keys.forEach((key, i) => assertValidKeySecret(key, `${label}[${i}]`, purpose));
  return keys;
}

async function main() {
  // Unified env names (PROCESSOR_*), shared with registry-manager. No legacy
  // fallbacks: the process fails if the expected variable is not set.
  const envProcessorPrivateKey = process.env.PROCESSOR_PRIVATE_KEY;
  const signingKeys = parseKeySecretList(process.env.PROCESSOR_SIGNING_PRIVATE_KEYS, 'PROCESSOR_SIGNING_PRIVATE_KEYS', 'signing');
  const heKeys = parseKeySecretList(process.env.PROCESSOR_HE_PRIVATE_KEYS, 'PROCESSOR_HE_PRIVATE_KEYS', 'he');
  const envSigningPrivateKey = signingKeys[0];
  const envHePrivateKey = heKeys[0];

  const argv = await yargs(hideBin(process.argv))
        .option('processor-private-key', {
            alias: 'ppk',
            type: 'string',
            description: 'Private key for the processor wallet',
            required: !envProcessorPrivateKey,
        })
        .option('private-key-signing', {
            alias: 'pk',
            type: 'string',
            description: 'Private key for the wallet',
            required: !envSigningPrivateKey,
        })
        .option('private-key-private-he', {
            alias: 'pkhe',
            type: 'string',
            description: 'Private key for the wallet',
            required: !envHePrivateKey,
        })
        .option('contract-address', {
            alias: 'ca',
            type: 'string',
            description: 'Datastream contract address',
            required: !process.env.CHAINED_PROOF_CONTRACT_ADDRESS,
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
            default: 3005,
        })
        .option('chain-id', {
            alias: 'cid',
            type: 'number',
            description: 'Chain ID for the Ethereum node',
            required: !process.env.CHAIN_ID,
        }).argv;

    const processorPrivateKey = (argv.processorPrivateKey || envProcessorPrivateKey) as string;
    const privateKey = (argv.privateKey || envSigningPrivateKey) as string;
    const privateKeyHE = (argv.privateKeyHE || envHePrivateKey) as string;
    const chainId = (argv.chainId || process.env.CHAIN_ID || 1337) as number;  
    const contractAddress = deployedProtocolContracts[chainId]["ChainedProofV2"]?.address as string;
    const openingProofAddress = deployedProtocolContracts[chainId]["opening_proof"]?.address as string;
    // const rpcUrl = (argv.rpcUrl || process.env.RPC_URL) as string;
    // const chainId = (argv.chainId || process.env.CHAIN_ID || 1337) as number;
    // const port = (argv.port || process.env.PORT || 3005) as number;
  // Load environment variables
  
  const rpcUrls = parseRpcEndpoints(argv.rpcUrl || process.env.RPC_URL);

  const port = (argv.port || process.env.PORT || 3006) as number;

  if (!privateKey || !contractAddress || rpcUrls.length === 0) {
      throw new Error("Missing required configuration: private key, contract address, or RPC URL.");
  }

  // Validate the resolved key secrets (covers secrets supplied via CLI, not just env).
  assertValidKeySecret(privateKey, 'processor signing key secret', 'signing');
  assertValidKeySecret(privateKeyHE, 'processor HE key secret', 'he');

  console.log(chainId, rpcUrls.join(','), contractAddress);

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
   // Parse URL-encoded bodies
  app.locals.processor = new Processor(
    privateKey, 
    privateKeyHE,     
    contractAddress, 
    openingProofAddress, 
    wallet);
    await app.locals.processor.initialize();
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
