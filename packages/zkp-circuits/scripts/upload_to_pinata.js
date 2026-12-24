#!/usr/bin/env node

const fs = require('fs');
const path = require('path');
const https = require('https');
const FormData = require('form-data');
require('dotenv').config();

// Get circuit name from command line
const circuitName = process.argv[2];
const dryRun = process.argv.includes('--dry-run');
const allowInsecureDev = process.argv.includes('--allow-insecure-dev');
if (!circuitName || circuitName.startsWith('--')) {
  console.error('Usage: node upload_to_pinata.js <circuit_name> [--dry-run] [--allow-insecure-dev]');
  console.error('Example: node upload_to_pinata.js hash_tie');
  process.exit(1);
}

// Configuration
const PINATA_API_KEY = process.env.PINATA_API_KEY;
const PINATA_SECRET_API_KEY = process.env.PINATA_SECRET_API_KEY;

if (!dryRun && (!PINATA_API_KEY || !PINATA_SECRET_API_KEY)) {
  console.error('Error: PINATA_API_KEY and PINATA_SECRET_API_KEY must be set in .env file');
  process.exit(1);
}

// Define paths
const buildDir = path.join(__dirname, '../circom-circuits/build', circuitName);
const ipfsRefsDir = path.join(__dirname, '../src/ipfsrefs');
const arkDir = path.join(__dirname, '../../groth16-ark');

// File mappings: source file (relative to buildDir, or absolute) -> destination name. Everything comes from
// scripts/build_circuit.sh, so the proving key, verifying key and verifier contract are from the same setup.
const fileMapping = {
  [`${circuitName}.sol`]: 'verifier.sol',
  [`${circuitName}_js/${circuitName}.wasm`]: 'wasm.wasm',
  [`${circuitName}.arkkey`]: 'arkkey.arkkey',
  [`${circuitName}.arkvk`]: 'arkvk.arkvk',
  // The prover wasm is circuit-independent (same CID for every circuit). It must come from the same build as the
  // @nihilium-pq/groth16-ark glue bundled into the SDK, so upload after `npm run build -w @nihilium-pq/groth16-ark` and
  // rebuild the SDK from that same build.
  [path.join(arkDir, 'pkg-web/groth16_ark_bg.wasm')]: 'ark_prover.wasm',
  [path.join(arkDir, 'pkg-web-mt/groth16_ark_bg.wasm')]: 'ark_prover_mt.wasm',
};

/** Suite id and INSECURE-DEV flag from the `.arkvk` header: magic(6) | curve(1) | flags(1) | suite u64 LE | ... */
function readVkHeader() {
  const vk = fs.readFileSync(path.join(buildDir, `${circuitName}.arkvk`));
  if (vk.subarray(0, 6).toString('latin1') !== 'ARKVK1') throw new Error('not an .arkvk file');
  return { insecureDev: (vk[7] & 1) !== 0, suiteId: Number(vk.readBigUInt64LE(8)) };
}

function activeSuiteId() {
  const toml = fs.readFileSync(path.join(__dirname, '../../../params/suite.toml'), 'utf8');
  return Number(/^id\s*=\s*(\d+)/m.exec(toml)[1]);
}

async function uploadToIPFS(filePath, fileName) {
  return new Promise((resolve, reject) => {
    const form = new FormData();
    form.append('file', fs.createReadStream(filePath), fileName);

    const options = {
      method: 'POST',
      hostname: 'api.pinata.cloud',
      path: '/pinning/pinFileToIPFS',
      headers: {
        'pinata_api_key': PINATA_API_KEY,
        'pinata_secret_api_key': PINATA_SECRET_API_KEY,
        ...form.getHeaders()
      }
    };

    const req = https.request(options, (res) => {
      let data = '';
      
      res.on('data', (chunk) => {
        data += chunk;
      });

      res.on('end', () => {
        if (res.statusCode === 200) {
          const response = JSON.parse(data);
          resolve(response.IpfsHash);
        } else {
          reject(new Error(`Upload failed with status ${res.statusCode}: ${data}`));
        }
      });
    });

    req.on('error', reject);
    form.pipe(req);
  });
}

async function uploadFiles() {
  console.log(`Uploading circuit files for: ${circuitName}`);
  console.log(`Build directory: ${buildDir}\n`);

  const { insecureDev, suiteId } = readVkHeader();
  if (suiteId !== activeSuiteId()) {
    throw new Error(`${circuitName}.arkvk is for suite ${suiteId}, params/suite.toml is suite ${activeSuiteId()}; rebuild with build_circuit.sh`);
  }
  if (insecureDev) {
    console.warn('WARNING: these keys come from `ark-setup dev`: the toxic waste is derivable from a public seed, so anyone');
    console.warn('can forge proofs. Fine for development and testnets, never for production.');
    if (!allowInsecureDev && !dryRun) throw new Error('refusing to pin INSECURE-DEV keys without --allow-insecure-dev');
  }

  const results = {
    circuitName: circuitName,
    suiteId,
    insecureDevSetup: insecureDev,
    files: {}
  };

  for (const [sourcePattern, destName] of Object.entries(fileMapping)) {
    const sourcePath = path.resolve(buildDir, sourcePattern);
    
    if (!fs.existsSync(sourcePath)) {
      throw new Error(`missing artifact ${sourcePath} (run scripts/build_circuit.sh ${circuitName} and build @nihilium-pq/groth16-ark)`);
    }

    if (dryRun) {
      console.log(`[dry-run] ${destName.padEnd(20)} <- ${sourcePath} (${fs.statSync(sourcePath).size} bytes)`);
      continue;
    }

    console.log(`Uploading ${sourcePattern} as ${destName}...`);
    
    try {
      const ipfsHash = await uploadToIPFS(sourcePath, destName);
      results.files[destName] = ipfsHash;
      console.log(`✓ Uploaded: ${destName} -> ${ipfsHash}\n`);
    } catch (error) {
      console.error(`✗ Failed to upload ${sourcePattern}:`, error.message);
      throw error;
    }
  }

  if (dryRun) {
    console.log('\n[dry-run] nothing uploaded, ipfsrefs unchanged');
    return results;
  }

  // Ensure ipfsrefs directory exists
  if (!fs.existsSync(ipfsRefsDir)) {
    fs.mkdirSync(ipfsRefsDir, { recursive: true });
  }

  // Write results to JSON file
  const outputPath = path.join(ipfsRefsDir, `${circuitName}.json`);
  fs.writeFileSync(outputPath, JSON.stringify(results, null, 2));
  
  console.log(`\n✓ Upload complete!`);
  console.log(`Output written to: ${outputPath}`);
  console.log(`\nResults:`);
  console.log(JSON.stringify(results, null, 2));

  return results;
}

// Run the upload
uploadFiles().catch(error => {
  console.error('Upload failed:', error);
  process.exit(1);
});
