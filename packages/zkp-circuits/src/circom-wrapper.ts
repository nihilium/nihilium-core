/**
 * Circuit wrapper: a circom circuit proven with arkworks Groth16 on BLS12-381.
 *
 * Artifacts per circuit: the circom witness generator (`.wasm`), the proving key (`.arkkey`), the verifying key
 * (`.arkvk`), and the arkworks prover wasm (single- and multi-threaded builds). They come from IPFS (`fromIPFS`, the
 * pinned set in src/ipfsrefs) or from a local `build_circuit.sh` output directory (`fromLocalDir`).
 *
 * Proofs are the 512-byte EIP-2537 encoding (A|B|C) that the generated Solidity verifiers take as `bytes`.
 */
import { detectEnvironment, resolvePath, loadAsArrayBuffer } from './wasm-loader';
import type { CircuitConfigCircom, CircuitWrapper, ProofOptions, ProverBackendName } from './types/circuit_wrapper';
import { createBackend, getDefaultProverBackend, type Groth16Backend } from './provers';
import { Groth16Verifier } from '@nihilium-pq/crypto-rs';

// Node.js specific imports - only available in Node.js environment
let fs: any, path: any, https: any, http: any, URL: any;
if (typeof window === 'undefined') {
  fs = require('fs');
  path = require('path');
  https = require('https');
  http = require('http');
  URL = require('url').URL;
}

/** Size of an EIP-2537 Groth16 proof: G1 (128) + G2 (256) + G1 (128). */
export const PROOF_BYTES = 512;

/** Placeholder CID in src/ipfsrefs for an artifact that has not been pinned for the active suite yet. */
export const UNPINNED = 'UNPINNED';

export interface IPFSConfig {
  gateway: string;
  circuitName: string;
  files: {
    'verifier.sol': string;
    'wasm.wasm': string;
    'arkkey.arkkey': string;
    'arkvk.arkvk': string;
    'ark_prover.wasm': string;
    'ark_prover_mt.wasm'?: string;
  };
}

export interface GeneratedProof {
  /** 512-byte EIP-2537 proof, ready for `IVerifier.verify(bytes, bytes32[])`. */
  proof: Uint8Array;
  /** Public signals (outputs first, then public inputs) as 0x-prefixed 32-byte hex. */
  publicSignals: string[];
}

const toHex32 = (v: string | bigint) => '0x' + BigInt(v).toString(16).padStart(64, '0');

function hexToBytes(hex: string): Uint8Array {
  const h = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (h.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(h)) throw new Error('invalid hex proof');
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export class WrappedCircomCircuit implements CircuitWrapper<any> {
  private config: CircuitConfigCircom;
  private verifier: Groth16Verifier | null = null;
  private backend: Groth16Backend | null = null;

  public resolvedWasmPath = '';
  public resolvedArkKeyPath = '';
  public resolvedArkVkPath = '';
  public environment: 'node' | 'browser' = detectEnvironment();
  public id = '';

  // Cache directory for downloaded IPFS files
  private static cacheDir = typeof window === 'undefined' && path ? path.join(process.cwd(), '.ipfs-cache') : '';

  constructor(config: CircuitConfigCircom) {
    this.config = { ...config };
  }

  get name(): string {
    return this.config.name;
  }

  /**
   * Create a circuit from its pinned IPFS artifact set. Artifacts still marked `UNPINNED` fail at `init()`, with a
   * pointer to `NIHILIUM_CIRCUITS_DIR` / `fromLocalDir`.
   */
  static fromIPFS(ipfsConfig: IPFSConfig): WrappedCircomCircuit {
    const { gateway, files } = ipfsConfig;
    const baseUrl = gateway.endsWith('/') ? gateway : `${gateway}/`;
    const url = (cid?: string) => (cid ? `${baseUrl}ipfs/${cid}` : undefined);
    return new WrappedCircomCircuit({
      name: ipfsConfig.circuitName,
      wasmPath: url(files['wasm.wasm'])!,
      arkKeyPath: url(files['arkkey.arkkey'])!,
      arkVkPath: url(files['arkvk.arkvk']),
      arkProverWasmPath: url(files['ark_prover.wasm']),
      arkProverWasmMtPath: url(files['ark_prover_mt.wasm']),
    });
  }

  /**
   * Create a circuit from a local `scripts/build_circuit.sh` output directory (Node): `<dir>/<name>_js/<name>.wasm`,
   * `<dir>/<name>.arkkey`, `<dir>/<name>.arkvk`. The prover wasm defaults to the installed `@nihilium-pq/groth16-ark`.
   */
  static fromLocalDir(dir: string, name: string, opts: { arkProverWasmPath?: string; arkProverWasmMtPath?: string } = {}): WrappedCircomCircuit {
    if (!path) throw new Error('fromLocalDir is only available in Node.js');
    return new WrappedCircomCircuit({
      name,
      wasmPath: path.join(dir, `${name}_js`, `${name}.wasm`),
      arkKeyPath: path.join(dir, `${name}.arkkey`),
      arkVkPath: path.join(dir, `${name}.arkvk`),
      arkProverWasmPath: opts.arkProverWasmPath ?? WrappedCircomCircuit.installedProverWasm('pkg-web'),
      arkProverWasmMtPath: opts.arkProverWasmMtPath,
    });
  }

  /** Path of a prover wasm build inside the installed @nihilium-pq/groth16-ark package (Node). */
  static installedProverWasm(build: 'pkg-web' | 'pkg-web-mt'): string {
    const glue = require.resolve('@nihilium-pq/groth16-ark/node');
    return path.join(path.dirname(glue), '..', build, 'groth16_ark_bg.wasm');
  }

  /** Download a file from IPFS and cache it locally (Node.js only). */
  private static async downloadIPFSFile(url: string, filename: string): Promise<string> {
    if (typeof window !== 'undefined' || !fs || !path || !https || !http || !URL) {
      throw new Error('File download is only available in Node.js environment');
    }
    if (!fs.existsSync(WrappedCircomCircuit.cacheDir)) {
      fs.mkdirSync(WrappedCircomCircuit.cacheDir, { recursive: true });
    }
    const localPath = path.join(WrappedCircomCircuit.cacheDir, filename);
    if (fs.existsSync(localPath)) {
      return localPath;
    }
    // Download to a temporary name and rename, so an interrupted download never poisons the cache.
    const partial = `${localPath}.${process.pid}.part`;
    return new Promise((resolve, reject) => {
      const parsedUrl = new URL(url);
      const client = parsedUrl.protocol === 'https:' ? https : http;
      const request = client.get(url, (response: any) => {
        if (response.statusCode !== 200) {
          response.resume();
          reject(new Error(`Failed to download ${url}: ${response.statusCode} ${response.statusMessage}`));
          return;
        }
        const fileStream = fs.createWriteStream(partial);
        response.pipe(fileStream);
        fileStream.on('finish', () => {
          fileStream.close(() => {
            fs.renameSync(partial, localPath);
            resolve(localPath);
          });
        });
        fileStream.on('error', (err: any) => {
          fs.unlink(partial, () => {});
          reject(err);
        });
      });
      request.on('error', reject);
      request.setTimeout(30000, () => {
        request.destroy();
        reject(new Error(`Download timeout for ${url}`));
      });
    });
  }

  get_id(): string {
    return this.id;
  }

  /** Prover backend this circuit proves with: its own `backend` setting, else the global default (arkworks). */
  getBackendName(): ProverBackendName {
    return this.config.backend ?? getDefaultProverBackend();
  }

  /** 'multi-thread' or 'single-thread' once initialized (see canUseArkThreads); else null. */
  getArkThreading(): 'multi-thread' | 'single-thread' | null {
    return (this.backend as any)?.threading ?? null;
  }

  /** Switch this circuit's prover backend; takes effect on the next init()/generateProof(). */
  setBackend(name: ProverBackendName): void {
    this.config.backend = name;
  }

  /**
   * Resolve one configured artifact: IPFS URLs are downloaded to the cache in Node (cached as `<prefix>_<cid>`) and
   * kept as URLs in the browser; anything else goes through resolvePath.
   */
  private async resolveArtifact(configPath: string, prefix: string): Promise<string> {
    if (configPath.includes('/ipfs/')) {
      const cid = configPath.split('/ipfs/')[1];
      if (!cid || cid === UNPINNED) {
        throw new Error(
          `circuit ${this.config.name}: the ${prefix} artifact is not pinned to IPFS for the active suite. ` +
          `Use local artifacts (NIHILIUM_CIRCUITS_DIR=<circom-circuits/build> or WrappedCircomCircuit.fromLocalDir), ` +
          `or pin them with scripts/upload_to_pinata.js.`,
        );
      }
      if (this.environment === 'browser') return configPath;
      return await WrappedCircomCircuit.downloadIPFSFile(configPath, `${prefix}_${cid}`);
    }
    return await resolvePath(configPath, this.environment);
  }

  async init(forceFetch: boolean = false): Promise<void> {
    this.resolvedWasmPath = await this.resolveArtifact(this.config.wasmPath, 'wasm');
    this.resolvedArkKeyPath = await this.resolveArtifact(this.config.arkKeyPath, 'arkkey');

    const backendName = this.getBackendName();
    if (!this.backend || this.backend.name !== backendName) {
      this.backend = createBackend(backendName);
    }
    // The prover wasm is resolved lazily, so only the build the chosen threading mode needs is downloaded.
    const prefixes = new Map([
      [this.config.arkProverWasmPath, 'ark_prover'],
      [this.config.arkProverWasmMtPath, 'ark_prover_mt'],
    ]);
    await this.backend.init({
      wasm: this.resolvedWasmPath,
      arkKey: this.resolvedArkKeyPath,
      arkProverWasm: this.config.arkProverWasmPath,
      arkProverWasmMt: this.config.arkProverWasmMtPath,
      resolve: p => this.resolveArtifact(p, prefixes.get(p) ?? 'file'),
    });
    if (forceFetch) {
      await loadAsArrayBuffer(this.resolvedWasmPath);
    }
  }

  /** Load the verifying key (on first use). */
  private async loadVerifier(): Promise<Groth16Verifier> {
    if (!this.verifier) {
      if (!this.config.arkVkPath) throw new Error(`circuit ${this.config.name}: no verifying key (arkVkPath) configured`);
      this.resolvedArkVkPath = await this.resolveArtifact(this.config.arkVkPath, 'arkvk');
      this.verifier = new Groth16Verifier(new Uint8Array(await loadAsArrayBuffer(this.resolvedArkVkPath)));
    }
    return this.verifier;
  }

  /** Generate a Groth16 proof. The proof bytes go to the Solidity verifier unchanged. */
  async generateProof(options: ProofOptions<any>): Promise<GeneratedProof> {
    if (!this.backend || this.backend.name !== this.getBackendName()) {
      await this.init();
    }
    const result = await this.backend!.fullProve(options.input);
    const proof = hexToBytes(result.proof);
    if (proof.length !== PROOF_BYTES) throw new Error(`prover returned ${proof.length} proof bytes, expected ${PROOF_BYTES}`);
    return { proof, publicSignals: result.publicSignals.map(s => toHex32(s)) };
  }

  /**
   * Verify a proof locally against the circuit's `.arkvk`, with the same checks as the on-chain verifier (length,
   * encoding, subgroup membership, public-signal count, signals < r). Malformed input gives false.
   */
  async verifyProof(zkProof: { proof: Uint8Array | string; publicSignals: string[] }): Promise<boolean> {
    const verifier = await this.loadVerifier();
    let proof: Uint8Array;
    try {
      proof = typeof zkProof.proof === 'string' ? hexToBytes(zkProof.proof) : zkProof.proof;
    } catch {
      return false;
    }
    return verifier.verify(proof, zkProof.publicSignals.map(String));
  }

  /** True when the verifying key comes from an `ark-setup dev` (INSECURE, single-party) setup. */
  async isInsecureDevSetup(): Promise<boolean> {
    return (await this.loadVerifier()).insecureDevSetup;
  }
}
