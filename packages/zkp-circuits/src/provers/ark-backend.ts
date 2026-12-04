import { detectEnvironment, loadAsArrayBuffer } from '../wasm-loader';
import { WitnessCalculator } from '../witness/calculator';
import type { BackendArtifacts, Groth16Backend } from './types';

export type ArkThreading = 'multi-thread' | 'single-thread';

/**
 * Multi-threaded arkworks shares one wasm memory between Web Workers, which needs
 * SharedArrayBuffer, which browsers only expose on cross-origin isolated pages
 * (COOP: same-origin + COEP: require-corp/credentialless). Node always gets the single-threaded build.
 */
export function canUseArkThreads(): boolean {
  return detectEnvironment() === 'browser'
    && (globalThis as any).crossOriginIsolated === true
    && typeof SharedArrayBuffer !== 'undefined';
}

/**
 * Loaded glue modules (one per threading mode) and parsed proving keys, on globalThis: the browser
 * client-sdk carries two copies of this package, and each would otherwise instantiate its own
 * prover wasm, spawn its own thread pool and parse every key again.
 */
type ArkCache = { modules: Map<ArkThreading, Promise<any>>; provers: Map<string, Promise<any>> };
function cache(): ArkCache {
  const g = globalThis as any;
  return (g.__nihiliumArkCache ??= { modules: new Map(), provers: new Map() });
}

async function loadArkModule(threading: ArkThreading, proverWasm: string): Promise<any> {
  const modules = cache().modules;
  if (!modules.has(threading)) {
    modules.set(threading, (async () => {
      const [ark, wasmBytes] = await Promise.all([
        threading === 'multi-thread' ? import('@nihilium/groth16-ark/mt') : import('@nihilium/groth16-ark'),
        loadAsArrayBuffer(proverWasm),
      ]);
      try {
        await ark.default({ module_or_path: wasmBytes });
      } catch (e) {
        // the wasm comes from IPFS while the glue is bundled; they must be from the same build
        throw new Error(`arkworks prover wasm (${proverWasm}) does not match the bundled @nihilium/groth16-ark glue; re-upload it after building: ${e}`);
      }
      if (threading === 'multi-thread') await (ark as any).initThreadPool(navigator.hardwareConcurrency);
      return ark;
    })().catch(e => {
      modules.delete(threading);
      throw e;
    }));
  }
  return modules.get(threading)!;
}

/**
 * arkworks Groth16 (wasm) over the existing circom circuit artifacts. The witness comes from the
 * circom `.wasm` through the in-repo `WitnessCalculator`, which reproduces the `.wtns` bytes
 * circom_runtime produced byte for byte, so proofs still verify against the unchanged zkey and the
 * already-deployed verifiers. The proving key is parsed once and kept inside the wasm `ArkProver`.
 *
 * Threading is chosen at init: multi-thread on a cross-origin isolated page when the MT prover
 * wasm is configured, else single-thread. The multi-threaded path loads the compressed arkworks
 * key (8 MB smaller than the zkey; decompressed in parallel, ~1 s); the single-threaded path
 * loads the zkey, because decompressing on one thread (~5 s) costs more than the download saves.
 */
export class ArkworksBackend implements Groth16Backend {
  readonly name = 'arkworks' as const;
  threading: ArkThreading | null = null;
  private witnessCalculator: any = null;
  private prover: any = null;
  private loading: Promise<void> | null = null;

  async init(artifacts: BackendArtifacts): Promise<void> {
    if (!this.loading) {
      this.loading = this.load(artifacts).catch(e => {
        this.loading = null;
        throw e;
      });
    }
    return this.loading;
  }

  private async load(a: BackendArtifacts): Promise<void> {
    const threading: ArkThreading = canUseArkThreads() && a.arkProverWasmMt ? 'multi-thread' : 'single-thread';
    const proverWasmConfig = threading === 'multi-thread' ? a.arkProverWasmMt : a.arkProverWasm;
    if (!proverWasmConfig) {
      throw new Error('arkworks backend: no prover wasm configured (CircuitConfigCircom.arkProverWasmPath / IPFS "ark_prover.wasm")');
    }
    const key = threading === 'multi-thread' && a.arkKey ? await a.resolve(a.arkKey) : a.zkey;
    const proverWasm = await a.resolve(proverWasmConfig);

    const ark = await loadArkModule(threading, proverWasm);
    const provers = cache().provers;
    const cacheKey = `${threading}:${key}`;
    if (!provers.has(cacheKey)) {
      provers.set(cacheKey, loadAsArrayBuffer(key).then(bytes => new ark.ArkProver(new Uint8Array(bytes))).catch(e => {
        provers.delete(cacheKey);
        throw e;
      }));
    }
    const [prover, wasmBytes] = await Promise.all([
      provers.get(cacheKey)!,
      loadAsArrayBuffer(a.wasm),
    ]);
    this.witnessCalculator = await WitnessCalculator.instantiate(new Uint8Array(wasmBytes));
    this.prover = prover;
    this.threading = threading;
  }

  async fullProve(input: any) {
    if (!this.prover) throw new Error('arkworks backend not initialized');
    const wtns: Uint8Array = await this.witnessCalculator.calculateWTNSBin(input);
    return JSON.parse(this.prover.prove(wtns));
  }
}
