import type { BackendArtifacts, Groth16Backend } from './types';

let snarkjsModule: any = null;

/** Load snarkjs in a way that works in ESM Node and browser. */
export async function loadSnarkjs(): Promise<any> {
  if (!snarkjsModule) {
    // Prefer dynamic import (ESM-safe). If consumer is CJS-only Node, they can transpile or use createRequire.
    snarkjsModule = await import('snarkjs');
    // Some distros expose default export; normalize
    if (snarkjsModule?.default?.groth16 && !snarkjsModule.groth16) snarkjsModule = snarkjsModule.default;
  }
  return snarkjsModule;
}

export class SnarkjsBackend implements Groth16Backend {
  readonly name = 'snarkjs' as const;
  private snarkjs: any = null;
  private wasm = '';
  private zkey = '';

  /** @param proverOptions forwarded to snarkjs, e.g. `{ singleThread: true }`. */
  constructor(private proverOptions?: { singleThread?: boolean }) {}

  async init({ wasm, zkey }: BackendArtifacts): Promise<void> {
    this.wasm = wasm;
    this.zkey = zkey;
    this.snarkjs = await loadSnarkjs();
  }

  async fullProve(input: any) {
    // Pass URL (browser) or filesystem path (Node). snarkjs handles both.
    return await this.snarkjs.groth16.fullProve(input, this.wasm, this.zkey, undefined, undefined, this.proverOptions);
  }
}
