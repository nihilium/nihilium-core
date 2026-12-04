/**
 * Dev-only differential oracle.
 *
 * snarkjs and circom_runtime are GPL-3.0. They are deliberately absent from this package's runtime
 * dependencies and nothing under `src/` may import them, because `src/` is inlined into the
 * published Apache-2.0 browser SDK. They stay installed as dev tools so the in-repo replacements
 * (`src/groth16/verify.ts`, `src/witness/calculator.ts`) can keep being checked against the
 * reference implementation they were written to match.
 *
 * `scripts/check-licenses.mjs` fails a publish if GPL code reaches the shipped bundle; this file is
 * the only place the reference implementations are still allowed to be reached from.
 */

let snarkjsModule: any = null;

/** Load snarkjs in a way that works in ESM Node and browser. */
export async function loadSnarkjs(): Promise<any> {
  if (!snarkjsModule) {
    snarkjsModule = await import('snarkjs');
    if (snarkjsModule?.default?.groth16 && !snarkjsModule.groth16) snarkjsModule = snarkjsModule.default;
  }
  return snarkjsModule;
}

/** Reference `fullProve`: witness calculation and Groth16 proving both done by snarkjs. */
export async function snarkjsFullProve(
  input: any,
  wasmPath: string,
  zkeyPath: string,
): Promise<{ proof: any; publicSignals: string[] }> {
  const snarkjs = await loadSnarkjs();
  return snarkjs.groth16.fullProve(input, wasmPath, zkeyPath);
}

/** Reference Groth16 verification against a snarkjs-format vkey. */
export async function snarkjsVerify(vkey: any, publicSignals: string[], proof: any): Promise<boolean> {
  const snarkjs = await loadSnarkjs();
  return snarkjs.groth16.verify(vkey, publicSignals, proof);
}

/** The `.wtns` bytes circom_runtime produces for `input` — the byte-compatibility baseline. */
export async function circomRuntimeWTNSBin(input: any, wasmPath: string): Promise<Uint8Array> {
  const { WitnessCalculatorBuilder } = require('circom_runtime');
  const wc = await WitnessCalculatorBuilder(require('fs').readFileSync(wasmPath));
  return wc.calculateWTNSBin(input, true);
}
