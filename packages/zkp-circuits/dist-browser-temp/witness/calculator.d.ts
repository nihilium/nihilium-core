/**
 * Witness calculator for the `circom`-generated `<circuit>_js/<circuit>.wasm` artifacts.
 *
 * Replaces `circom_runtime`'s `WitnessCalculatorBuilder`. It loads the same wasm and speaks the same
 * exported ABI, so the witness it produces is byte-identical to the one snarkjs and circom_runtime
 * produce — which is what lets the existing zkeys and the already-deployed Groth16 verifiers keep
 * verifying unchanged.
 *
 * The wasm drives everything; this file only marshals values across its boundary:
 *   - field elements cross as `n32` 32-bit words through `readSharedRWMemory` / `writeSharedRWMemory`,
 *     where slot `j` holds the word at `32*j` (slot 0 is the *least* significant word);
 *   - input signals are addressed by the 64-bit FNV-1a hash of their name, split into two 32-bit halves;
 *   - `init(flag)` runs the computation, then `getWitness(i)` stages each witness element in turn.
 *
 * `calculateWTNSBin` emits the `.wtns` v2 container that `@nihilium/groth16-ark` parses
 * (see groth16-ark/src/wtns.rs):
 *
 *   "wtns" | version u32 | nSections u32 | { id u32, len u64, body }*
 *     section 1: n8 u32 | prime (n8 bytes LE) | nWitness u32
 *     section 2: nWitness * n8 bytes, little-endian, standard (non-Montgomery) form
 *
 * so the total size is exactly 44 + n8 + n8*nWitness bytes.
 */
/** 64-bit FNV-1a; circom keys its input-signal table by this value. */
export declare function fnv1a64(name: string): bigint;
export interface WitnessCalculatorOptions {
    /** Ask circom to verify each assignment as it is made. Slower; useful when a witness is wrong. */
    sanityCheck?: boolean;
    /** Where `log()` calls inside the circuit write. Defaults to console.log. */
    onLog?: (message: string) => void;
}
export declare class WitnessCalculator {
    private sanityCheck;
    readonly version: number;
    /** Field element size in 32-bit words (8 for BN254's scalar field). */
    readonly n32: number;
    /** Scalar field modulus reported by the wasm. */
    readonly prime: bigint;
    /** Total number of witness elements, including the constant 1 and the public inputs. */
    readonly witnessSize: number;
    private exports;
    private constructor();
    /** Compile and instantiate a `<circuit>.wasm`. */
    static instantiate(code: ArrayBufferView | ArrayBuffer, options?: WitnessCalculatorOptions): Promise<WitnessCalculator>;
    /** Read the field element the wasm just staged in shared memory (slot 0 = least significant word). */
    private readStagedField;
    private writeStagedField;
    /** Set every input signal and run the circuit. */
    private calculate;
    /** Every witness element, index 0 being the constant 1 followed by the public inputs. */
    calculateWitness(input: Record<string, unknown>, sanityCheck?: boolean): Promise<bigint[]>;
    /** Raw little-endian witness block, without the `.wtns` container. */
    calculateBinWitness(input: Record<string, unknown>, sanityCheck?: boolean): Promise<Uint8Array>;
    /** The `.wtns` v2 container the arkworks prover consumes. */
    calculateWTNSBin(input: Record<string, unknown>, sanityCheck?: boolean): Promise<Uint8Array>;
}
/** Convenience wrapper matching the `WitnessCalculatorBuilder(bytes)` shape callers used. */
export declare function witnessCalculatorFromBytes(bytes: ArrayBufferView | ArrayBuffer, options?: WitnessCalculatorOptions): Promise<WitnessCalculator>;
