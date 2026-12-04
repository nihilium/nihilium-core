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
const FNV_OFFSET_BASIS = 0xcbf29ce484222325n;
const FNV_PRIME = 0x100000001b3n;
const UINT64_MASK = (1n << 64n) - 1n;
const WORD32_MASK = 0xffffffffn;
/** 64-bit FNV-1a; circom keys its input-signal table by this value. */
export function fnv1a64(name) {
    let hash = FNV_OFFSET_BASIS;
    for (let i = 0; i < name.length; i++) {
        hash ^= BigInt(name.charCodeAt(i));
        hash = (hash * FNV_PRIME) & UINT64_MASK;
    }
    return hash;
}
/** Depth-flatten a circom input value: arrays of any nesting become a flat signal vector. */
function flattenSignal(value) {
    if (Array.isArray(value))
        return value.flatMap(flattenSignal);
    return [value];
}
/** Reduce into the scalar field, keeping the result non-negative like a modular arithmetic ring. */
function toFieldElement(value, prime) {
    const big = typeof value === "bigint" ? value : BigInt(value);
    const reduced = big % prime;
    return reduced < 0n ? reduced + prime : reduced;
}
/** circom's `exceptionHandler` status codes. */
const EXCEPTION_MESSAGES = {
    1: "Signal not found.",
    2: "Too many signals set.",
    3: "Signal already set.",
    4: "Assert Failed.",
    5: "Not enough memory.",
    6: "Input signal array access exceeds the size.",
};
export class WitnessCalculator {
    constructor(instance, sanityCheck) {
        this.sanityCheck = sanityCheck;
        this.exports = instance.exports;
        this.version = this.exports.getVersion();
        this.n32 = this.exports.getFieldNumLen32();
        this.exports.getRawPrime();
        this.prime = this.readStagedField();
        this.witnessSize = this.exports.getWitnessSize();
    }
    /** Compile and instantiate a `<circuit>.wasm`. */
    static async instantiate(code, options = {}) {
        const onLog = options.onLog ?? ((message) => console.log(message));
        // The wasm reports diagnostics back through these three callbacks; the error text accumulates
        // across printErrorMessage calls and is only complete when exceptionHandler fires.
        let errorText = "";
        let logBuffer = "";
        let exportsRef = null;
        const readMessage = () => {
            let text = "";
            let code = exportsRef.getMessageChar();
            while (code !== 0) {
                text += String.fromCharCode(code);
                code = exportsRef.getMessageChar();
            }
            return text;
        };
        const wasmModule = await WebAssembly.compile(code);
        // Note: WebAssembly.instantiate returns the Instance directly when given a Module; only the
        // ArrayBuffer overload wraps it in { module, instance }.
        const instance = new WebAssembly.Instance(wasmModule, {
            runtime: {
                exceptionHandler: (status) => {
                    throw new Error(`${EXCEPTION_MESSAGES[status] ?? "Unknown error."} ${errorText}`.trim());
                },
                printErrorMessage: () => {
                    errorText += `${readMessage()}\n`;
                },
                writeBufferMessage: () => {
                    const part = readMessage();
                    // circom terminates every log() with "\n": flush the buffered line, keep buffering otherwise.
                    if (part === "\n") {
                        onLog(logBuffer);
                        logBuffer = "";
                    }
                    else {
                        logBuffer = logBuffer === "" ? part : `${logBuffer} ${part}`;
                    }
                },
                showSharedRWMemory: () => {
                    // circom stages a field element here when a circuit prints one; n32 is only known once the
                    // instance exists, so it is read from the exports rather than captured up front.
                    const value = readStaged(exportsRef, exportsRef.getFieldNumLen32());
                    logBuffer = logBuffer === "" ? String(value) : `${logBuffer} ${value}`;
                },
            },
        });
        exportsRef = instance.exports;
        const calculator = new WitnessCalculator(instance, !!options.sanityCheck);
        return calculator;
    }
    /** Read the field element the wasm just staged in shared memory (slot 0 = least significant word). */
    readStagedField() {
        return readStaged(this.exports, this.n32);
    }
    writeStagedField(value) {
        for (let j = 0; j < this.n32; j++) {
            this.exports.writeSharedRWMemory(j, Number((value >> (32n * BigInt(j))) & WORD32_MASK));
        }
    }
    /** Set every input signal and run the circuit. */
    calculate(input, sanityCheck) {
        this.exports.init(this.sanityCheck || sanityCheck ? 1 : 0);
        let assigned = 0;
        for (const name of Object.keys(input)) {
            const hash = fnv1a64(name);
            const hMSB = Number(hash >> 32n);
            const hLSB = Number(hash & WORD32_MASK);
            const values = flattenSignal(input[name]);
            const declaredSize = this.exports.getInputSignalSize(hMSB, hLSB);
            if (declaredSize < 0)
                throw new Error(`Signal ${name} not found`);
            if (values.length < declaredSize)
                throw new Error(`Not enough values for input signal ${name}`);
            if (values.length > declaredSize)
                throw new Error(`Too many values for input signal ${name}`);
            for (let i = 0; i < values.length; i++) {
                this.writeStagedField(toFieldElement(values[i], this.prime));
                this.exports.setInputSignal(hMSB, hLSB, i);
                assigned++;
            }
        }
        const required = this.exports.getInputSize();
        if (assigned < required) {
            throw new Error(`Not all inputs have been set. Only ${assigned} out of ${required}`);
        }
    }
    /** Every witness element, index 0 being the constant 1 followed by the public inputs. */
    async calculateWitness(input, sanityCheck) {
        this.calculate(input, sanityCheck);
        const witness = new Array(this.witnessSize);
        for (let i = 0; i < this.witnessSize; i++) {
            this.exports.getWitness(i);
            witness[i] = this.readStagedField();
        }
        return witness;
    }
    /** Raw little-endian witness block, without the `.wtns` container. */
    async calculateBinWitness(input, sanityCheck) {
        this.calculate(input, sanityCheck);
        const n8 = this.n32 * 4;
        const out = new Uint8Array(n8 * this.witnessSize);
        for (let i = 0; i < this.witnessSize; i++) {
            this.exports.getWitness(i);
            writeLittleEndian(this.readStagedField(), out, i * n8, n8);
        }
        return out;
    }
    /** The `.wtns` v2 container the arkworks prover consumes. */
    async calculateWTNSBin(input, sanityCheck) {
        this.calculate(input, sanityCheck);
        const n8 = this.n32 * 4;
        const dataSize = n8 * this.witnessSize;
        const out = new Uint8Array(44 + n8 + dataSize);
        const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
        let pos = 0;
        out.set([0x77, 0x74, 0x6e, 0x73], pos);
        pos += 4; // "wtns"
        view.setUint32(pos, 2, true);
        pos += 4; // version
        view.setUint32(pos, 2, true);
        pos += 4; // number of sections
        // Section 1: field header — n8, prime, witness size.
        view.setUint32(pos, 1, true);
        pos += 4; // id
        view.setBigUint64(pos, BigInt(8 + n8), true);
        pos += 8;
        view.setUint32(pos, n8, true);
        pos += 4;
        writeLittleEndian(this.prime, out, pos, n8);
        pos += n8;
        view.setUint32(pos, this.witnessSize, true);
        pos += 4;
        // Section 2: the witness itself.
        view.setUint32(pos, 2, true);
        pos += 4; // id
        view.setBigUint64(pos, BigInt(dataSize), true);
        pos += 8;
        for (let i = 0; i < this.witnessSize; i++) {
            this.exports.getWitness(i);
            writeLittleEndian(this.readStagedField(), out, pos, n8);
            pos += n8;
        }
        return out;
    }
}
function readStaged(exports, n32) {
    let value = 0n;
    for (let j = n32 - 1; j >= 0; j--) {
        value = (value << 32n) | BigInt(exports.readSharedRWMemory(j) >>> 0);
    }
    return value;
}
function writeLittleEndian(value, out, offset, length) {
    let remaining = value;
    for (let i = 0; i < length; i++) {
        out[offset + i] = Number(remaining & 0xffn);
        remaining >>= 8n;
    }
}
/** Convenience wrapper matching the `WitnessCalculatorBuilder(bytes)` shape callers used. */
export async function witnessCalculatorFromBytes(bytes, options) {
    return WitnessCalculator.instantiate(bytes, options);
}
