// Circuit test harness: compile circom harnesses on demand (BLS12-381), compute witnesses with the in-repo
// WitnessCalculator, read signals through the .sym file, and check (possibly tampered) witnesses with the arkworks
// `r1cs-check` tool. The Rust crate (crypto-rs wasm) is the reference implementation.
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { execFileSync, spawnSync } from "child_process";
import { WitnessCalculator } from "../../src/witness/calculator";

export const PKG_DIR = path.resolve(__dirname, "../..");
export const REPO_ROOT = path.resolve(PKG_DIR, "../..");
export const HARNESS_DIR = path.join(PKG_DIR, "circom-circuits/test");
export const LIB_DIR = path.join(PKG_DIR, "circom-circuits/lib");
export const TEST_BUILD_DIR = path.join(PKG_DIR, "circom-circuits/build/test");
export const R1CS_CHECK = path.join(REPO_ROOT, "target/release/r1cs-check");

// eslint-disable-next-line @typescript-eslint/no-var-requires
export const rs = require(path.join(REPO_ROOT, "packages/crypto-rs/pkg-node/nihilium_crypto.cjs"));

export function vectors(name: string): any {
    return JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "params/vectors", name), "utf8"));
}

export const FIELD_MODULUS = BigInt(JSON.parse(rs.suite_info()).fieldModulus);
export const SUBGROUP_ORDER = BigInt(JSON.parse(rs.suite_info()).subgroupOrder);

function newestMtime(dir: string): number {
    let t = 0;
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, e.name);
        t = Math.max(t, e.isDirectory() ? newestMtime(p) : fs.statSync(p).mtimeMs);
    }
    return t;
}

export class Harness {
    private constructor(
        readonly name: string,
        readonly calc: WitnessCalculator,
        readonly symbols: Map<string, number>,
        readonly r1csPath: string,
    ) {}

    /** Compile `circom-circuits/test/<name>.circom` if the build is missing or older than the circuit sources. */
    static async load(name: string): Promise<Harness> {
        const src = path.join(HARNESS_DIR, `${name}.circom`);
        const r1cs = path.join(TEST_BUILD_DIR, `${name}.r1cs`);
        const wasm = path.join(TEST_BUILD_DIR, `${name}_js`, `${name}.wasm`);
        const sym = path.join(TEST_BUILD_DIR, `${name}.sym`);
        const srcTime = Math.max(fs.statSync(src).mtimeMs, newestMtime(LIB_DIR));
        if (!fs.existsSync(wasm) || fs.statSync(r1cs).mtimeMs < srcTime) {
            execFileSync(path.join(PKG_DIR, "scripts/compile_circuit.sh"), [src, TEST_BUILD_DIR], { stdio: "pipe" });
        }
        return Harness.fromFiles(name, wasm, sym, r1cs);
    }

    /**
     * A production circuit from circuits.json, built by `scripts/build_circuit.sh` into `circom-circuits/build/<name>`
     * (rebuilt when missing or older than its sources).
     */
    static async loadBuilt(name: string): Promise<Harness> {
        const dir = path.join(PKG_DIR, "circom-circuits/build", name);
        const r1cs = path.join(dir, `${name}.r1cs`);
        const wasm = path.join(dir, `${name}_js`, `${name}.wasm`);
        const sym = path.join(dir, `${name}.sym`);
        const srcTime = Math.max(newestMtime(path.join(PKG_DIR, "circom-circuits/circuits")), newestMtime(LIB_DIR));
        if (!fs.existsSync(wasm) || !fs.existsSync(path.join(dir, `${name}.arkkey`)) || fs.statSync(r1cs).mtimeMs < srcTime) {
            execFileSync(path.join(PKG_DIR, "scripts/build_circuit.sh"), [name], { stdio: "pipe" });
        }
        return Harness.fromFiles(name, wasm, sym, r1cs);
    }

    private static async fromFiles(name: string, wasm: string, sym: string, r1cs: string): Promise<Harness> {
        const calc = await WitnessCalculator.instantiate(fs.readFileSync(wasm), { onLog: () => {} });
        const symbols = new Map<string, number>();
        for (const line of fs.readFileSync(sym, "utf8").split("\n")) {
            const [, witnessIdx, , label] = line.split(",");
            if (label && Number(witnessIdx) >= 0) symbols.set(label, Number(witnessIdx));
        }
        return new Harness(name, calc, symbols, r1cs);
    }

    /** The public signals of a witness: outputs, then public inputs (wires 1..=n). */
    static publicSignals(w: bigint[], n: number): string[] {
        return w.slice(1, 1 + n).map(String);
    }

    async witness(input: Record<string, unknown>): Promise<bigint[]> {
        return this.calc.calculateWitness(input, true);
    }

    index(signal: string): number {
        const i = this.symbols.get(signal.startsWith("main.") ? signal : `main.${signal}`);
        if (i === undefined) throw new Error(`${this.name}: no witness index for ${signal}`);
        return i;
    }

    get(w: bigint[], signal: string): bigint {
        return w[this.index(signal)];
    }

    getArray(w: bigint[], signal: string, n: number): bigint[] {
        return Array.from({ length: n }, (_, i) => this.get(w, `${signal}[${i}]`));
    }

    /** Run the arkworks constraint checker on a witness; true iff every constraint holds. */
    r1csCheck(w: bigint[]): boolean {
        if (!fs.existsSync(R1CS_CHECK)) {
            throw new Error(`${R1CS_CHECK} missing: cargo build --release -p groth16-ark --features native --bins`);
        }
        const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "r1cs-check-")), "w.json");
        fs.writeFileSync(file, JSON.stringify(w.map(String)));
        const res = spawnSync(R1CS_CHECK, [this.r1csPath, file], { encoding: "utf8" });
        fs.rmSync(path.dirname(file), { recursive: true, force: true });
        if (res.status === 0) return true;
        if (res.status === 1) return false;
        throw new Error(`r1cs-check failed to run: ${res.stderr}`);
    }

    /** The witness with one signal replaced. */
    tamper(w: bigint[], signal: string, value: bigint): bigint[] {
        const out = w.slice();
        out[this.index(signal)] = ((value % FIELD_MODULUS) + FIELD_MODULUS) % FIELD_MODULUS;
        return out;
    }
}

/** Expect witness generation to fail (a circuit assert or an unsatisfiable constraint). */
export async function expectWitnessFailure(h: Harness, input: Record<string, unknown>): Promise<void> {
    let failed = false;
    try {
        await h.witness(input);
    } catch {
        failed = true;
    }
    if (!failed) throw new Error(`${h.name}: witness generation unexpectedly succeeded`);
}

export const big = (xs: string[]): bigint[] => xs.map(x => BigInt(x));
