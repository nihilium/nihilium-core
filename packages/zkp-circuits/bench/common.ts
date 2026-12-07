import * as fs from "fs";
import * as path from "path";

export const BUILD_DIR = path.join(__dirname, "..", "circom-circuits", "build");
export const FIXTURE_DIR = path.join(__dirname, "fixtures");
export const ARK_DIR = path.join(__dirname, "..", "..", "groth16-ark");

/** Locally built arkworks prover wasm (what upload_to_pinata.js pins as ark_prover*.wasm). */
export const arkProverWasm = {
    single: path.join(ARK_DIR, "pkg-web", "groth16_ark_bg.wasm"),
    multi: path.join(ARK_DIR, "pkg-web-mt", "groth16_ark_bg.wasm"),
};

/** Local `scripts/build_circuit.sh` artifacts (the same files upload_to_pinata.js pins). */
export function artifacts(circuit: string) {
    const dir = path.join(BUILD_DIR, circuit);
    return {
        dir,
        wasm: path.join(dir, `${circuit}_js`, `${circuit}.wasm`),
        arkkey: path.join(dir, `${circuit}.arkkey`),
        arkvk: path.join(dir, `${circuit}.arkvk`),
    };
}

export function fixture(circuit: string) {
    return {
        input: JSON.parse(fs.readFileSync(path.join(FIXTURE_DIR, `${circuit}.input.json`), "utf8")),
        wtnsPath: path.join(FIXTURE_DIR, `${circuit}.wtns`),
    };
}
