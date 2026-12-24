/**
 * Builds a valid hash_tie circuit input and writes it plus its witness to bench/fixtures/.
 *
 * Run: npx ts-node bench/gen-fixtures.ts   (cwd: packages/zkp-circuits; circuits built with scripts/build_circuit.sh)
 */
import * as fs from "fs";
import * as path from "path";
import * as t from "../src/utils/tools";
import { WitnessCalculator } from "../src/witness/calculator";
import { artifacts, FIXTURE_DIR } from "./common";

async function main() {
    fs.mkdirSync(FIXTURE_DIR, { recursive: true });
    const inputs: Record<string, unknown> = {
        hash_tie: { pre_image: t.generateRandom248BitNumber().toString(), tied_value_input: t.generateRandom248BitNumber().toString() },
    };
    for (const [circuit, input] of Object.entries(inputs)) {
        const wc = await WitnessCalculator.instantiate(new Uint8Array(fs.readFileSync(artifacts(circuit).wasm)));
        fs.writeFileSync(path.join(FIXTURE_DIR, `${circuit}.input.json`), JSON.stringify(input, null, 2));
        fs.writeFileSync(path.join(FIXTURE_DIR, `${circuit}.wtns`), await wc.calculateWTNSBin(input as any));
        console.log(`wrote fixtures for ${circuit}`);
    }
}

main().catch(e => { console.error(e); process.exit(1); });
