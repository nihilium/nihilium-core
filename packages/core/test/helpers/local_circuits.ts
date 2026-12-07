// Import first in tests that prove: points @nihilium/zkp-circuits at the locally built circuits
// (zkp-circuits/scripts/build_circuit.sh) instead of the pinned IPFS set. The package reads
// NIHILIUM_CIRCUITS_DIR when it is loaded, so this module must be imported before it.
import * as fs from "fs";
import * as path from "path";

export const CIRCUITS_DIR = process.env.NIHILIUM_CIRCUITS_DIR
    ?? path.resolve(__dirname, "../../../zkp-circuits/circom-circuits/build");
process.env.NIHILIUM_CIRCUITS_DIR = CIRCUITS_DIR;

for (const c of ["opening_proof", "hash_tie"]) {
    if (!fs.existsSync(path.join(CIRCUITS_DIR, c, `${c}.arkkey`))) {
        throw new Error(`${c} is not built in ${CIRCUITS_DIR}: run packages/zkp-circuits/scripts/build_circuit.sh ${c}`);
    }
}
