/**
 * Builds valid circuit inputs for opening_proof and hash_tie without a chain or processor server (with the same
 * crypto-rs calls the processor and the sealing client make), and writes them plus their witnesses to bench/fixtures/.
 *
 * Run: npx ts-node bench/gen-fixtures.ts   (cwd: packages/zkp-circuits; circuits built with scripts/build_circuit.sh)
 */
import * as fs from "fs";
import * as path from "path";
import * as t from "../src/utils/tools";
import { hashTools } from "../src/utils/tools";
import { WitnessCalculator } from "../src/witness/calculator";
import { artifacts, FIXTURE_DIR } from "./common";

function openingProofInput() {
    // processor: keys and seal response (Processor.process_seal_request)
    const signing = t.generateKeypair(), he = t.generateKeypair();
    const share = t.generateRandom248BitNumber();
    const original = t.HEEncrypt(share, he.pubKey);
    const cpk = t.mulBase(share);
    const random = t.generateRandom248BitNumber();
    // client: commitments, then the opening-proof inputs (ClientSingleShareSealingProcess)
    const preimage = t.generateRandom248BitNumber(), unsealRoot = t.generateRandom248BitNumber();
    const metadataRoot = t.shrinkToBits(t.generateRandom248BitNumber(), t.VALUE_BITS);
    const commitments = hashTools.sealCommitments(preimage, metadataRoot, unsealRoot);
    const signature = t.schnorrSign(signing.privKey, hashTools.sealMessage(original, cpk, commitments, random));
    const inputAdd = t.shrinkToBits(t.generateRandom248BitNumber(), t.VALUE_BITS);
    return t.openingProofInputs({ signingKey: signing.pubKey, signature, heKey: he.pubKey, original, cpk, random, preimage, unsealRoot, metadataRoot, inputAdd }).input;
}

async function main() {
    fs.mkdirSync(FIXTURE_DIR, { recursive: true });
    const inputs: Record<string, unknown> = {
        opening_proof: openingProofInput(),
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
