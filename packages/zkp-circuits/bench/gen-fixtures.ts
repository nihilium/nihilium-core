/**
 * Builds valid circuit inputs for opening_proof and hash_tie without a chain or processor server,
 * and writes them (plus the circom witness) to bench/fixtures/.
 *
 * opening_proof mirrors Processor.process_seal_request (core/src/lib/processor/processor.ts) for the
 * processor half and ClientSingleShareSealingProcess.process_seal_response / genCircuitInputsHEAdd
 * (core/src/lib/client/client_single_share_sealing.ts) for the client half.
 *
 * Run: npx ts-node bench/gen-fixtures.ts   (cwd: packages/zkp-circuits)
 */
import * as fs from "fs";
import * as path from "path";
import { poseidon1, poseidon2 } from "poseidon-lite";
import * as cryptoTools from "../src/utils/tools";
import { artifacts, calculateWtns, FIXTURE_DIR } from "./common";

async function openingProofInput() {
    const zkeddsa = await import("@zk-kit/eddsa-poseidon");

    // --- processor keys (Processor constructor / initialize) ---
    const signingPrivateKey = cryptoTools.generateRandom248BitNumber();
    const signingPublicKey = await cryptoTools.deriveSigningPublicKey("0x" + signingPrivateKey.toString(16));
    const privateHEKey = cryptoTools.genPrivKey();
    const publicHEKey = cryptoTools.genPubKey(privateHEKey);

    // --- client secrets (request_commitment) ---
    const reveal_value_preimage = cryptoTools.generateRandom248BitNumber();
    const unseal_condition_root = cryptoTools.generateRandom248BitNumber();
    const metadata_root = cryptoTools.generateRandom248BitNumber();
    const hashed_reveal_value_preimage = poseidon1([reveal_value_preimage]);
    const hashed_metadata_root = poseidon2([cryptoTools.shrinkToBits(metadata_root, 247), reveal_value_preimage]);
    const hashed_unseal_condition_root = poseidon2([unseal_condition_root, hashed_reveal_value_preimage]);

    // --- processor: process_seal_request (require_proof = false path) ---
    const privateKeyScalar = cryptoTools.generateRandom248BitNumber();
    const encrypted = cryptoTools.HEEncryptFromPoint(privateKeyScalar, publicHEKey);
    const pubKey = cryptoTools.privateScalarToPubKey(privateKeyScalar);
    const point_p = encrypted.encrypted_messages;
    const empheral_p = encrypted.ephemeral_keys;
    const new_public_key: [bigint, bigint] = [pubKey[0], pubKey[1]];
    const severed_commitment_random_value = cryptoTools.generateRandom248BitNumber();
    const msg = cryptoTools.hashCypherText(
        point_p.map(p => cryptoTools.toBigIntArray(p)).flat(),
        empheral_p.map(p => cryptoTools.toBigIntArray(p)).flat(),
        new_public_key,
        hashed_reveal_value_preimage,
        severed_commitment_random_value,
        hashed_unseal_condition_root,
        hashed_metadata_root,
    );
    const signature = zkeddsa.signMessage(cryptoTools.bigInt2Buffer(signingPrivateKey), msg);
    if (!zkeddsa.verifySignature(msg, signature, signingPublicKey)) {
        throw new Error("fixture signature does not verify");
    }

    // --- client: process_seal_response -> genCircuitInputsHEAdd ---
    const valueToAdd = cryptoTools.shrinkToBits(cryptoTools.generateRandom248BitNumber(), 247);
    const metadata_root_shrinked = cryptoTools.shrinkToBits(metadata_root, 247);
    const pubKeyXY = cryptoTools.toBigIntArray(publicHEKey);
    return {
        input_add: valueToAdd.toString(),
        nonceKey_add: cryptoTools.generateNonces().map(n => n.toString()),
        point_org: point_p.map(p => cryptoTools.toBigIntArray(p)).flat().map(n => n.toString()),
        ephemeralKey_org: empheral_p.map(p => cryptoTools.toBigIntArray(p)).flat().map(n => n.toString()),
        publicKey: [pubKeyXY[0].toString(), pubKeyXY[1].toString()],
        severed_commit_preimage: reveal_value_preimage.toString(),
        severed_random_value: severed_commitment_random_value.toString(),
        Ax: signingPublicKey[0].toString(),
        Ay: signingPublicKey[1].toString(),
        R8x: signature.R8[0].toString(),
        R8y: signature.R8[1].toString(),
        S: signature.S.toString(),
        corresponding_public_key: [new_public_key[0].toString(), new_public_key[1].toString()],
        unseal_condition_root: unseal_condition_root.toString(),
        metadata_root: metadata_root_shrinked.toString(),
    };
}

function hashTieInput() {
    return {
        pre_image: cryptoTools.generateRandom248BitNumber().toString(),
        tied_value_input: cryptoTools.generateRandom248BitNumber().toString(),
    };
}

async function main() {
    fs.mkdirSync(FIXTURE_DIR, { recursive: true });
    const inputs: Record<string, any> = {
        hash_tie: hashTieInput(),
        opening_proof: await openingProofInput(),
    };
    for (const [circuit, input] of Object.entries(inputs)) {
        // Witness generation enforces every constraint, so this doubles as the validity check.
        const wtns = await calculateWtns(artifacts(circuit).wasm, input);
        fs.writeFileSync(path.join(FIXTURE_DIR, `${circuit}.input.json`), JSON.stringify(input, null, 2));
        fs.writeFileSync(path.join(FIXTURE_DIR, `${circuit}.wtns`), wtns);
        console.log(`${circuit}: input + ${wtns.length} byte witness written`);
    }
}

main().then(() => process.exit(0), e => { console.error(e); process.exit(1); });
