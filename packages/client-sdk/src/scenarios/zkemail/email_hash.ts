import * as nhsdk from "@nihilium-pq/core";

/** The circuit packs the sender address into 9 limbs of 31 bytes (MAX_EMAIL_ADDRESS_LENGTH = 279). */
const ADDRESS_FIELDS = 9;
const BYTES_PER_FIELD = 31;
export const MAX_EMAIL_ADDRESS_BYTES = ADDRESS_FIELDS * BYTES_PER_FIELD;

/**
 * The field element ZKEmailModule expects as `email_address_hash`, and which the circuit exposes as
 * its address hash (public output 5). Both sides must compute it identically or the proof simply
 * will not match the seal, so this mirrors the circuit (nihilium-zk-email, email_send_core.circom,
 * and `address_hash` in zk/prover/src/statement.rs) exactly:
 *
 *   - the address is lowercased, ASCII letters only, as the circuit's ToLowerByte does,
 *   - its UTF-8 bytes are packed little-endian into 9 field elements of 31 bytes each,
 *   - the limbs are hashed with the protocol's Poseidon2 sponge in domain EMAIL_ADDRESS_HASH (13).
 *
 * Lowercasing here means a seal for "Alice@Example.com" opens with a mail from "alice@example.com":
 * the circuit lowercases what it extracts, so a seal over the mixed-case form could never be opened.
 *
 * Addresses longer than 279 bytes are rejected rather than silently truncated. The circuit cannot
 * extract them, and the failure would otherwise surface much later as a proof that never matches.
 */
export function hashEmailAddress(emailAddress: string): string {
    const lowered = emailAddress.replace(/[A-Z]/g, (c) => c.toLowerCase());
    const emailBytes = new TextEncoder().encode(lowered);
    if (emailBytes.length > MAX_EMAIL_ADDRESS_BYTES) {
        throw new Error(
            `Email address is ${emailBytes.length} bytes; the ZKEmail circuit packs at most ${MAX_EMAIL_ADDRESS_BYTES}`);
    }

    const limbs: bigint[] = [];
    for (let limb = 0; limb < ADDRESS_FIELDS; limb++) {
        let packed = 0n;
        for (let j = BYTES_PER_FIELD - 1; j >= 0; j--) {
            packed = (packed << 8n) | BigInt(emailBytes[limb * BYTES_PER_FIELD + j] ?? 0);
        }
        limbs.push(packed);
    }

    return nhsdk.utils.toPaddedHex(nhsdk.cryptoTools.hashTools.hash("EMAIL_ADDRESS_HASH", limbs));
}
