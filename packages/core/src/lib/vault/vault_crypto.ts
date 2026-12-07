import { cryptoTools } from "@nihilium/zkp-circuits";
import { ECIES_ALG, VaultEncryptedBlob, VaultPublicKey } from "../../types/protocol/common";
import { toPaddedHex } from "../utils";

// The seal carries these, so they are declared with the other protocol types.
export type { VaultPublicKey, VaultEncryptedBlob };

/** The only blob format this module produces; the tag exists so a future scheme can be told apart. */
export const VAULT_BLOB_ALG = ECIES_ALG;

/**
 * A fresh vault keypair, `pk = sk · G` on Bandersnatch. 240 bits keeps the scalar inside every threshold
 * construction's message space (the vault private key is what the seal's threshold encryption carries).
 */
export function generateVaultKeypair(): { privateKey: bigint; publicKey: VaultPublicKey } {
    const privateKey = cryptoTools.generateRandom240BitNumber();
    return { privateKey, publicKey: vaultPublicKeyFor(privateKey) };
}

/** The public key of a vault private scalar; also the way to check a seal's key matches a recovery. */
export function vaultPublicKeyFor(privateKey: bigint): VaultPublicKey {
    const [x, y] = cryptoTools.mulBase(privateKey);
    return { x: toPaddedHex(x), y: toPaddedHex(y) };
}

/**
 * Encrypt data to a vault, needing nothing but its public key — no unseal, no processors, no network.
 * That is the point of publishing the key: data can be added to a vault long after it was sealed.
 *
 * ECIES over Bandersnatch (crypto-rs): a fresh ephemeral key per blob, HKDF-SHA256 over the shared point,
 * AES-256-GCM. The public key is checked to be in the prime-order subgroup.
 */
export async function encryptForVault(
    publicKey: VaultPublicKey,
    data: Uint8Array | string,
): Promise<VaultEncryptedBlob> {
    const plaintext = typeof data === "string" ? new TextEncoder().encode(data) : data;
    const blob = cryptoTools.eciesEncrypt([BigInt(publicKey.x), BigInt(publicKey.y)], plaintext);
    if (blob.alg !== VAULT_BLOB_ALG) {
        throw new Error(`crypto-rs produced an unexpected blob algorithm "${blob.alg}"`);
    }
    return blob as VaultEncryptedBlob;
}

/**
 * Decrypt a blob with the vault private key recovered by unsealing. Throws if the key is wrong or the
 * blob was tampered with — AES-GCM authenticates, so this fails loudly instead of returning garbage.
 */
export async function decryptFromVault(
    privateKey: bigint,
    blob: VaultEncryptedBlob,
): Promise<Uint8Array> {
    if (blob.alg !== VAULT_BLOB_ALG) {
        throw new Error(`Unsupported vault blob algorithm "${blob.alg}"`);
    }
    try {
        return cryptoTools.eciesDecrypt(privateKey, blob);
    } catch {
        throw new Error(
            "Vault decryption failed: the blob does not belong to this vault key, or it was modified",
        );
    }
}

/** decryptFromVault for data that was encrypted from a string. */
export async function decryptFromVaultToString(
    privateKey: bigint,
    blob: VaultEncryptedBlob,
): Promise<string> {
    return new TextDecoder().decode(await decryptFromVault(privateKey, blob));
}
