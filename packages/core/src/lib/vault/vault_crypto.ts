import * as seal from "@nihilium-pq/seal-crypto";
import { getBytes, hexlify, randomBytes } from "ethers";

import { VAULT_BLOB_ALG, VaultEncryptedBlob, VaultPublicKey } from "../../types/protocol/common";

// The seal carries these, so they are declared with the other protocol types.
export type { VaultPublicKey, VaultEncryptedBlob };
export { VAULT_BLOB_ALG };

/**
 * A fresh vault seed (32 bytes, hex) and the public deposit key derived from it. The seed is what
 * a seal protects; everything a vault encrypts is keyed from it.
 */
export function generateVaultSeed(): { seed: string; publicKey: VaultPublicKey } {
    const seed = hexlify(randomBytes(32));
    return { seed, publicKey: vaultPublicKeyFor(seed) };
}

/** The public deposit key of a vault seed; also the way to check that a recovered seed is the seal's. */
export function vaultPublicKeyFor(seed: string): VaultPublicKey {
    return hexlify(seal.depositPublicKey(getBytes(seed)));
}

/**
 * Encrypt data to a vault, needing nothing but its public key: no unseal, no processors, no
 * network. That is the point of publishing the key: data can be added to a vault long after it
 * was sealed.
 *
 * Hybrid: P-521 ECDH and ML-KEM-1024 with a fresh ephemeral key per blob, HKDF-SHA-512, AES-256-GCM.
 */
export async function encryptForVault(
    publicKey: VaultPublicKey,
    data: Uint8Array | string,
): Promise<VaultEncryptedBlob> {
    const plaintext = typeof data === "string" ? new TextEncoder().encode(data) : data;
    return { alg: VAULT_BLOB_ALG, ct: hexlify(seal.depositEncrypt(getBytes(publicKey), plaintext)) };
}

/**
 * Decrypt a blob with the vault seed recovered by unsealing. Throws if the seed is wrong or the
 * blob was tampered with; AES-GCM authenticates, so this fails loudly instead of returning garbage.
 */
export async function decryptFromVault(
    seed: string,
    blob: VaultEncryptedBlob,
): Promise<Uint8Array> {
    if (blob.alg !== VAULT_BLOB_ALG) {
        throw new Error(`Unsupported vault blob algorithm "${blob.alg}"`);
    }
    try {
        return seal.depositDecrypt(getBytes(seed), getBytes(blob.ct));
    } catch {
        throw new Error(
            "Vault decryption failed: the blob does not belong to this vault key, or it was modified",
        );
    }
}

/** decryptFromVault for data that was encrypted from a string. */
export async function decryptFromVaultToString(
    seed: string,
    blob: VaultEncryptedBlob,
): Promise<string> {
    return new TextDecoder().decode(await decryptFromVault(seed, blob));
}
