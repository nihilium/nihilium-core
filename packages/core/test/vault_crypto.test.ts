import { expect } from "chai";
import chai from "chai";
import chaiAsPromised from "chai-as-promised";
import { getBytes, hexlify } from "ethers";
chai.use(chaiAsPromised);

import {
    generateVaultSeed,
    vaultPublicKeyFor,
    encryptForVault,
    decryptFromVault,
    decryptFromVaultToString,
    VAULT_BLOB_ALG,
} from "../src/lib/vault/vault_crypto";

/**
 * Sealing produces a vault seed: the seal protects the seed and publishes its deposit key.
 * Everything here runs with no chain and no processors, which is the property being demonstrated:
 * encrypting into a vault must never need an unseal.
 */
describe("vault crypto", () => {

    it("derives one public key per seed", () => {
        const { seed, publicKey } = generateVaultSeed();
        expect(getBytes(seed)).to.have.length(32);
        expect(getBytes(publicKey)).to.have.length(1701); // P-521 point (133) and ML-KEM-1024 key (1568)
        // Same seed, same key: this is what lets a recovered seed be checked against a seal.
        expect(vaultPublicKeyFor(seed)).to.equal(publicKey);
        expect(generateVaultSeed().publicKey).to.not.equal(publicKey);
    });

    it("round trips a short string", async () => {
        const { seed, publicKey } = generateVaultSeed();
        const blob = await encryptForVault(publicKey, "hunter2");
        expect(await decryptFromVaultToString(seed, blob)).to.equal("hunter2");
    });

    it("round trips long data", async () => {
        const { seed, publicKey } = generateVaultSeed();
        const long = "x".repeat(10_000);
        const blob = await encryptForVault(publicKey, long);
        expect(await decryptFromVaultToString(seed, blob)).to.equal(long);
    });

    it("round trips unicode and raw bytes", async () => {
        const { seed, publicKey } = generateVaultSeed();
        const unicode = "pässwörd — 🔐 秘密";
        expect(await decryptFromVaultToString(seed, await encryptForVault(publicKey, unicode)))
            .to.equal(unicode);

        const bytes = new Uint8Array([0, 1, 2, 253, 254, 255]);
        const out = await decryptFromVault(seed, await encryptForVault(publicKey, bytes));
        expect(Array.from(out)).to.deep.equal(Array.from(bytes));
    });

    it("encrypts the same plaintext to a different blob every time", async () => {
        const { publicKey } = generateVaultSeed();
        const a = await encryptForVault(publicKey, "same plaintext");
        const b = await encryptForVault(publicKey, "same plaintext");
        expect(a.ct).to.not.equal(b.ct);
        // the fresh ephemeral P-521 point leads the blob
        expect(a.ct.slice(0, 2 + 2 * 133)).to.not.equal(b.ct.slice(0, 2 + 2 * 133));
    });

    it("refuses the wrong vault seed instead of returning garbage", async () => {
        const alice = generateVaultSeed();
        const bob = generateVaultSeed();
        const blob = await encryptForVault(alice.publicKey, "alice's secret");
        await expect(decryptFromVault(bob.seed, blob)).to.be.rejectedWith(/does not belong/);
    });

    it("refuses a ciphertext changed in the curve part, the lattice part or the payload", async () => {
        const { seed, publicKey } = generateVaultSeed();
        const blob = await encryptForVault(publicKey, "integrity matters");
        const length = getBytes(blob.ct).length;
        for (const i of [50, 500, length - 1]) {
            const bytes = getBytes(blob.ct);
            bytes[i] ^= 1;
            await expect(decryptFromVault(seed, { ...blob, ct: hexlify(bytes) }), `byte ${i}`)
                .to.be.rejectedWith(/does not belong|modified/);
        }
    });

    it("tags blobs with the hybrid scheme and refuses a malformed public key", async () => {
        const { publicKey } = generateVaultSeed();
        const blob = await encryptForVault(publicKey, "x");
        expect(blob.alg).to.equal(VAULT_BLOB_ALG);
        expect(blob.alg).to.match(/P521-MLKEM1024/);
        // a point that is not on the curve
        const bytes = getBytes(publicKey);
        bytes[100] ^= 1;
        await expect(encryptForVault(hexlify(bytes), "x")).to.be.rejected;
        await expect(encryptForVault(publicKey.slice(0, -2), "x")).to.be.rejected;
    });

    it("rejects an unknown algorithm tag", async () => {
        const { seed, publicKey } = generateVaultSeed();
        const blob = await encryptForVault(publicKey, "x");
        await expect(decryptFromVault(seed, { ...blob, alg: "AES-CBC" as any }))
            .to.be.rejectedWith(/Unsupported vault blob algorithm/);
    });
});
