/**
 * Checks deploy_static.ts runs before it deploys anything: the chain has the EIP-2537 precompiles, and no
 * verifier from the insecure development setup goes where it must not.
 */
import { ethers as ethersjs } from "ethers";
import * as fs from "fs";
import * as path from "path";
/** Chains where a verifier from the deterministic development setup may be deployed. */
const LOCAL_CHAINS = new Set([31337n, 1337n]);
/** Mainnets: never with a development setup, whatever the environment says. */
const MAINNETS = new Set([1n, 42161n]);

// BLS12-381 G1: base field modulus and generator.
const BLS_P = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaabn;
const BLS_G1_X = 0x17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bbn;
const BLS_G1_Y = 0x08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1n;

/** EIP-2537 Fp encoding: 64 bytes, 16 zero bytes then the 48-byte big-endian value. */
const fp = (v: bigint) => v.toString(16).padStart(128, "0");
const g1 = (x: bigint, y: bigint) => fp(x) + fp(y);

/**
 * The Groth16 verifiers need the EIP-2537 BLS12-381 precompiles (Prague). A chain without them returns empty
 * data instead of reverting, and every proof would then fail to verify, so check before deploying anything:
 * G1ADD(G, G) is a curve point, equals G1MSM(G, 2), and G + (-G) is the point at infinity.
 */
export async function assertEip2537(provider: ethersjs.JsonRpcProvider, chainId: bigint): Promise<void> {
    const call = (to: string, data: string) => provider.call({ to, data: "0x" + data }).catch(() => "0x");
    const G = g1(BLS_G1_X, BLS_G1_Y);
    const negG = g1(BLS_G1_X, BLS_P - BLS_G1_Y);
    const add = await call("0x000000000000000000000000000000000000000b", G + G);
    const msm = await call("0x000000000000000000000000000000000000000c", G + (2n).toString(16).padStart(64, "0"));
    const zero = await call("0x000000000000000000000000000000000000000b", G + negG);
    const fail = (why: string) => {
        throw new Error(
            `Chain ${chainId} does not provide the EIP-2537 BLS12-381 precompiles (${why}). ` +
            `The BLS12-381 Groth16 verifiers cannot work there; refusing to deploy.`);
    };
    if (add.length !== 2 + 256) fail(`G1ADD returned ${(add.length - 2) / 2} bytes`);
    const x = BigInt("0x" + add.slice(2, 130));
    const y = BigInt("0x" + add.slice(130, 258));
    if (x >= BLS_P || y >= BLS_P || (y * y - x * x * x - 4n) % BLS_P !== 0n) fail("G1ADD result is not on the curve");
    if (msm.toLowerCase() !== add.toLowerCase()) fail("G1MSM(G, 2) != G1ADD(G, G)");
    if (zero !== "0x" + "0".repeat(256)) fail("G + (-G) is not the point at infinity");
    console.log(`EIP-2537 preflight: BLS12-381 precompiles present on chain ${chainId}.`);
}

/**
 * Generated Groth16 verifiers carry INSECURE_DEV_SETUP = true when their key comes from the deterministic
 * development setup, whose toxic waste anyone can recompute from the seed: proofs for such a key can be forged.
 * They may go to local chains; to a testnet only with ALLOW_INSECURE_DEV_SETUP=1; to a mainnet never.
 */
export function assertSetupAllowed(chainId: bigint, contractPaths: string[]): void {
    const insecure = contractPaths
        .map((cp) => cp.split(":")[0])
        .filter((file, i, all) => all.indexOf(file) === i)
        .filter((file) => {
            const abs = path.join(__dirname, "..", file);
            return fs.existsSync(abs) && /INSECURE_DEV_SETUP\s*=\s*true\s*;/.test(fs.readFileSync(abs, "utf-8"));
        });
    if (insecure.length === 0 || LOCAL_CHAINS.has(chainId)) return;
    const list = insecure.join(", ");
    if (MAINNETS.has(chainId)) {
        throw new Error(
            `Refusing to deploy to mainnet ${chainId}: ${list} use a verifying key from the INSECURE development ` +
            `setup. Run the phase-2 ceremony and regenerate the verifiers first.`);
    }
    if (process.env.ALLOW_INSECURE_DEV_SETUP !== "1") {
        throw new Error(
            `Refusing to deploy to chain ${chainId}: ${list} use a verifying key from the INSECURE development ` +
            `setup (proofs can be forged). Set ALLOW_INSECURE_DEV_SETUP=1 to deploy to a testnet anyway.`);
    }
    console.warn(`WARNING: deploying INSECURE development-setup verifiers to testnet ${chainId}: ${list}`);
}

