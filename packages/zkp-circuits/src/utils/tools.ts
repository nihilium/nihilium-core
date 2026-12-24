/**
 * Nihilium cryptography for TypeScript: a thin, typed wrapper over `@nihilium-pq/crypto-rs` (Rust, compiled to wasm).
 *
 * Suite: the BLS12-381 scalar field and Poseidon2 (HorizenLabs, t = 3) in the `p2-sponge-v1` sponge. What is left
 * here serves the hash_tie unseal condition (Poseidon2, the hash-tie digest), plus random values and byte helpers.
 * Sealing lives in `@nihilium-pq/seal-crypto`; no key of the protocol is on Bandersnatch any more.
 * Every constant and hash layout lives in Rust (generated from `params/`); nothing here re-implements one.
 */
import * as rs from '@nihilium-pq/crypto-rs';

const SUITE = JSON.parse(rs.suite_info()) as {
    suiteId: number;
    suiteName: string;
    fieldModulus: string;
    domains: Record<string, number>;
};

export const SUITE_ID = SUITE.suiteId;
export const SUITE_NAME = SUITE.suiteName;
/** The BLS12-381 scalar field: circuit field and Groth16 public-signal range. */
export const FIELD_MODULUS = BigInt(SUITE.fieldModulus);

export type DomainName = keyof typeof SUITE.domains | string;

// ------------------------------------------------------------------------------------------------- encoding

const dec = (v: bigint | string | number) => BigInt(v).toString();

// ------------------------------------------------------------------------------------------------- random

/**
 * Cryptographically secure random bytes, in browsers (WebCrypto) and Node.
 */
export function portableRandomBytes(length: number): Buffer {
    const webcrypto = (globalThis as any).crypto;
    if (webcrypto?.getRandomValues) {
        const arr = new Uint8Array(length);
        webcrypto.getRandomValues(arr);
        return Buffer.from(arr.buffer, arr.byteOffset, arr.byteLength);
    }
    if (typeof require === 'function') {
        return require('crypto').randomBytes(length);
    }
    throw new Error('Secure random number generation is not available in this environment.');
}

/** A uniformly random 248-bit integer (always a canonical field element). */
export function generateRandom248BitNumber(): bigint {
    return BigInt('0x' + portableRandomBytes(31).toString('hex'));
}

/** A uniformly random 240-bit integer. */
export function generateRandom240BitNumber(): bigint {
    return BigInt('0x' + portableRandomBytes(30).toString('hex'));
}

export function shrinkToBits(value: bigint, bits: number): bigint {
    return value & ((1n << BigInt(bits)) - 1n);
}

// ------------------------------------------------------------------------------------------------- bytes

export function uint8ArrayToHex(bytes: Uint8Array | ArrayLike<number> | null | undefined): string {
    if (!bytes) return '';
    return Buffer.from(bytes as ArrayLike<number>).toString('hex');
}

/** Minimal big-endian bytes of a non-negative integer (zero → one zero byte). */
export function bigInt2Buffer(v: bigint): Buffer {
    let hex = v.toString(16);
    if (hex.length % 2 === 1) hex = '0' + hex;
    return Buffer.from(hex, 'hex');
}

export const bufferToBigInt = (buf: Buffer | Uint8Array): bigint =>
    buf.length === 0 ? 0n : BigInt('0x' + Buffer.from(buf).toString('hex'));

/** Fixed-width big-endian bytes. */
export function toBytesBE(v: bigint, length = 32): Uint8Array {
    const hex = v.toString(16);
    if (hex.length > length * 2) throw new Error(`value does not fit in ${length} bytes`);
    return Uint8Array.from(Buffer.from(hex.padStart(length * 2, '0'), 'hex'));
}

export function stringifyBigInts(o: any): any {
    if (typeof o === 'bigint') return o.toString();
    if (Array.isArray(o)) return o.map(stringifyBigInts);
    if (o && typeof o === 'object' && !(o instanceof Uint8Array)) {
        return Object.fromEntries(Object.entries(o).map(([k, v]) => [k, stringifyBigInts(v)]));
    }
    return o;
}

// ------------------------------------------------------------------------------------------------- hashing

/** Poseidon2 sponges with the protocol's domain separation. */
export const hashTools = {
    /** Sponge(domain; inputs). Inputs must be canonical (< FIELD_MODULUS). */
    hash(domain: DomainName, inputs: (bigint | string)[]): bigint {
        return BigInt(rs.poseidon2_hash(String(domain), inputs.map(dec)));
    },
    /** hash_tie's tied_hash: the low 248 bits of Sponge(HASH_TIE; preimage). */
    hashTieDigest(preimage: bigint): bigint {
        return BigInt(rs.hash_tie_digest(dec(preimage)));
    },
};
