/**
 * Nihilium cryptography for TypeScript: a thin, typed wrapper over `@nihilium/crypto-rs` (Rust, compiled to wasm).
 *
 * Suite: Bandersnatch (prime-order subgroup) over the BLS12-381 scalar field, Poseidon2 (HorizenLabs, t = 3) in the
 * `p2-sponge-v1` sponge, Schnorr signatures, exponential ElGamal on 31-bit chunks, ECIES (HKDF-SHA256 + AES-256-GCM).
 * Every constant and hash layout lives in Rust (generated from `params/`); nothing here re-implements one.
 *
 * Points are `[x, y]` bigint pairs. Every point handed to Rust is checked to be on the curve and in the prime-order
 * subgroup, so an invalid point fails loudly instead of producing a wrong result.
 */
import * as rs from '@nihilium/crypto-rs';

export type Point = [bigint, bigint];
export type PrivKey = bigint;
export type PubKey = Point;
export interface Keypair {
    privKey: PrivKey;
    pubKey: PubKey;
}

/** An ElGamal ciphertext of a 248-bit message: one (ephemeral, point) pair per 31-bit chunk. */
export interface Ciphertext {
    ephemeral_keys: Point[];
    encrypted_messages: Point[];
}

/** ECIES ciphertext (`ECIES-BANDERSNATCH-HKDF256-AES256GCM`). R is the ephemeral key as 32-byte big-endian hex. */
export interface EciesBlob {
    alg: string;
    R: { x: string; y: string };
    iv: string;
    ct: string;
}

export interface SchnorrSignature {
    R: Point;
    s: bigint;
}

const SUITE = JSON.parse(rs.suite_info()) as {
    suiteId: number;
    suiteName: string;
    fieldModulus: string;
    subgroupOrder: string;
    generator: [string, string];
    bitsPerChunk: number;
    numChunks: number;
    domains: Record<string, number>;
};

export const SUITE_ID = SUITE.suiteId;
export const SUITE_NAME = SUITE.suiteName;
/** The BLS12-381 scalar field: circuit field, Bandersnatch base field, Groth16 public-signal range. */
export const FIELD_MODULUS = BigInt(SUITE.fieldModulus);
/** Order of Bandersnatch's prime-order subgroup: the scalar range of keys and nonces. */
export const SUBGROUP_ORDER = BigInt(SUITE.subgroupOrder);
export const GENERATOR: Point = [BigInt(SUITE.generator[0]), BigInt(SUITE.generator[1])];
export const HE_BITS_PER_CHUNK = SUITE.bitsPerChunk;
export const HE_NUM_CHUNKS = SUITE.numChunks;
/** Bit bound on the values the opening proof adds homomorphically (input_add, metadata_root). */
export const VALUE_BITS = HE_BITS_PER_CHUNK * HE_NUM_CHUNKS - 1;

export type DomainName = keyof typeof SUITE.domains | string;

// ------------------------------------------------------------------------------------------------- encoding

const dec = (v: bigint | string | number) => BigInt(v).toString();
const pt = (p: Point): [string, string] => [dec(p[0]), dec(p[1])];
const toPoint = (p: string[]): Point => [BigInt(p[0]), BigInt(p[1])];

export function ciphertextToJson(ct: Ciphertext): string {
    return JSON.stringify({ ephemeral_keys: ct.ephemeral_keys.map(pt), encrypted_messages: ct.encrypted_messages.map(pt) });
}

export function ciphertextFromJson(json: string | { ephemeral_keys: string[][]; encrypted_messages: string[][] }): Ciphertext {
    const o = typeof json === 'string' ? JSON.parse(json) : json;
    return { ephemeral_keys: o.ephemeral_keys.map(toPoint), encrypted_messages: o.encrypted_messages.map(toPoint) };
}

/** From the flat protocol layout `[x0, y0, x1, y1, ...]` (cyphertexts / empheral_keys). */
export function ciphertextFromFlat(points: (string | bigint)[], ephemeral: (string | bigint)[]): Ciphertext {
    const pairs = (xs: (string | bigint)[]): Point[] => {
        if (xs.length % 2 !== 0) throw new Error('flat point list has odd length');
        return Array.from({ length: xs.length / 2 }, (_, i) => [BigInt(xs[2 * i]), BigInt(xs[2 * i + 1])] as Point);
    };
    return { encrypted_messages: pairs(points), ephemeral_keys: pairs(ephemeral) };
}

/** To the flat protocol layout (decimal strings). */
export function ciphertextToFlat(ct: Ciphertext): { cyphertexts: string[]; empheral_keys: string[] } {
    return {
        cyphertexts: ct.encrypted_messages.flatMap(pt),
        empheral_keys: ct.ephemeral_keys.flatMap(pt),
    };
}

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

/** A uniformly random non-zero scalar mod the subgroup order. */
export function randomScalar(): bigint {
    return BigInt(rs.random_scalar());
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

// ------------------------------------------------------------------------------------------------- points

export function isValidPoint(p: Point): boolean {
    return rs.point_is_valid(dec(p[0]), dec(p[1]));
}

export function assertValidPoint(p: Point, what = 'point'): void {
    if (!isValidPoint(p)) throw new Error(`${what} is not a point of the Bandersnatch prime-order subgroup`);
}

export function mulBase(scalar: bigint): Point {
    return toPoint(rs.base_mul(dec(scalar)));
}

export function mulPoint(p: Point, scalar: bigint): Point {
    return toPoint(rs.point_mul(dec(p[0]), dec(p[1]), dec(scalar)));
}

export function addPoints(a: Point, b: Point): Point {
    return toPoint(rs.point_add(dec(a[0]), dec(a[1]), dec(b[0]), dec(b[1])));
}

export function negPoint(p: Point): Point {
    return toPoint(rs.point_neg(dec(p[0]), dec(p[1])));
}

/** 64-byte hex (x ‖ y, big-endian). */
export function pointToHex(p: Point): string {
    return rs.point_to_hex(dec(p[0]), dec(p[1]));
}

export function pointFromHex(h: string): Point {
    return toPoint(rs.point_from_hex(h));
}

/** The public key of a private scalar: sk·G. */
export function privateScalarToPubKey(sk: bigint): Point {
    return mulBase(sk);
}

// ------------------------------------------------------------------------------------------------- keys

const keypairOf = (json: string): Keypair => {
    const k = JSON.parse(json);
    return { privKey: BigInt(k.sk), pubKey: toPoint(k.pk) };
};

/** A fresh random key pair (sk uniform mod r, pk = sk·G). */
export function generateKeypair(): Keypair {
    return keypairOf(rs.generate_keypair());
}

export function keypairFromScalar(sk: bigint): Keypair {
    return keypairOf(rs.keypair_from_scalar(dec(sk)));
}

/**
 * Keys derived from secret material (an env-var hex string of at least 16 bytes) with HKDF-SHA512, domain-separated
 * by purpose, so one secret never serves as both an HE and a signing key by accident.
 */
export function deriveKeypair(hexSecret: string, purpose: 'he' | 'signing'): Keypair {
    return keypairOf(rs.derive_keypair(hexSecret, purpose));
}

export const deriveHEKeyScalar = (hexSecret: string): bigint => deriveKeypair(hexSecret, 'he').privKey;
export const deriveHEPublicKey = (hexSecret: string): Point => deriveKeypair(hexSecret, 'he').pubKey;
export const deriveSigningKeyScalar = (hexSecret: string): bigint => deriveKeypair(hexSecret, 'signing').privKey;
export const deriveSigningPublicKey = (hexSecret: string): Point => deriveKeypair(hexSecret, 'signing').pubKey;

// ------------------------------------------------------------------------------------------------- Schnorr

/** Schnorr signature over a field element (the challenge is Sponge(SCHNORR_CHALLENGE; R, A, m)). */
export function schnorrSign(sk: bigint, message: bigint): SchnorrSignature {
    const s = JSON.parse(rs.schnorr_sign(dec(sk), dec(message)));
    return { R: toPoint(s.R), s: BigInt(s.s) };
}

/** False for any malformed input (off-curve or non-subgroup R or A, identity A, s >= r). */
export function schnorrVerify(pk: Point, message: bigint, sig: SchnorrSignature): boolean {
    return rs.schnorr_verify(dec(pk[0]), dec(pk[1]), dec(message), dec(sig.R[0]), dec(sig.R[1]), dec(sig.s));
}

// ------------------------------------------------------------------------------------------------- registry PoK

/** Key types as the registry contracts number them. */
export const REGISTRY_KEY_TYPE = { HE: 0, Signing: 1 } as const;

/** A registry proof of possession: the arguments of `addKey`, in contract order. */
export interface KeyPossessionProof {
    key: Point;
    keyType: number;
    R: Point;
    s: bigint;
    /** Q with 4·Q == key: shows the key is in the prime-order subgroup. */
    quarter: Point;
    /** abi.encode(keyX, keyY, keyType, Rx, Ry, s, Qx, Qy). */
    abi: string;
}

/**
 * Prove possession of `sk` for a registry `addKey` call. The proof is bound to the chain, the registry contract,
 * the sender (the account that calls `addKey`), the key type and the parameter suite, so it cannot be replayed
 * elsewhere. No secret goes on-chain.
 */
export function proveKeyPossession(
    sk: bigint,
    ctx: { chainId: bigint | number; registry: string; sender: string; keyType: number },
): KeyPossessionProof {
    const p = JSON.parse(rs.pok_prove(dec(sk), BigInt(ctx.chainId).toString(), ctx.registry, ctx.sender, ctx.keyType));
    return {
        key: [BigInt(p.keyX), BigInt(p.keyY)],
        keyType: p.keyType,
        R: [BigInt(p.Rx), BigInt(p.Ry)],
        s: BigInt(p.s),
        quarter: [BigInt(p.Qx), BigInt(p.Qy)],
        abi: p.abi,
    };
}

// ------------------------------------------------------------------------------------------------- HE (ElGamal)

/** One fresh nonce per chunk. */
export function generateNonces(): bigint[] {
    return Array.from({ length: HE_NUM_CHUNKS }, () => randomScalar());
}

/** Split a message (< 2^248) into its 31-bit chunks. */
export function splitLargeNumber(message: bigint): bigint[] {
    return rs.he_split(dec(message)).map((c: string) => BigInt(c));
}

/** Recombine (possibly over-full, after additions) chunks. */
export function combineChunksWithCarry(chunks: bigint[]): bigint {
    return BigInt(rs.he_combine(chunks.map(dec)));
}

/** Encrypt a message (< 2^248). Nonces are returned only if `exportNonces`: they decrypt the message. */
export function HEEncrypt(message: bigint, pubKey: Point, nonces: bigint[] = [], exportNonces = false): Ciphertext & { nonces: bigint[] } {
    const out = JSON.parse(rs.he_encrypt(dec(message), dec(pubKey[0]), dec(pubKey[1]), nonces.map(dec), exportNonces));
    return { ...ciphertextFromJson(out), nonces: (out.nonces ?? []).map((n: string) => BigInt(n)) };
}

/** Chunk-wise homomorphic addition. */
export function HEAdd(a: Ciphertext, b: Ciphertext): Ciphertext {
    return ciphertextFromJson(rs.he_add(ciphertextToJson(a), ciphertextToJson(b)));
}

export function HERerandomize(ct: Ciphertext, pubKey: Point): Ciphertext {
    return ciphertextFromJson(rs.he_rerandomize(ciphertextToJson(ct), dec(pubKey[0]), dec(pubKey[1])));
}

let dlogSolver: any = null;

/**
 * The baby-step giant-step table used to decode decrypted chunks. Built on first use (~1.5 s for 2^20 entries)
 * and shared; build it ahead of time with `prepareDlogSolver()` where latency matters (processors).
 */
export function prepareDlogSolver(babyBits = 20): void {
    if (!dlogSolver) dlogSolver = new rs.DlogSolver(babyBits);
}

/** Decrypt a ciphertext whose chunks are each below 2^32 (a fresh encryption plus one addition). */
export function HEDecrypt(sk: bigint, ct: Ciphertext): bigint {
    prepareDlogSolver();
    return BigInt(dlogSolver.decrypt(dec(sk), ciphertextToJson(ct)));
}

// ------------------------------------------------------------------------------------------------- ECIES

export function eciesEncrypt(pubKey: Point, plaintext: Uint8Array): EciesBlob {
    return JSON.parse(rs.ecies_encrypt(dec(pubKey[0]), dec(pubKey[1]), plaintext));
}

/** Throws if the key is wrong or the blob was modified (AES-GCM authenticates). */
export function eciesDecrypt(sk: bigint, blob: EciesBlob): Uint8Array {
    return rs.ecies_decrypt(dec(sk), JSON.stringify(blob));
}

/** ECIES of an integer secret, as 32 big-endian bytes. */
export function eciesEncryptBigInt(pubKey: Point, value: bigint): EciesBlob {
    return eciesEncrypt(pubKey, toBytesBE(value, 32));
}

export function eciesDecryptBigInt(sk: bigint, blob: EciesBlob): bigint {
    return bufferToBigInt(eciesDecrypt(sk, blob));
}

// ------------------------------------------------------------------------------------------------- hashing

export interface SealCommitments {
    severed: bigint;
    metadataCommit: bigint;
    unsealRootCommit: bigint;
}

/** Poseidon2 sponges with the protocol's domain separation; see crypto-rs `circuit_inputs` for each layout. */
export const hashTools = {
    /** Sponge(domain; inputs). Inputs must be canonical (< FIELD_MODULUS). */
    hash(domain: DomainName, inputs: (bigint | string)[]): bigint {
        return BigInt(rs.poseidon2_hash(String(domain), inputs.map(dec)));
    },
    /** The commitments a seal request carries: severed = H(preimage), metadata and unseal-root commitments. */
    sealCommitments(preimage: bigint, metadataRoot: bigint, unsealRoot: bigint): SealCommitments {
        const c = JSON.parse(rs.seal_commitments(dec(preimage), dec(metadataRoot), dec(unsealRoot)));
        return { severed: BigInt(c.severed), metadataCommit: BigInt(c.metadataCommit), unsealRootCommit: BigInt(c.unsealRootCommit) };
    },
    severedCommit(preimage: bigint): bigint {
        return hashTools.hash('SEVERED_COMMIT', [preimage]);
    },
    /** The message a processor signs over its seal response. */
    sealMessage(original: Ciphertext, cpk: Point, c: SealCommitments, random: bigint): bigint {
        return BigInt(rs.seal_message(ciphertextToJson(original), dec(cpk[0]), dec(cpk[1]), dec(c.severed), dec(c.metadataCommit), dec(c.unsealRootCommit), dec(random)));
    },
    /** {points, ephemeral}: opening-proof public signals 4 and 3 for this ciphertext. */
    hashCiphertext(ct: Ciphertext): { points: bigint; ephemeral: bigint } {
        const h = JSON.parse(rs.hash_ciphertext(ciphertextToJson(ct)));
        return { points: BigInt(h.points), ephemeral: BigInt(h.ephemeral) };
    },
    revealValue(preimage: bigint, random: bigint): bigint {
        return BigInt(rs.reveal_value(dec(preimage), dec(random)));
    },
    metadataRootHash(metadataRoot: bigint): bigint {
        return BigInt(rs.metadata_root_hash(dec(metadataRoot)));
    },
    /** hash_tie's tied_hash: the low 248 bits of Sponge(HASH_TIE; preimage). */
    hashTieDigest(preimage: bigint): bigint {
        return BigInt(rs.hash_tie_digest(dec(preimage)));
    },
};

// ------------------------------------------------------------------------------------------------- opening proof

export interface OpeningProofRequest {
    signingKey: Point;
    signature: SchnorrSignature;
    heKey: Point;
    original: Ciphertext;
    cpk: Point;
    random: bigint;
    preimage: bigint;
    unsealRoot: bigint;
    metadataRoot: bigint;
    inputAdd: bigint;
    nonces?: bigint[];
}

export interface OpeningProofInputs {
    /** circom input for opening_proof. */
    input: Record<string, unknown>;
    /** The 11 public signals the proof will carry. */
    publicSignals: bigint[];
    /** original + Enc(inputAdd + metadataRoot). */
    ciphertext: Ciphertext;
    /** cpk + inputAdd·G. */
    combinedKey: Point;
}

/** Build the opening-proof witness input; throws exactly where the circuit would reject. */
export function openingProofInputs(r: OpeningProofRequest): OpeningProofInputs {
    const out = JSON.parse(rs.opening_proof_inputs(JSON.stringify({
        signingKey: pt(r.signingKey),
        signature: { R: pt(r.signature.R), s: dec(r.signature.s) },
        heKey: pt(r.heKey),
        original: JSON.parse(ciphertextToJson(r.original)),
        cpk: pt(r.cpk),
        random: dec(r.random),
        preimage: dec(r.preimage),
        unsealRoot: dec(r.unsealRoot),
        metadataRoot: dec(r.metadataRoot),
        inputAdd: dec(r.inputAdd),
        nonces: (r.nonces ?? []).map(dec),
    })));
    return {
        input: out.input,
        publicSignals: out.publicSignals.map((s: string) => BigInt(s)),
        ciphertext: ciphertextFromJson(out.ciphertext),
        combinedKey: toPoint(out.combinedKey),
    };
}
