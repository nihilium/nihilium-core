/* tslint:disable */
/* eslint-disable */

/**
 * In-memory baby-step giant-step table. Build it once and reuse it.
 */
export class DlogSolver {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Full HE decryption: chunk-wise decrypt, solve and combine with carries.
     */
    decrypt(sk: string, ct: string): string;
    /**
     * `baby_bits` = log2 of the table size (20 by default), `max_bits` = decoding range (32 by default).
     */
    constructor(baby_bits?: number | null, max_bits?: number | null);
    /**
     * The discrete log of (x, y) as a decimal string, or undefined if it is out of range.
     */
    solve(x: string, y: string): string | undefined;
}

/**
 * A parsed `.arkvk`, with the pairing-ready key cached. The key must belong to the active suite.
 */
export class Groth16Verifier {
    free(): void;
    [Symbol.dispose](): void;
    constructor(arkvk: Uint8Array | number[]);
    /**
     * `proof`: the 512-byte EIP-2537 encoding. `public_signals`: decimal or 0x-hex, each < r. Any malformed input
     * gives false, never an exception.
     */
    verify(proof: Uint8Array | number[], public_signals: string[]): boolean;
    readonly insecureDevSetup: boolean;
    readonly numPublic: number;
}

export function base_mul(scalar: string): string[];

/**
 * Derive a keypair from a hex secret. `purpose` is "he" or "signing" (any other non-empty label also works).
 */
export function derive_keypair(hex_secret: string, purpose: string): string;

export function dleq_attribute(pk_x: string, pk_y: string, ek_x: string, ek_y: string, partial: string): boolean;

/**
 * JSON array of candidate indices, or null.
 */
export function dleq_attribute_combined(candidates: string, ek_x: string, ek_y: string, partial: string, min_size: number, max_candidates: number): string;

/**
 * JSON {D, c, z}: the partial decryption sk·ek with its DLEQ proof.
 */
export function dleq_prove_partial(sk: string, ek_x: string, ek_y: string): string;

export function dte_decrypt(private_keys: string[], _package: string): Uint8Array;

/**
 * `pub_keys` is JSON [[x, y], ...]. Returns the sealed package as JSON.
 */
export function dte_encrypt(message: Uint8Array | number[], pub_keys: string, threshold: number, m: number): string;

export function ecies_decrypt(sk: string, blob: string): Uint8Array;

/**
 * JSON {alg, R: {x, y}, iv, ct}.
 */
export function ecies_encrypt(pk_x: string, pk_y: string, plaintext: Uint8Array | number[]): string;

/**
 * JSON {sk, pk: [x, y]} with a fresh random key.
 */
export function generate_keypair(): string;

/**
 * JSON {points, ephemeral}: the two ciphertext hashes (public signals 4 and 3 of the opening proof).
 */
export function hash_ciphertext(ct: string): string;

/**
 * Low 248 bits of Sponge(HASH_TIE; pre_image): hash_tie's `tied_hash`.
 */
export function hash_tie_digest(pre_image: string): string;

export function he_add(a: string, b: string): string;

export function he_combine(chunks: string[]): string;

/**
 * The decrypted, still-encoded chunk points m_i·G as JSON [[x, y], ...].
 */
export function he_decrypt_points(sk: string, ct: string): string;

/**
 * Encrypt a message (below 2^248). `nonces` empty → random. Returns JSON
 * {ephemeral_keys, encrypted_messages, nonces}; nonces are included only if `export_nonces`.
 */
export function he_encrypt(message: string, pk_x: string, pk_y: string, nonces: string[], export_nonces: boolean): string;

export function he_rerandomize(ct: string, pk_x: string, pk_y: string): string;

export function he_split(message: string): string[];

export function keypair_from_scalar(sk: string): string;

export function metadata_root_hash(metadata_root: string): string;

/**
 * Build the opening-proof witness input. Request JSON (decimal strings): {signingKey: [x, y], signature: {R: [x, y],
 * s}, heKey: [x, y], original: {ephemeral_keys, encrypted_messages}, cpk: [x, y], random, preimage, unsealRoot,
 * metadataRoot, inputAdd, nonces?} (no nonces → random). Returns JSON {input, publicSignals (11, decimal),
 * ciphertext: {ephemeral_keys, encrypted_messages}, combinedKey: [x, y]}. Fails where the circuit would.
 */
export function opening_proof_inputs(request: string): string;

export function point_add(x1: string, y1: string, x2: string, y2: string): string[];

export function point_from_hex(h: string): string[];

/**
 * On the curve and in the prime-order subgroup.
 */
export function point_is_valid(x: string, y: string): boolean;

export function point_mul(x: string, y: string, scalar: string): string[];

export function point_neg(x: string, y: string): string[];

/**
 * The subgroup-check witness Q with 4·Q == P.
 */
export function point_quarter(x: string, y: string): string[];

export function point_to_hex(x: string, y: string): string;

/**
 * Registry proof of possession. Returns JSON {keyX, keyY, keyType, Rx, Ry, s, Qx, Qy, abi}.
 */
export function pok_prove(sk: string, chain_id: string, registry: string, sender: string, key_type: number): string;

/**
 * `p2-sponge-v1` hash. `domain` is a domain name from params/domains.toml or a numeric id.
 */
export function poseidon2_hash(domain: string, inputs: string[]): string;

/**
 * The raw t = 3 permutation (for tests).
 */
export function poseidon2_permute(state: string[]): string[];

/**
 * A uniformly random non-zero scalar mod r.
 */
export function random_scalar(): string;

export function reveal_value(preimage: string, random: string): string;

/**
 * Reduce any non-negative integer mod r (for scalars that come out of other protocols).
 */
export function scalar_mod_order(v: string): string;

/**
 * JSON {R: [x, y], s}.
 */
export function schnorr_sign(sk: string, m: string): string;

export function schnorr_verify(pk_x: string, pk_y: string, m: string, r_x: string, r_y: string, s: string): boolean;

/**
 * JSON {severed, metadataCommit, unsealRootCommit}: the commitments a seal request carries.
 */
export function seal_commitments(preimage: string, metadata_root: string, unseal_root: string): string;

/**
 * The message a processor signs over its seal response (decimal).
 */
export function seal_message(original: string, cpk_x: string, cpk_y: string, severed: string, metadata_commit: string, unseal_root_commit: string, random: string): string;

/**
 * JSON: suite id and name, field modulus, subgroup order, generator, domains.
 */
export function suite_info(): string;
