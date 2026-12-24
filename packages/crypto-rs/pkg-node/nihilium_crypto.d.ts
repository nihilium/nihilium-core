/* tslint:disable */
/* eslint-disable */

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
 * Low 248 bits of Sponge(HASH_TIE; pre_image): hash_tie's `tied_hash`.
 */
export function hash_tie_digest(pre_image: string): string;

export function point_add(x1: string, y1: string, x2: string, y2: string): string[];

export function point_mul(x: string, y: string, scalar: string): string[];

export function point_neg(x: string, y: string): string[];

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

/**
 * JSON: suite id and name, field modulus, subgroup order, generator, domains.
 */
export function suite_info(): string;
