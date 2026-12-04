type Scalar = string | number | bigint;
type G1Json = [Scalar, Scalar, Scalar];
type G2Json = [[Scalar, Scalar], [Scalar, Scalar], [Scalar, Scalar]];
/** Groth16 verification key exactly as snarkjs writes `groth16_vkey.json`. */
export interface Groth16VKey {
    protocol: string;
    curve: string;
    nPublic: number;
    vk_alpha_1: G1Json;
    vk_beta_2: G2Json;
    vk_gamma_2: G2Json;
    vk_delta_2: G2Json;
    /** snarkjs emits `IC`; some tooling writes `vk_ic`. Both are accepted. */
    IC?: G1Json[];
    vk_ic?: G1Json[];
}
/** Proof shape used throughout this codebase — `snarkjs.groth16.fullProve` output. */
export interface Groth16Proof {
    pi_a: Scalar[];
    pi_b: Scalar[][];
    pi_c: Scalar[];
    protocol?: string;
    curve?: string;
}
/**
 * Verify a Groth16 proof against a snarkjs-format vkey.
 *
 * Returns false for any structurally invalid or non-matching proof rather than throwing, so callers
 * can treat it exactly like `snarkjs.groth16.verify`. Throws only when the *key* is unusable
 * (wrong protocol/curve, IC length inconsistent with nPublic), which is a configuration error.
 */
export declare function verifyGroth16(vkey: Groth16VKey, publicSignals: Scalar[], proof: Groth16Proof): boolean;
export {};
