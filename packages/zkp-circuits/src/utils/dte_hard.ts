/**
 * Combinatorial threshold encryption, search-width (m) variant: crypto-rs `dte` (whitepaper §6.4–6.5, §9.3, §9.5).
 *
 * For every k-subset of the n public keys, each member gets m random lane scalars ECIES-encrypted to its key; a
 * hidden path picks one lane per member and their sum is the vault key, under which an indirection scalar z is
 * sealed; the payload is AES-256-GCM under a key derived from z. A qualifying subset decrypts its m·k lanes and
 * searches the m^k paths for the one whose z matches the published pk_z = z·G. m = 1 is a plain combinatorial
 * threshold.
 */
import * as rs from '@nihilium/crypto-rs';
import { bigInt2Buffer, bufferToBigInt, type EciesBlob, type Point } from './tools';

export interface CombinationSeal {
    /** Member public keys (64-byte hex), sorted; the order fixes the lane positions. */
    members: string[];
    /** lanes[member][lane] = ECIES_{pk_member}(w[member][lane]) */
    lanes: EciesBlob[][];
    /** z·G (64-byte hex): the anchor of the path search. */
    pkZ: string;
    /** ECIES_{pk_vault}(z) */
    zSeal: EciesBlob;
    /** AES-256-GCM of the message under KDF(z). */
    payload: { iv: string; ct: string };
}

export interface FDTSealedPackage {
    m: number;
    threshold: number;
    /** Keyed by the combination index of the (sorted) member keys. */
    combinations: { [index: string]: CombinationSeal };
}

/** Seal an integer secret to every `threshold`-subset of `pubKeys`. */
export function FDTEncrypt(message: bigint, pubKeys: Point[], threshold: number, m = 1): FDTSealedPackage {
    const pks = JSON.stringify(pubKeys.map(p => [p[0].toString(), p[1].toString()]));
    return JSON.parse(rs.dte_encrypt(bigInt2Buffer(message), pks, threshold, m));
}

/** Recover the secret (decimal string) with the private keys of one qualifying subset. */
export function FDTDecrypt(privateKeys: bigint[], pkg: FDTSealedPackage): string {
    return bufferToBigInt(rs.dte_decrypt(privateKeys.map(k => k.toString()), JSON.stringify(pkg))).toString();
}
