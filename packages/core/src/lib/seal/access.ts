import * as seal from "@nihilium-pq/seal-crypto";
import { concat, getBytes, hexlify } from "ethers";

import { Hex } from "./types";

/**
 * Upper bound on the number of qualifying subsets a client will write into one seal. Each subset
 * costs one 48-byte wrap plus its member list, and sealing and unsealing both walk the list.
 */
export const DEFAULT_MAX_SUBSETS = 20_000;

/** C(n, k), exact for the sizes an access structure can have. */
export function binomial(n: number, k: number): number {
    if (k < 0 || k > n) return 0;
    let result = 1n;
    for (let i = 0; i < Math.min(k, n - k); i++) {
        result = (result * BigInt(n - i)) / BigInt(i + 1);
    }
    return Number(result);
}

/** Every k-subset of `0..n-1`, in lexicographic order: the access structure of a k-of-n threshold. */
export function thresholdSubsets(n: number, k: number, maxSubsets: number = DEFAULT_MAX_SUBSETS): number[][] {
    if (!Number.isInteger(n) || !Number.isInteger(k) || k < 1 || k > n) {
        throw new Error(`A threshold needs 1 <= k <= n; got k=${k}, n=${n}`);
    }
    const count = binomial(n, k);
    if (count > maxSubsets) {
        throw new Error(`A ${k}-of-${n} threshold has ${count} qualifying subsets, more than the limit of ${maxSubsets}`);
    }
    const out: number[][] = [];
    const pick = (start: number, chosen: number[]) => {
        if (chosen.length === k) { out.push([...chosen]); return; }
        for (let i = start; i <= n - (k - chosen.length); i++) {
            chosen.push(i);
            pick(i + 1, chosen);
            chosen.pop();
        }
    };
    pick(0, []);
    return out;
}

/**
 * Checks an access structure against the number of packages and returns it in canonical form:
 * each subset sorted, subsets in lexicographic order. Throws on an empty structure, an empty
 * subset, a repeated or out-of-range index, a repeated subset, or a subset that contains another
 * (the larger one would be redundant, and listing it suggests a requirement that does not exist).
 */
export function normalizeSubsets(subsets: number[][], packageCount: number, maxSubsets: number = DEFAULT_MAX_SUBSETS): number[][] {
    if (subsets.length === 0) throw new Error("An access structure needs at least one qualifying subset");
    if (subsets.length > maxSubsets) {
        throw new Error(`The access structure has ${subsets.length} qualifying subsets, more than the limit of ${maxSubsets}`);
    }
    const sorted = subsets.map((subset) => {
        if (subset.length === 0) throw new Error("A qualifying subset cannot be empty");
        const s = [...subset].sort((a, b) => a - b);
        s.forEach((index, i) => {
            if (!Number.isInteger(index) || index < 0 || index >= packageCount) {
                throw new Error(`Processor index ${index} is out of range [0, ${packageCount})`);
            }
            if (i > 0 && s[i - 1] === index) throw new Error(`Processor index ${index} is repeated in a qualifying subset`);
        });
        return s;
    });
    sorted.sort((a, b) => {
        for (let i = 0; i < Math.min(a.length, b.length); i++) {
            if (a[i] !== b[i]) return a[i] - b[i];
        }
        return a.length - b.length;
    });
    const keys = new Set<string>();
    for (const s of sorted) {
        const key = s.join(",");
        if (keys.has(key)) throw new Error(`The qualifying subset {${key}} is listed twice`);
        keys.add(key);
    }
    for (const a of sorted) {
        for (const b of sorted) {
            if (a !== b && a.length < b.length && a.every((i) => b.includes(i))) {
                throw new Error(`The qualifying subset {${b.join(",")}} contains {${a.join(",")}}, which already qualifies`);
            }
        }
    }
    return sorted;
}

/** The flat form the seal crate takes: for each subset its size, then its indices. */
export function flattenSubsets(subsets: number[][]): Uint16Array {
    return Uint16Array.from(subsets.flatMap((s) => [s.length, ...s]));
}

export function unflattenSubsets(flat: Uint16Array): number[][] {
    const out: number[][] = [];
    for (let i = 0; i < flat.length;) {
        const size = flat[i];
        out.push(Array.from(flat.slice(i + 1, i + 1 + size)));
        i += 1 + size;
    }
    return out;
}

/**
 * Encrypts `vaultSeed` (32 bytes) to the one-time keys in `bodies` so that exactly the listed
 * subsets can recover it. `subsets` must already be normalised. Returns the seal ciphertext.
 */
export function sealEncrypt(bodies: Hex[], subsets: number[][], vaultSeed: Hex): Hex {
    return hexlify(seal.sealEncrypt(getBytes(concat(bodies)), flattenSubsets(subsets), getBytes(vaultSeed)));
}

/** The access structure stored in a seal ciphertext. */
export function sealSubsets(ciphertext: Hex): number[][] {
    return unflattenSubsets(seal.sealAccessStructure(getBytes(ciphertext)));
}

/**
 * Recovers the vault seed from the keys released by one qualifying subset. `released[i]` is the
 * 130-byte key material released by processor `indices[i]`. `bodies` are all package bodies of the
 * seal, in seal order.
 */
export function recoverVaultSeed(ciphertext: Hex, bodies: Hex[], indices: number[], released: Hex[]): Hex {
    if (indices.length !== released.length) throw new Error("One released key per processor index is required");
    const order = indices.map((index, i) => ({ index, key: released[i] })).sort((a, b) => a.index - b.index);
    return hexlify(seal.recoverVaultSeed(getBytes(ciphertext), getBytes(concat(bodies)),
        Uint16Array.from(order.map((o) => o.index)), getBytes(concat(order.map((o) => o.key)))));
}
