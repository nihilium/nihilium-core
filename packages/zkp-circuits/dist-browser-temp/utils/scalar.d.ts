/**
 * BigInt / byte helpers that used to come from `ffjavascript`.
 *
 * ffjavascript is GPL-3.0 and this package is inlined into the published Apache-2.0 browser SDK, so
 * these few functions are reimplemented here instead. They are behaviour-identical to the versions
 * they replace (see the differential test in `test/scalar.test.ts`), which matters because
 * `formatPrivKeyForBabyJub` — and through it `deriveHEKeyScalar`, `genPubKey` and ElGamal
 * decryption — derive consensus-critical scalars.
 */
/** Little-endian bytes → BigInt. Equivalent to ffjavascript's `utils.leBuff2int`. */
export declare function leBuff2int(buff: Uint8Array | Buffer): bigint;
/**
 * Little-endian read of `len` bytes starting at `start`. Equivalent to ffjavascript's
 * `Scalar.fromRprLE`, which assembles the range as 32-bit words; reading it byte-wise gives the
 * same integer and additionally tolerates a length that is not a multiple of four.
 */
export declare function fromRprLE(buff: Uint8Array | Buffer, start?: number, len?: number): bigint;
/** Arithmetic right shift. Equivalent to ffjavascript's `Scalar.shr`. */
export declare function shr(value: bigint, bits: number | bigint): bigint;
/**
 * Recursively replace every BigInt with its decimal string, for JSON transport.
 * Equivalent to ffjavascript's `utils.stringifyBigInts`, including its quirk of turning a
 * `Uint8Array` into a BigInt rather than a string. The one difference: `null` is returned as-is
 * instead of throwing a TypeError, which no caller could have been relying on.
 */
export declare function stringifyBigInts(o: any): any;
/**
 * Inverse of {@link stringifyBigInts}: any all-digits or `0x`-hex string becomes a BigInt.
 * Equivalent to ffjavascript's `utils.unstringifyBigInts` — note that this converts *every*
 * numeric-looking string, not only ones that came out of `stringifyBigInts`.
 */
export declare function unstringifyBigInts(o: any): any;
