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
export function leBuff2int(buff: Uint8Array | Buffer): bigint {
  let result = 0n;
  for (let i = buff.length - 1; i >= 0; i--) {
    result = (result << 8n) | BigInt(buff[i]);
  }
  return result;
}

/**
 * Little-endian read of `len` bytes starting at `start`. Equivalent to ffjavascript's
 * `Scalar.fromRprLE`, which assembles the range as 32-bit words; reading it byte-wise gives the
 * same integer and additionally tolerates a length that is not a multiple of four.
 */
export function fromRprLE(buff: Uint8Array | Buffer, start = 0, len = buff.byteLength - start): bigint {
  let result = 0n;
  for (let i = start + len - 1; i >= start; i--) {
    result = (result << 8n) | BigInt(buff[i]);
  }
  return result;
}

/** Arithmetic right shift. Equivalent to ffjavascript's `Scalar.shr`. */
export function shr(value: bigint, bits: number | bigint): bigint {
  return BigInt(value) >> BigInt(bits);
}

/**
 * Recursively replace every BigInt with its decimal string, for JSON transport.
 * Equivalent to ffjavascript's `utils.stringifyBigInts`, including its quirk of turning a
 * `Uint8Array` into a BigInt rather than a string. The one difference: `null` is returned as-is
 * instead of throwing a TypeError, which no caller could have been relying on.
 */
export function stringifyBigInts(o: any): any {
  if (typeof o === "bigint") return o.toString(10);
  if (o instanceof Uint8Array) return fromRprLE(o, 0);
  if (Array.isArray(o)) return o.map(stringifyBigInts);
  if (o && typeof o === "object") {
    const res: Record<string, any> = {};
    for (const k of Object.keys(o)) res[k] = stringifyBigInts(o[k]);
    return res;
  }
  return o;
}

/**
 * Inverse of {@link stringifyBigInts}: any all-digits or `0x`-hex string becomes a BigInt.
 * Equivalent to ffjavascript's `utils.unstringifyBigInts` — note that this converts *every*
 * numeric-looking string, not only ones that came out of `stringifyBigInts`.
 */
export function unstringifyBigInts(o: any): any {
  if (typeof o === "string" && /^[0-9]+$/.test(o)) return BigInt(o);
  if (typeof o === "string" && /^0x[0-9a-fA-F]+$/.test(o)) return BigInt(o);
  if (Array.isArray(o)) return o.map(unstringifyBigInts);
  if (o && typeof o === "object") {
    const res: Record<string, any> = {};
    for (const k of Object.keys(o)) res[k] = unstringifyBigInts(o[k]);
    return res;
  }
  return o;
}
