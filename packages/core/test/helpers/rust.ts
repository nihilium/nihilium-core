// Shared access to the Rust reference implementation (crypto-rs wasm), the golden vectors and the arkworks CLI
// tools, for core tests.
import * as fs from "fs";
import * as path from "path";

export const ROOT = path.resolve(__dirname, "../../../..");
export const BIN = path.join(ROOT, "target/release");
// eslint-disable-next-line @typescript-eslint/no-var-requires
export const rs = require(path.join(ROOT, "packages/crypto-rs/pkg-node/nihilium_crypto.cjs"));
export const suite = JSON.parse(rs.suite_info());
export const FIELD_MODULUS = BigInt(suite.fieldModulus);
export const SUBGROUP_ORDER = BigInt(suite.subgroupOrder);

export function vectors(name: string): any {
    return JSON.parse(fs.readFileSync(path.join(ROOT, "params/vectors", name), "utf8"));
}

export const toBytes32 = (v: bigint | string) => "0x" + BigInt(v).toString(16).padStart(64, "0");
