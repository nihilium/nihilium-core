import { JsonRpcProvider } from "ethers";

/**
 * The provider every client here talks through.
 *
 * ethers answers a request it has just made from a short-lived cache (250 ms by default). A client
 * that sends two transactions in a row asks for the account's pending nonce twice; when the first
 * transaction is mined within that window (fast chains, local chains) the second gets the cached,
 * now stale nonce and is rejected with "nonce too low". The cache is switched off: these clients
 * make few requests, and a stale read costs far more than a repeated one.
 */
export function rpcProvider(rpcEndpoint: string): JsonRpcProvider {
  return new JsonRpcProvider(rpcEndpoint, undefined, { cacheTimeout: -1 });
}
