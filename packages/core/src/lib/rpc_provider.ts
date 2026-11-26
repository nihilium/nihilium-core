import { FetchRequest, JsonRpcProvider, Network } from "ethers";
import type { JsonRpcApiProviderOptions, JsonRpcPayload, JsonRpcResult, Networkish } from "ethers";

/**
 * Multi-endpoint JSON-RPC provider: the first configured endpoint carries all traffic and the rest are
 * rotating fallbacks.
 *
 * Only `_send` is overridden, which in ethers 6.14 is the single place `JsonRpcProvider` performs its HTTP
 * POST. Everything above it (`_perform`, batching, polling, `estimateGas`, `getLogs`, contract and signer
 * use) is inherited, so callers keep a plain `JsonRpcProvider`.
 *
 * The per-attempt timeout is the part that keeps the protocol moving: ethers' own `FetchRequest` timeout
 * defaults to 300s, so one hanging endpoint stalls a call for five minutes — long enough for the datastream
 * publish loop to hold `insertInFlight` and halt publication.
 *
 * Two limits worth naming:
 * - A `queryFilter` chunk walk spans many requests, so a failover mid-scan can mix two endpoints' heads.
 *   The dual-tree path scans explicit block ranges and re-reads on mismatch, which bounds the damage.
 * - `eth_newFilter` subscriptions are per connection and cannot follow a failover. Nothing here uses them;
 *   the wrapper polls receipts instead.
 */

const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_COOLDOWN_MS = 30_000;
const MAX_COOLDOWN_MS = 5 * 60_000;
/**
 * FetchRequest retries a throttled (HTTP 429) request itself, up to 12 attempts, and only then rejects —
 * which would spend the whole per-attempt deadline on an endpoint that just said "slow down". Two attempts
 * keeps a genuine blip recoverable while a real rate limit fails over promptly.
 */
const DEFAULT_MAX_ATTEMPTS = 2;

const BROADCAST_METHOD = "eth_sendRawTransaction";

/**
 * A null answer from one of these is a valid reply that proves nothing: after a transaction has been
 * broadcast to several endpoints it can be known and already mined on another one.
 */
const NULL_IS_AMBIGUOUS_METHODS = new Set(["eth_getTransactionReceipt", "eth_getTransactionByHash"]);

/**
 * JSON-RPC errors that mean "this endpoint cannot answer" rather than "your call or transaction was
 * rejected". Public endpoints report these as ordinary JSON-RPC errors as often as they answer HTTP 5xx:
 * an internal error, a rate limit, or a node that cannot serve the requested state has to move traffic off
 * the endpoint, while a revert, a bad nonce or a fee rejection is a real answer and stays where it came
 * from — replaying those elsewhere only hides the reason.
 */
const ENDPOINT_FAULT_CODES = new Set([-32603, -32005]);
const ENDPOINT_FAULT_MESSAGE =
    /rate limit|too many requests|limit exceeded|over[- ]?capacity|per ?second|requests? per|429|header not found|unknown block|missing trie node|missing (state|account|receipt)|no state (for|at)|not synced|still syncing|syncing|archive node|historical state|state root/i;

export type RpcEndpointHealth = {
    /** Host only: keys live in the URL path or query of most providers, and health is served unauthenticated. */
    host: string;
    /** False while the endpoint is cooling down after a failure, or serves the wrong chain. */
    healthy: boolean;
    /** True once the endpoint has answered `eth_chainId` with something other than the configured chain. */
    wrongChain: boolean;
    consecutiveFailures: number;
    /** Epoch ms until which the endpoint is skipped; 0 when it is not cooling down. */
    cooldownUntil: number;
    served: number;
    failed: number;
    /** Last failure, with any configured endpoint URL reduced to its host. */
    lastError: string;
};

export type RpcProviderOptions = JsonRpcApiProviderOptions & {
    /** Hard deadline for one attempt against one endpoint. Default 15000. */
    timeoutMs?: number;
    /** Base cooldown applied to an endpoint after a failure, doubled per consecutive failure. Default 30000. */
    cooldownMs?: number;
    /** Ceiling for that doubling. Default 300000. */
    maxCooldownMs?: number;
    /** Attempts FetchRequest itself makes against one endpoint before it is treated as failed. Default 2. */
    maxAttempts?: number;
    /** Chain every endpoint must serve. Without it, endpoints are not verified. */
    expectedChainId?: number;
    log?: (message: string) => void;
};

type Endpoint = {
    url: string;
    host: string;
    consecutiveFailures: number;
    cooldownUntil: number;
    lastError: string;
    served: number;
    failed: number;
    chainIdChecked: boolean;
    wrongChain: boolean;
};

/**
 * Result of one endpoint attempt: a response, a transport/unusable error, or a response that is itself an
 * endpoint-side fault (internal error, rate limit, state it cannot serve) and so is not an answer.
 */
type Attempt = {
    endpoint: Endpoint;
    response?: Array<JsonRpcResult>;
    error?: unknown;
    fault?: boolean;
};

function readEnvInt(name: string): number | undefined {
    if (typeof process === "undefined" || !process.env) return undefined;
    const raw = process.env[name];
    if (!raw) return undefined;
    const value = parseInt(raw, 10);
    return Number.isFinite(value) && value > 0 ? value : undefined;
}

/**
 * Parses a configured RPC endpoint list. The first entry is the primary and gets all traffic; the others
 * are used in order when one errors out.
 *
 * Comma separated, as configured in `RPC_URL`; semicolons and whitespace are tolerated too so a value can
 * be written across lines in a compose file. Entries are trimmed, deduped and must be http(s) URLs.
 */
export function parseRpcEndpoints(raw: string | undefined | null): string[] {
    const urls: string[] = [];
    for (const part of (raw ?? "").split(/[,;\s]+/)) {
        const url = part.trim();
        if (!url) continue;
        if (!/^https?:\/\/\S+$/i.test(url)) {
            throw new Error(
                `Invalid RPC endpoint "${url}". RPC_URL must be an http(s) URL, ` +
                `or a comma-separated list with the primary endpoint first.`
            );
        }
        if (!urls.includes(url)) urls.push(url);
    }
    return urls;
}

/** Host of an endpoint URL, for reporting without exposing the key most providers put in it. */
function endpointHost(url: string): string {
    const withoutScheme = url.replace(/^https?:\/\//i, "");
    const slash = withoutScheme.search(/[/?#]/);
    return (slash === -1 ? withoutScheme : withoutScheme.slice(0, slash)) || url;
}

function errorMessage(error: any): string {
    return String(error?.shortMessage ?? error?.message ?? error).slice(0, 200);
}

function isNullResult(response: Array<JsonRpcResult>): boolean {
    return response.length === 1
        && "result" in response[0]
        && (response[0] as { result?: unknown }).result == null;
}

/** The JSON-RPC error of a single-entry response, or undefined when the response is not an error. */
function jsonRpcError(response: Array<JsonRpcResult>): { code?: number; message?: string } | undefined {
    if (response.length !== 1) return undefined;
    const entry = response[0] as { error?: { code?: number; message?: string } };
    return "error" in entry ? (entry.error ?? {}) : undefined;
}

/** Whether a JSON-RPC error response describes a broken endpoint rather than a rejected request. */
function isEndpointFault(response: Array<JsonRpcResult>): boolean {
    const error = jsonRpcError(response);
    if (!error) return false;
    if (error.code !== undefined && ENDPOINT_FAULT_CODES.has(error.code)) return true;
    return ENDPOINT_FAULT_MESSAGE.test(error.message ?? "");
}

export class FailoverJsonRpcProvider extends JsonRpcProvider {
    #endpoints: Endpoint[];
    #timeoutMs: number;
    #cooldownMs: number;
    #maxCooldownMs: number;
    #maxAttempts: number;
    #expectedChainId: bigint | undefined;
    #log: (message: string) => void;
    #requestId = 1;

    constructor(urls: string[], network?: Networkish, options: RpcProviderOptions = {}) {
        const unique = [...new Set((urls ?? []).filter(Boolean))];
        if (unique.length === 0) {
            throw new Error(
                "No RPC endpoint configured. Set RPC_URL to a URL, or to a comma-separated list " +
                "with the primary endpoint first."
            );
        }
        // Batching is off by default: a merged payload can only go to one endpoint as a whole, which hides
        // the individual requests that failover and broadcast need to see. See #sendBatch for the rest.
        super(unique[0], network, { batchMaxCount: 1, ...options });
        this.#endpoints = unique.map(url => ({
            url,
            host: endpointHost(url),
            consecutiveFailures: 0,
            cooldownUntil: 0,
            lastError: "",
            served: 0,
            failed: 0,
            chainIdChecked: false,
            wrongChain: false,
        }));
        this.#timeoutMs = options.timeoutMs ?? readEnvInt("RPC_TIMEOUT_MS") ?? DEFAULT_TIMEOUT_MS;
        this.#cooldownMs = options.cooldownMs ?? readEnvInt("RPC_COOLDOWN_MS") ?? DEFAULT_COOLDOWN_MS;
        this.#maxCooldownMs = options.maxCooldownMs ?? MAX_COOLDOWN_MS;
        this.#maxAttempts = options.maxAttempts ?? DEFAULT_MAX_ATTEMPTS;
        this.#expectedChainId = options.expectedChainId !== undefined ? BigInt(options.expectedChainId) : undefined;
        this.#log = options.log ?? ((message: string) => console.warn(message));
    }

    get endpointUrls(): string[] {
        return this.#endpoints.map(e => e.url);
    }

    /** Endpoint state with every URL reduced to its host, so it is safe to serve unauthenticated. */
    getEndpointHealth(): RpcEndpointHealth[] {
        const scrub = (text: string) => this.#endpoints.reduce((acc, e) => acc.split(e.url).join(e.host), text);
        return this.#endpoints.map(e => ({
            host: e.host,
            healthy: e.cooldownUntil <= Date.now() && !e.wrongChain,
            wrongChain: e.wrongChain,
            consecutiveFailures: e.consecutiveFailures,
            cooldownUntil: e.cooldownUntil,
            served: e.served,
            failed: e.failed,
            lastError: scrub(e.lastError),
        }));
    }

    /**
     * Checks `eth_chainId` on every endpoint. A fallback on another network is worse than no fallback, and
     * the static network this provider pins means ethers never asks: without this a failover would read and
     * write a different chain. Records mismatches as endpoint state; never throws.
     */
    async verifyEndpoints(): Promise<RpcEndpointHealth[]> {
        await Promise.all(this.#endpoints.map(endpoint => this.#checkChainId(endpoint)));
        return this.getEndpointHealth();
    }

    async _send(payload: JsonRpcPayload | Array<JsonRpcPayload>): Promise<Array<JsonRpcResult>> {
        if (Array.isArray(payload)) return await this.#sendBatch(payload);
        if (payload.method === BROADCAST_METHOD) return await this.#broadcast([payload]);
        if (NULL_IS_AMBIGUOUS_METHODS.has(payload.method)) return await this.#confirmNull(payload);
        return await this.#sendOrdered(payload);
    }

    /**
     * A batch has to be answered from one endpoint's view of the chain, but the transactions inside it do
     * not: those are split out and broadcast, then every answer is merged back by id.
     */
    async #sendBatch(payloads: Array<JsonRpcPayload>): Promise<Array<JsonRpcResult>> {
        const broadcasts = payloads.filter(p => p.method === BROADCAST_METHOD);
        if (broadcasts.length === 0) return await this.#sendOrdered(payloads);
        const others = payloads.filter(p => p.method !== BROADCAST_METHOD);
        const results: Array<JsonRpcResult> = [];
        if (others.length > 0) {
            results.push(...await this.#sendOrdered(others.length === 1 ? others[0] : others));
        }
        results.push(...await this.#broadcast(broadcasts));
        return results;
    }

    /** Endpoints that may be used right now, in configured order. */
    #available(): Endpoint[] {
        const now = Date.now();
        return this.#endpoints.filter(e => !e.wrongChain && e.cooldownUntil <= now);
    }

    /**
     * When every endpoint is cooling down a request still has to go somewhere, but only as far as the one
     * that recovers soonest: dialling all of them would make each request pay every outstanding timeout and
     * extend every cooldown, so the documented back-off would never actually space anything out.
     */
    #lastResort(): Endpoint[] {
        const usable = this.#endpoints.filter(e => !e.wrongChain);
        if (usable.length === 0) return [];
        return [usable.reduce((a, b) => (a.cooldownUntil <= b.cooldownUntil ? a : b))];
    }

    async #post(endpoint: Endpoint, payload: JsonRpcPayload | Array<JsonRpcPayload>): Promise<Array<JsonRpcResult>> {
        const request = new FetchRequest(endpoint.url);
        request.body = JSON.stringify(payload);
        request.setHeader("content-type", "application/json");
        request.timeout = this.#timeoutMs;
        request.setThrottleParams({ maxAttempts: this.#maxAttempts });
        const response = await request.send();
        response.assertOk();
        const body = response.bodyJson;
        if (body == null) {
            // A proxy answering 200 with an HTML error page is an endpoint fault, not an answer.
            throw new Error(`${endpoint.host} returned no JSON body ` +
                `(content-type ${response.headers["content-type"] ?? "unknown"})`);
        }
        return Array.isArray(body) ? body : [body];
    }

    #markSuccess(endpoint: Endpoint): void {
        endpoint.served++;
        if (endpoint.consecutiveFailures > 0) {
            this.#log(`RPC endpoint recovered: ${endpoint.host}`);
        }
        endpoint.consecutiveFailures = 0;
        endpoint.cooldownUntil = 0;
        endpoint.lastError = "";
    }

    #markFailure(endpoint: Endpoint, error: unknown): void {
        endpoint.failed++;
        endpoint.consecutiveFailures++;
        endpoint.lastError = errorMessage(error);
        endpoint.cooldownUntil = Date.now() + Math.min(
            this.#cooldownMs * 2 ** (endpoint.consecutiveFailures - 1), this.#maxCooldownMs);
    }

    /**
     * Confirms the endpoint serves the configured chain before it is used. A transport failure is recorded
     * like any other, so a dead endpoint cools down, but it says nothing about the chain: the endpoint stays
     * unchecked and is probed again later.
     */
    async #checkChainId(endpoint: Endpoint): Promise<boolean> {
        if (this.#expectedChainId === undefined) return true;
        if (endpoint.wrongChain) return false;
        if (endpoint.chainIdChecked) return true;
        let response: Array<JsonRpcResult>;
        try {
            response = await this.#post(endpoint, {
                jsonrpc: "2.0", id: this.#requestId++, method: "eth_chainId", params: []
            });
        } catch (error) {
            this.#markFailure(endpoint, error);
            this.#log(`RPC endpoint ${endpoint.host} failed its chain id check (${errorMessage(error)})`);
            return false;
        }
        const error = jsonRpcError(response);
        if (error) {
            this.#markFailure(endpoint, new Error(`${endpoint.host}: ${error.message ?? "chain id error"}`));
            return false;
        }
        let chainId: bigint | undefined;
        try {
            chainId = BigInt(String((response[0] as { result?: unknown }).result));
        } catch {
            chainId = undefined;
        }
        if (chainId === undefined) {
            this.#markFailure(endpoint, new Error(`${endpoint.host} returned no chain id`));
            return false;
        }
        endpoint.chainIdChecked = true;
        if (chainId !== this.#expectedChainId) {
            endpoint.wrongChain = true;
            endpoint.lastError = `serves chain ${chainId}, expected ${this.#expectedChainId}`;
            this.#log(`RPC endpoint ${endpoint.host} is on chain ${chainId}, not ${this.#expectedChainId}; ` +
                "it will not be used");
            return false;
        }
        this.#markSuccess(endpoint);
        return true;
    }

    /**
     * One endpoint attempt, preceded by the chain id check it still needs. An endpoint-side error that
     * arrived as a JSON-RPC error is reported as `fault` with the endpoint cooled down, so callers never
     * mistake it for an answer about the caller's own request.
     */
    async #attempt(endpoint: Endpoint, payload: JsonRpcPayload | Array<JsonRpcPayload>): Promise<Attempt> {
        if (!await this.#checkChainId(endpoint)) {
            return {
                endpoint,
                error: endpoint.wrongChain
                    ? new Error(`${endpoint.host} serves the wrong chain`)
                    : new Error(`${endpoint.host} is unavailable`),
            };
        }
        let response: Array<JsonRpcResult>;
        try {
            response = await this.#post(endpoint, payload);
        } catch (error) {
            this.#markFailure(endpoint, error);
            return { endpoint, error };
        }
        if (isEndpointFault(response)) {
            const error = jsonRpcError(response)!;
            this.#markFailure(endpoint, new Error(`${error.code}: ${error.message ?? "endpoint error"}`));
            return { endpoint, response, fault: true };
        }
        this.#markSuccess(endpoint);
        return { endpoint, response };
    }

    /**
     * Tries each usable endpoint once, in order. A request rejection (revert, bad nonce, fee) is an answer
     * and is returned untouched; transport faults and endpoint-side errors move to the next one.
     */
    async #sendOrdered(payload: JsonRpcPayload | Array<JsonRpcPayload>): Promise<Array<JsonRpcResult>> {
        const available = this.#available();
        const targets = available.length > 0 ? available : this.#lastResort();
        if (targets.length === 0) {
            throw new Error(
                `No usable RPC endpoint (configured: ${this.#endpoints.map(e => e.host).join(", ")})`);
        }
        let firstError: unknown;
        for (const endpoint of targets) {
            const attempt = await this.#attempt(endpoint, payload);
            if (attempt.response && !attempt.fault) return attempt.response;
            const reason = attempt.fault
                ? `reported an endpoint error (${errorMessage(jsonRpcError(attempt.response!)?.message)})`
                : errorMessage(attempt.error);
            if (firstError === undefined) {
                firstError = attempt.fault ? new Error(`${endpoint.host}: ${reason}`) : attempt.error;
            }
            this.#log(`RPC endpoint ${endpoint.host} ${reason}; falling over to the next of ${targets.length}`);
        }
        throw firstError ?? new Error(
            `No RPC endpoint could serve the request (configured: ${this.#endpoints.map(e => e.host).join(", ")})`);
    }

    /**
     * A null transaction or receipt is confirmed against every endpoint that is usable right now, in
     * parallel, and only reported as null once they all agree.
     *
     * Endpoints still cooling down are left out deliberately: they are known-bad, and asking them would put
     * a full timeout in front of every "not mined yet" poll the insert loop runs while its transaction is
     * pending — which is exactly the stall that holds `insertInFlight`. A non-null answer returns without
     * waiting for the rest for the same reason; the background attempts still record endpoint state.
     */
    async #confirmNull(payload: JsonRpcPayload): Promise<Array<JsonRpcResult>> {
        const candidates = this.#available();
        if (candidates.length <= 1) return await this.#sendOrdered(payload);

        return new Promise((resolve, reject) => {
            let pending = candidates.length;
            let nullAnswer: Array<JsonRpcResult> | undefined;
            let failure: unknown;
            candidates.forEach((endpoint) => {
                this.#attempt(endpoint, payload).then((attempt) => {
                    const response = attempt.response;
                    if (response && !attempt.fault) {
                        if (!isNullResult(response)) {
                            resolve(response);
                            return;
                        }
                        nullAnswer ??= response;
                    } else if (failure === undefined) {
                        failure = attempt.error
                            ?? new Error(`${endpoint.host}: ` +
                                `${errorMessage(jsonRpcError(attempt.response!)?.message)}`);
                    }
                    if (--pending > 0) return;
                    if (nullAnswer) resolve(nullAnswer);
                    else reject(failure ?? new Error(
                        "No RPC endpoint could serve the request " +
                        `(configured: ${this.#endpoints.map(e => e.host).join(", ")})`));
                });
            });
        });
    }

    /**
     * Sends signed transactions to every usable endpoint at once and returns the first acceptance.
     *
     * Sequential failover is not enough here: an endpoint can accept a transaction and still never
     * propagate it, and the wrapper's fee-bump loop would then keep re-sending it to that same endpoint.
     * When nobody accepted, the rejection handed back is the primary's rather than whichever arrived first,
     * because the caller branches on the reason (underpriced versus nonce expired) and a backup's unrelated
     * "nonce too low" would send it down the wrong path.
     */
    #broadcast(payloads: Array<JsonRpcPayload>): Promise<Array<JsonRpcResult>> {
        const targets = this.#endpoints.filter(e => !e.wrongChain);
        if (targets.length === 0) {
            return Promise.reject(new Error(
                "No usable RPC endpoint to broadcast through " +
                `(configured: ${this.#endpoints.map(e => e.host).join(", ")})`));
        }
        return new Promise((resolve, reject) => {
            let remaining = targets.length;
            let rejection: { index: number; response: Array<JsonRpcResult> } | undefined;
            let firstFault: unknown;
            const finish = () => {
                if (--remaining > 0) return;
                if (rejection) {
                    resolve(rejection.response);
                    return;
                }
                reject(firstFault ?? new Error(
                    "Broadcast failed on every RPC endpoint " +
                    `(configured: ${this.#endpoints.map(e => e.host).join(", ")})`));
            };
            targets.forEach((endpoint, index) => {
                this.#attempt(endpoint, payloads.length === 1 ? payloads[0] : payloads).then((attempt) => {
                    if (attempt.error !== undefined || attempt.fault) {
                        if (firstFault === undefined) {
                            firstFault = attempt.error ?? new Error(
                                `${endpoint.host}: ${errorMessage(jsonRpcError(attempt.response!)?.message)}`);
                        }
                        this.#log(`RPC endpoint ${endpoint.host} could not accept the broadcast ` +
                            `(${errorMessage(attempt.error ?? attempt.response)})`);
                        finish();
                        return;
                    }
                    const response = attempt.response!;
                    if (!jsonRpcError(response)) {
                        resolve(response);
                        return;
                    }
                    // A rejection of the transaction itself. Keep the highest-priority one, not the fastest.
                    if (!rejection || index < rejection.index) rejection = { index, response };
                    finish();
                });
            });
        });
    }
}

/**
 * Builds the provider for a configured `RPC_URL` value: one endpoint behaves as a plain
 * `JsonRpcProvider`, several give a primary with rotating fallbacks.
 *
 * The network is static because the chain id is configured, so it is never taken from an `eth_chainId`
 * round-trip that could land on a different endpoint than the one serving the request. That is also why
 * `expectedChainId` is passed: with a static network ethers never checks, so the provider verifies each
 * endpoint itself (see `verifyEndpoints`).
 */
export function createRpcProvider(
    rpcUrls: string | string[],
    chainId: number,
    options: RpcProviderOptions = {}
): FailoverJsonRpcProvider {
    const urls = Array.isArray(rpcUrls) ? rpcUrls : parseRpcEndpoints(rpcUrls);
    if (urls.length === 0) {
        throw new Error(
            "No RPC endpoint configured. Set RPC_URL to a URL, or to a comma-separated list " +
            "with the primary endpoint first."
        );
    }
    const network = new Network("custom", chainId);
    return new FailoverJsonRpcProvider(urls, network, {
        staticNetwork: network,
        expectedChainId: chainId,
        ...options,
    });
}
