import chai from "chai";
import { expect } from "chai";
import chaiAsPromised from "chai-as-promised";
chai.use(chaiAsPromised);

import http from "http";
import type { AddressInfo } from "net";
import { Network, Transaction, Wallet } from "ethers";

import {
    createRpcProvider, parseRpcEndpoints, FailoverJsonRpcProvider,
} from "../src/lib/rpc_provider";

const CHAIN_ID = 421614;
const PRIMARY_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

/**
 * What a stub endpoint answers the next time it is called (other than its chain id, which it always
 * answers from `chainId`). The transport-level failures — httpError, html, hang, rateLimit, connection
 * refused — are what a fallback exists for. An rpcError is a node answering normally with a rejection: a
 * revert or fee rejection must stay on the endpoint that gave it, while an internal error or rate limit is
 * the endpoint's own problem and has to move traffic off it.
 */
type Reply =
    | { kind: "result"; result: unknown }
    | { kind: "rpcError"; code: number; message: string }
    | { kind: "httpError"; status: number }
    | { kind: "html" }
    | { kind: "hang" };

const result = (value: unknown): Reply => ({ kind: "result", result: value });
const rpcError = (message: string, code = 3): Reply => ({ kind: "rpcError", code, message });
const always = (reply: Reply) => () => reply;
const quantity = (value: number): string => `0x${value.toString(16)}`;

class RpcStub {
    /** JSON-RPC methods received, in order, including the chain id probe. */
    readonly calls: string[] = [];
    /** Chain id this endpoint reports; set it wrong to stand in for a misconfigured fallback. */
    chainId = CHAIN_ID;
    private server: http.Server;
    private replyFor: (method: string, callIndex: number) => Reply = (method) =>
        (method === "eth_getTransactionByHash" || method === "eth_getTransactionReceipt")
            ? result(null) : result("0x10");

    private constructor(server: http.Server) { this.server = server; }

    static async start(): Promise<RpcStub> {
        const server = http.createServer();
        await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
        const stub = new RpcStub(server);
        server.on("request", (req, res) => {
            let raw = "";
            req.on("data", chunk => { raw += chunk; });
            req.on("end", () => {
                const payload = JSON.parse(raw);
                const list = Array.isArray(payload) ? payload : [payload];
                const responses = list.map(entry => {
                    const method = entry.method;
                    const id = entry.id ?? 1;
                    stub.calls.push(method);
                    if (method === "eth_chainId") {
                        return { jsonrpc: "2.0", id, result: quantity(stub.chainId) };
                    }
                    const reply = stub.replyFor(method, stub.calls.length);
                    if (reply.kind === "hang") {
                        // Never answered within the test: the client's own deadline has to save it.
                        const timer = setTimeout(() => {
                            res.writeHead(200, { "content-type": "application/json" });
                            res.end(JSON.stringify({ jsonrpc: "2.0", id, result: "0x10" }));
                        }, 60_000);
                        res.on("close", () => clearTimeout(timer));
                        return undefined;
                    }
                    if (reply.kind === "httpError") {
                        res.writeHead(reply.status, { "content-type": "text/plain" });
                        res.end("upstream unavailable");
                        return undefined;
                    }
                    if (reply.kind === "html") {
                        res.writeHead(200, { "content-type": "text/html" });
                        res.end("<html><body>502 Bad Gateway</body></html>");
                        return undefined;
                    }
                    return reply.kind === "rpcError"
                        ? { jsonrpc: "2.0", id, error: { code: reply.code, message: reply.message } }
                        : { jsonrpc: "2.0", id, result: reply.result };
                }).filter(entry => entry !== undefined);
                // A batch that contains a hanging entry cannot be answered at all; a single hanging
                // request gets no response, which is what a wedged provider looks like.
                if (responses.length === 0 && list.length === 1) return;
                res.writeHead(200, { "content-type": "application/json" });
                res.end(JSON.stringify(list.length === 1 ? responses[0] : responses));
            });
        });
        return stub;
    }

    get url(): string {
        return `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
    }

    /** Same endpoint behind a path, which is where hosted providers put the API key. */
    urlWith(path: string): string {
        return `${this.url}/${path}`;
    }

    /** Calls excluding the chain id probe, so assertions are about the traffic under test. */
    get dataCalls(): string[] {
        return this.calls.filter(method => method !== "eth_chainId");
    }

    setReply(replyFor: (method: string, callIndex: number) => Reply): void {
        this.replyFor = replyFor;
    }

    async close(): Promise<void> {
        this.server.closeAllConnections();
        await new Promise<void>(resolve => this.server.close(() => resolve()));
    }
}

/** A signed transfer the stubs never execute; only its broadcast path is under test. */
async function signedTransaction(provider: FailoverJsonRpcProvider): Promise<string> {
    const wallet = new Wallet(PRIMARY_KEY, provider);
    return await wallet.signTransaction({
        type: 2, chainId: CHAIN_ID, nonce: 0, to: "0x1111111111111111111111111111111111111111",
        value: 1n, gasLimit: 21000n, maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 100_000_000n,
    });
}

describe("parseRpcEndpoints", () => {
    it("keeps a single endpoint", () => {
        expect(parseRpcEndpoints("https://rpc.example.com/ext/bc/C/rpc"))
            .to.deep.equal(["https://rpc.example.com/ext/bc/C/rpc"]);
    });

    it("keeps the configured order, which is the fallback order", () => {
        expect(parseRpcEndpoints("https://a.example/1,https://b.example/2,https://c.example/3")).to.deep.equal([
            "https://a.example/1", "https://b.example/2", "https://c.example/3",
        ]);
    });

    it("tolerates spaces, newlines, empty entries and duplicates", () => {
        expect(parseRpcEndpoints(" https://a.example ,\n https://b.example ,, https://a.example ;")).to.deep.equal([
            "https://a.example", "https://b.example",
        ]);
    });

    it("is empty rather than failing when nothing is configured", () => {
        expect(parseRpcEndpoints(undefined)).to.deep.equal([]);
        expect(parseRpcEndpoints("   ")).to.deep.equal([]);
    });

    it("rejects anything that is not an http(s) URL", () => {
        expect(() => parseRpcEndpoints("https://a.example,not-a-url")).to.throw(/Invalid RPC endpoint "not-a-url"/);
        expect(() => parseRpcEndpoints("ws://a.example")).to.throw(/Invalid RPC endpoint/);
        expect(() => parseRpcEndpoints("file:///tmp/geth.ipc")).to.throw(/Invalid RPC endpoint/);
    });
});

describe("FailoverJsonRpcProvider", () => {
    let stubs: RpcStub[] = [];
    let providers: FailoverJsonRpcProvider[] = [];

    /** Short deadlines so a test that exercises the timeout still finishes in milliseconds. */
    const startProvider = (urls: string[]): FailoverJsonRpcProvider => {
        const provider = createRpcProvider(urls, CHAIN_ID, { timeoutMs: 250, cooldownMs: 100, log: () => {} });
        providers.push(provider);
        return provider;
    };

    const startStub = async (): Promise<RpcStub> => {
        const stub = await RpcStub.start();
        stubs.push(stub);
        return stub;
    };

    afterEach(async () => {
        for (const provider of providers) provider.destroy();
        providers = [];
        for (const stub of stubs) await stub.close();
        stubs = [];
    });

    it("sends everything to the primary while it is healthy", async () => {
        const primary = await startStub();
        const backup = await startStub();
        const provider = startProvider([primary.url, backup.url]);

        expect(await provider.send("eth_blockNumber", [])).to.equal("0x10");
        expect(await provider.send("eth_blockNumber", [])).to.equal("0x10");

        expect(primary.dataCalls).to.deep.equal(["eth_blockNumber", "eth_blockNumber"]);
        expect(backup.dataCalls).to.deep.equal([]);
    });

    it("works with a single endpoint", async () => {
        const only = await startStub();
        const provider = startProvider([only.url]);
        expect(await provider.send("eth_blockNumber", [])).to.equal("0x10");
    });

    it("refuses to start without an endpoint", () => {
        expect(() => createRpcProvider([], CHAIN_ID)).to.throw(/No RPC endpoint configured/);
    });

    it("falls over when the primary answers with a server error", async () => {
        const primary = await startStub();
        const backup = await startStub();
        primary.setReply(always({ kind: "httpError", status: 500 }));
        const provider = startProvider([primary.url, backup.url]);

        expect(await provider.send("eth_blockNumber", [])).to.equal("0x10");

        expect(backup.dataCalls).to.include("eth_blockNumber");
        const [health] = provider.getEndpointHealth();
        expect(health.healthy).to.equal(false);
        expect(health.consecutiveFailures).to.equal(1);
    });

    it("falls over when the primary is unreachable", async () => {
        const dead = await startStub();
        const deadUrl = dead.url;
        await dead.close();
        const backup = await startStub();
        const provider = startProvider([deadUrl, backup.url]);

        expect(await provider.send("eth_blockNumber", [])).to.equal("0x10");
        expect(backup.dataCalls).to.include("eth_blockNumber");
    });

    it("treats a 200 with an HTML error page as an endpoint fault", async () => {
        const primary = await startStub();
        const backup = await startStub();
        primary.setReply(always({ kind: "html" }));
        const provider = startProvider([primary.url, backup.url]);

        expect(await provider.send("eth_blockNumber", [])).to.equal("0x10");
        expect(backup.dataCalls).to.include("eth_blockNumber");
        expect(provider.getEndpointHealth()[0].healthy).to.equal(false);
    });

    it("does not wait for a hanging endpoint", async () => {
        const primary = await startStub();
        const backup = await startStub();
        primary.setReply(always({ kind: "hang" }));
        const provider = startProvider([primary.url, backup.url]);

        const startedAt = Date.now();
        expect(await provider.send("eth_blockNumber", [])).to.equal("0x10");

        // ethers' own request timeout is 300s; the configured 250ms deadline is what keeps the publish
        // loop alive when a provider accepts the connection and then says nothing.
        expect(Date.now() - startedAt).to.be.lessThan(2_000);
        expect(backup.dataCalls).to.include("eth_blockNumber");
    });

    it("fails over on an internal error that arrives as a JSON-RPC error", async () => {
        const primary = await startStub();
        const backup = await startStub();
        primary.setReply(always(rpcError("header not found", -32000)));
        const provider = startProvider([primary.url, backup.url]);

        expect(await provider.send("eth_getBalance", ["0x1111111111111111111111111111111111111111"])).to.equal("0x10");
        expect(backup.dataCalls).to.include("eth_getBalance");
        expect(provider.getEndpointHealth()[0].healthy).to.equal(false);
    });

    it("fails over on a rate-limit error object", async () => {
        const primary = await startStub();
        const backup = await startStub();
        primary.setReply(always(rpcError("Your app has exceeded its rate limits.", -32005)));
        const provider = startProvider([primary.url, backup.url]);

        expect(await provider.send("eth_blockNumber", [])).to.equal("0x10");
        expect(backup.dataCalls).to.include("eth_blockNumber");
        expect(provider.getEndpointHealth()[0].healthy).to.equal(false);
    });

    it("does not sit out the deadline on an HTTP 429", async () => {
        const primary = await startStub();
        const backup = await startStub();
        primary.setReply(always({ kind: "httpError", status: 429 }));
        const provider = startProvider([primary.url, backup.url]);

        const startedAt = Date.now();
        expect(await provider.send("eth_blockNumber", [])).to.equal("0x10");
        // FetchRequest would retry a throttle 12 times if left alone; the deadline is not spent here.
        expect(Date.now() - startedAt).to.be.lessThan(2_000);
    });

    it("keeps a request rejection on the primary instead of failing over", async () => {
        const primary = await startStub();
        const backup = await startStub();
        primary.setReply(always(rpcError("execution reverted", 3)));
        const provider = startProvider([primary.url, backup.url]);

        // A revert is an answer about the transaction, not a broken endpoint: replaying it elsewhere
        // would only hide the reason the call failed.
        const error = await provider
            .send("eth_call", [{ to: "0x0000000000000000000000000000000000000000" }, "latest"])
            .catch((caught: any) => caught);
        expect(error?.code).to.equal("CALL_EXCEPTION");
        expect(backup.dataCalls).to.deep.equal([]);
        expect(provider.getEndpointHealth()[0].healthy).to.equal(true);
    });

    it("cools a failing endpoint down, then hands traffic back to the primary", async () => {
        const primary = await startStub();
        const backup = await startStub();
        primary.setReply(always({ kind: "httpError", status: 500 }));
        const provider = startProvider([primary.url, backup.url]);

        await provider.send("eth_blockNumber", []);
        const callsWhileCooling = primary.calls.length;

        await provider.send("eth_blockNumber", []);
        expect(primary.calls.length).to.equal(callsWhileCooling);

        primary.setReply(always(result("0x2a")));
        await new Promise(resolve => setTimeout(resolve, 150));
        expect(await provider.send("eth_blockNumber", [])).to.equal("0x2a");
        expect(primary.calls.length).to.be.greaterThan(callsWhileCooling);
        expect(provider.getEndpointHealth()[0].healthy).to.equal(true);
    });

    it("probes only the soonest-to-recover endpoint when all of them are cooling", async () => {
        const a = await startStub();
        const b = await startStub();
        const c = await startStub();
        a.setReply(always({ kind: "httpError", status: 503 }));
        b.setReply(always({ kind: "httpError", status: 503 }));
        c.setReply(always({ kind: "httpError", status: 503 }));
        const provider = startProvider([a.url, b.url, c.url]);

        // One request walks all three, cooling each.
        await provider.send("eth_blockNumber", []).catch(() => undefined);
        const after = [a.calls.length, b.calls.length, c.calls.length];

        // While they are all cooling, a request must not dial all of them again and pay every timeout.
        await provider.send("eth_blockNumber", []).catch(() => undefined);
        const dialled = [a.calls.length, b.calls.length, c.calls.length]
            .filter((count, index) => count > after[index]).length;
        expect(dialled).to.equal(1);
    });

    it("throws the endpoint error when every endpoint fails", async () => {
        const primary = await startStub();
        const backup = await startStub();
        primary.setReply(always({ kind: "httpError", status: 503 }));
        backup.setReply(always({ kind: "httpError", status: 503 }));
        const provider = startProvider([primary.url, backup.url]);

        await expect(provider.send("eth_blockNumber", [])).to.be.rejected;
        expect(primary.calls.length).to.be.greaterThan(0);
        expect(backup.calls.length).to.be.greaterThan(0);
    });

    it("broadcasts through every endpoint, batching included", async () => {
        const primary = await startStub();
        const backup = await startStub();
        const provider = startProvider([primary.url, backup.url]);
        const signed = await signedTransaction(provider);
        const hash = Transaction.from(signed).hash;
        // An endpoint can accept a transaction and still never propagate it, so acceptance has to reach
        // all of them; "already known" from the primary must not stop the fallback.
        primary.setReply(method => method === "eth_sendRawTransaction"
            ? rpcError("already known", -32000) : result("0x10"));
        backup.setReply(method => method === "eth_sendRawTransaction" ? result(hash) : result("0x10"));

        // The concurrent poll is the case that used to be merged into one batch payload on the primary,
        // so the transaction never reached the fallback.
        const [response] = await Promise.all([
            provider.broadcastTransaction(signed),
            provider.send("eth_blockNumber", []),
        ]);

        expect(response.hash).to.equal(hash);
        expect(primary.dataCalls).to.include("eth_sendRawTransaction");
        expect(backup.dataCalls).to.include("eth_sendRawTransaction");
    });

    it("still broadcasts a transaction that arrives inside a batch", async () => {
        const primary = await startStub();
        const backup = await startStub();
        // Batching forced on, the way ethers defaults it, to exercise the merged-payload path.
        const network = new Network("custom", CHAIN_ID);
        const provider = new FailoverJsonRpcProvider([primary.url, backup.url], network, {
            staticNetwork: network, expectedChainId: CHAIN_ID, batchMaxCount: 10, batchStallTime: 5,
            timeoutMs: 250, cooldownMs: 100, log: () => {},
        });
        providers.push(provider);
        const signed = await signedTransaction(provider);
        const hash = Transaction.from(signed).hash;
        primary.setReply(method => method === "eth_sendRawTransaction"
            ? rpcError("already known", -32000) : result("0x10"));
        backup.setReply(method => method === "eth_sendRawTransaction" ? result(hash) : result("0x10"));

        const results = await Promise.all([
            provider.send("eth_blockNumber", []),
            provider.send("eth_sendRawTransaction", [signed]),
        ]);

        expect(results[0]).to.equal("0x10");
        expect(results[1]).to.equal(hash);
        expect(primary.dataCalls).to.include("eth_sendRawTransaction");
        expect(backup.dataCalls).to.include("eth_sendRawTransaction");
    });

    it("returns the primary's rejection when no endpoint accepted the transaction", async () => {
        const primary = await startStub();
        const backup = await startStub();
        const provider = startProvider([primary.url, backup.url]);
        const signed = await signedTransaction(provider);
        // The backup answers first with an unrelated reason; the caller branches on the reason, so the
        // primary's "replacement underpriced" is the one that has to come back.
        backup.setReply(always(rpcError("nonce too low", -32000)));
        primary.setReply(always(rpcError("replacement transaction underpriced", -32000)));

        await expect(provider.broadcastTransaction(signed))
            .to.be.rejectedWith(/replacement transaction underpriced/);
    });

    it("confirms a null receipt against the other endpoints before reporting it", async () => {
        const primary = await startStub();
        const backup = await startStub();
        primary.setReply(() => result(null));
        backup.setReply(always(result({ transactionHash: "0xabc", status: "0x1" })));
        const provider = startProvider([primary.url, backup.url]);

        // The insert may have been mined through the fallback, so one endpoint not knowing the hash
        // proves nothing; the wrapper would otherwise keep bumping fees on a mined transaction.
        const receipt = await provider.send("eth_getTransactionReceipt", ["0xabc"]);
        expect(receipt).to.deep.equal({ transactionHash: "0xabc", status: "0x1" });
        expect(backup.dataCalls).to.include("eth_getTransactionReceipt");
    });

    it("reports null once every usable endpoint agrees it is unknown", async () => {
        const primary = await startStub();
        const backup = await startStub();
        primary.setReply(() => result(null));
        backup.setReply(() => result(null));
        const provider = startProvider([primary.url, backup.url]);

        expect(await provider.send("eth_getTransactionReceipt", ["0xabc"])).to.equal(null);
    });

    it("does not put a cooling endpoint in front of the receipt poll", async () => {
        const primary = await startStub();
        const wedged = await startStub();
        // A long cooldown here: the point is the state where one endpoint is known bad and the other is fine.
        const network = new Network("custom", CHAIN_ID);
        const provider = new FailoverJsonRpcProvider([primary.url, wedged.url], network, {
            staticNetwork: network, expectedChainId: CHAIN_ID,
            timeoutMs: 250, cooldownMs: 30_000, log: () => {},
        });
        providers.push(provider);

        // One endpoint answers, the other stops responding. The receipt comes back from the healthy one and
        // the wedged endpoint is cooled down when its own deadline expires.
        const receipt = { transactionHash: "0xabc", status: "0x1" };
        primary.setReply(always(result(receipt)));
        wedged.setReply(always({ kind: "hang" }));
        expect(await provider.send("eth_getTransactionReceipt", ["0xabc"])).to.deep.equal(receipt);
        await new Promise(resolve => setTimeout(resolve, 350));
        expect(provider.getEndpointHealth()[1].healthy).to.equal(false);

        // Every later "not mined yet" poll has to come back without waiting on the endpoint that is known
        // bad: the insert loop runs one of these every three seconds while its transaction is pending.
        primary.setReply(always(result(null)));
        const wedgedCalls = wedged.calls.length;
        const startedAt = Date.now();
        expect(await provider.send("eth_getTransactionReceipt", ["0xabc"])).to.equal(null);
        expect(Date.now() - startedAt).to.be.lessThan(200);
        expect(wedged.calls.length).to.equal(wedgedCalls);
    });

    it("never uses an endpoint on another network", async () => {
        const primary = await startStub();
        const wrongChain = await startStub();
        wrongChain.chainId = 1;
        const provider = startProvider([primary.url, wrongChain.url]);

        const health = await provider.verifyEndpoints();
        expect(health[1].wrongChain).to.equal(true);
        expect(health[1].healthy).to.equal(false);

        // The primary faults; the fallback would have been used if its chain had not been checked.
        primary.setReply(always({ kind: "httpError", status: 500 }));
        await expect(provider.send("eth_blockNumber", [])).to.be.rejected;
        expect(wrongChain.dataCalls).to.deep.equal([]);
    });

    it("reports endpoint state for the health route, without the URL", async () => {
        const primary = await startStub();
        const backup = await startStub();
        primary.setReply(always({ kind: "httpError", status: 500 }));
        const provider = startProvider([primary.url, backup.url]);

        await provider.send("eth_blockNumber", []);

        const health = provider.getEndpointHealth();
        expect(health.map(e => e.host)).to.deep.equal(
            [primary.url, backup.url].map(url => url.replace(/^http:\/\//, "")));
        expect(health[0].healthy).to.equal(false);
        expect(health[0].failed).to.be.greaterThan(0);
        expect(health[1].healthy).to.equal(true);
        expect(health[1].served).to.be.greaterThan(0);
        // Provider keys live in the URL, and this is what the unauthenticated /health route serves.
        expect(JSON.stringify(health)).to.not.contain("http");
    });

    it("masks a URL that carries a key before reporting an endpoint", async () => {
        const keyed = await startStub();
        const backup = await startStub();
        keyed.setReply(always({ kind: "html" }));
        const provider = createRpcProvider(
            [keyed.urlWith("v2/SECRET-KEY"), backup.url],
            CHAIN_ID, { timeoutMs: 250, cooldownMs: 100, log: () => {} });
        providers.push(provider);

        await provider.send("eth_blockNumber", []).catch(() => undefined);

        const reported = JSON.stringify(provider.getEndpointHealth());
        expect(reported).to.not.contain("SECRET-KEY");
        expect(reported).to.contain(keyed.url.replace(/^http:\/\//, ""));
    });
});
