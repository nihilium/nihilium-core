import * as nhsdk from '@nihilium-pq/core';
import { getProcessors, getDatastreams, getProcessorEndpoint, sealProcessorEndpoints } from './lib/endpoint-selection';
import type { SelectableProcessor, SelectableDataStream } from './lib/types';

/**
 * Criteria for selecting processors / datastreams from the registry. All fields are
 * optional; omitting them matches everything. Extend as the endpoint gains factors.
 */
export type EndpointFilter = {
    /** Allowed jurisdictions (endpoint must be one of these). */
    jurisdiction?: string | string[];
    /** Excluded jurisdictions. */
    excludeJurisdiction?: string | string[];
    /** Minimum stake the endpoint must hold. */
    minStake?: bigint;
    /** Require (true) or forbid (false) tor endpoints; omit to allow both. */
    tor?: boolean;
    /** Custom predicate for anything not covered above. */
    where?: (endpoint: SelectableProcessor | SelectableDataStream) => boolean;
};

export type NihiliumClientOptions = {
    /** Registry / selection API base url. Defaults to https://api.nihilium.io */
    apiUrl?: string;
    /** Default network id for collections/contracts. Defaults to NETWORK_IDS.ANVIL */
    network?: number;
    /**
     * Accept processors whose registry entry carries no hybrid key id, taking the key they report
     * about themselves. Local development and tests only.
     */
    allowUnregisteredProcessorKeys?: boolean;
};

function toList(v?: string | string[]): string[] | undefined {
    if (v === undefined) return undefined;
    return Array.isArray(v) ? v : [v];
}

function matches(endpoint: SelectableProcessor | SelectableDataStream, filter: EndpointFilter): boolean {
    const allow = toList(filter.jurisdiction);
    if (allow && !allow.includes(endpoint.jurisdiction)) return false;
    const deny = toList(filter.excludeJurisdiction);
    if (deny && deny.includes(endpoint.jurisdiction)) return false;
    if (filter.minStake !== undefined && endpoint.stake < filter.minStake) return false;
    if (filter.tor !== undefined && endpoint.is_tor !== filter.tor) return false;
    if (filter.where && !filter.where(endpoint)) return false;
    return true;
}

/**
 * Configured entry point to the protocol. Holds the registry endpoint + network, selects
 * processors/datastreams by filter, and assembles sealing/unsealing processes.
 * Authorization/payment is a per-operation strategy, never held on the client.
 */
export class NihiliumClient {
    readonly apiUrl: string;
    readonly network: number;
    readonly allowUnregisteredProcessorKeys: boolean;

    constructor(options: NihiliumClientOptions = {}) {
        this.apiUrl = options.apiUrl ?? 'https://api.nihilium.io';
        this.network = options.network ?? nhsdk.NETWORK_IDS.ANVIL;
        this.allowUnregisteredProcessorKeys = options.allowUnregisteredProcessorKeys ?? false;
    }

    /** Select up to `count` processors matching `filter`, resolved to ProcessorEndpoints. */
    async selectProcessors(filter: EndpointFilter = {}, count: number = 1): Promise<nhsdk.types.ProcessorEndpoint[]> {
        const all = await getProcessors(this.apiUrl);
        const chosen = all.filter((p) => matches(p, filter)).slice(0, count);
        return Promise.all(chosen.map((p) =>
            getProcessorEndpoint(p, { allowUnregisteredKey: this.allowUnregisteredProcessorKeys })));
    }

    /** Select up to `count` datastreams matching `filter`, returned as initialized clients. */
    async selectDataStreams(filter: EndpointFilter = {}, count: number = 1): Promise<nhsdk.DataStreamClient[]> {
        const all = await getDatastreams(this.apiUrl);
        const chosen = all.filter((d) => matches(d, filter)).slice(0, count);
        const clients = chosen.map((d) => new nhsdk.DataStreamClient(d.url));
        await Promise.all(clients.map((c) => c.initialize()));
        return clients;
    }

    /**
     * Build a sealing client for a template: selects the processors and one datastream (by filter)
     * and wires them into a NihiliumSealingClient. The returned client is not started: call
     * `start_sealing(metadataRoot)` to produce the NihiliumSeal. `payment` is an optional
     * per-operation strategy for authorized processors.
     *
     * Who can open the seal is either a threshold (`threshold` of `processorCount`, default
     * k-of-k) or an explicit access structure over `processorCount` processors.
     */
    async sealingClient(opts: {
        template: nhsdk.types.UnsealConditionTemplate;
        threshold?: number;
        /** Qualifying subsets of processor indices; use instead of `threshold`. */
        access?: nhsdk.types.AccessStructure;
        processorCount?: number;
        filter?: EndpointFilter;
        payment?: nhsdk.PaymentProvider;
        /** The chain the unseal conditions are evaluated on. Defaults to the client's network. */
        chainId?: number | bigint;
        /**
         * Refuse to seal unless every condition path of the template is protected against replay
         * (see `allPathsReplayProtected`). Default false: the client only warns (`onWarning`).
         */
        requireReplayProtection?: boolean;
    }): Promise<nhsdk.NihiliumSealingClient> {
        if ((opts.threshold === undefined) === (opts.access === undefined)) {
            throw new Error("Give either a threshold or an access structure");
        }
        const needed = opts.access
            ? Math.max(...opts.access.subsets.flat()) + 1
            : opts.threshold!;
        const count = opts.processorCount ?? needed;
        if (count < needed) {
            throw new Error(`processorCount (${count}) must be >= ${needed}`);
        }
        const processors = await this.selectProcessors(opts.filter, count);
        if (processors.length < count) {
            throw new Error(`Only ${processors.length} processors match; ${count} are needed`);
        }
        const [dataStream] = await this.selectDataStreams(opts.filter, 1);
        return new nhsdk.NihiliumSealingClient(
            processors,
            [dataStream],
            opts.template,
            opts.access ?? opts.threshold!,
            {
                chainId: opts.chainId ?? this.network, paymentProvider: opts.payment,
                require_replay_protection: opts.requireReplayProtection,
            },
        );
    }

    /**
     * Build an unsealing client for a stored NihiliumSeal, from the processors and datastreams the
     * seal records (in package order). The returned client is not started: call
     * `start_unsealing([...processor indices])` with a qualifying subset to recover the vault seed.
     * Unsealing is unpaid.
     */
    async unsealingClient(
        seal: nhsdk.types.NihiliumSeal,
        opts: { collection?: nhsdk.types.UnsealConditionCollection } = {},
    ): Promise<nhsdk.NihiliumUnsealingClient> {
        const urls = Array.from(
            new Set(seal.packages.flatMap((pkg) => pkg.public_package.data_stream_urls)),
        );
        const dataStreams = urls.map((url) => new nhsdk.DataStreamClient(url));
        await Promise.all(dataStreams.map((d) => d.initialize()));
        // The default (reveal-only) unseal scenario. For scenario-specific proving (e.g. ZKEmail),
        // construct the corresponding subclass (nhsdk.ZKEmailUnsealingClient) directly.
        return new nhsdk.DefaultUnsealingClient(seal, sealProcessorEndpoints(seal), dataStreams, {
            collection: opts.collection,
        });
    }
}
