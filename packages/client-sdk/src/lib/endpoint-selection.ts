import { SelectableDataStream, SelectableProcessor } from "./types";

import { API_PATHS } from "../api-endpoints";
import * as nhsdk from "@nihilium-pq/core";
import axios from "axios";
import { getAddress, keccak256 } from "ethers";
var apiEndpoint = "https://api.nihilium.io";
//var apiEndpoint = "http://localhost:8080";
export function setApiEndpoint(endpoint: string) {
    apiEndpoint = endpoint;
}

export async function getProcessors(apiUrl: string = apiEndpoint): Promise<SelectableProcessor[]>{
    const response = await fetch(`${apiUrl}/${API_PATHS.GET_PROCESSORS}`);
    const data = await response.json();
    return data;
// return [
//     {
//         url: "https://processor1.nihilium.io",
//         is_tor: false,
//         jurisdiction: "US",
//         stake: BigInt(1000000000000000000),
//     },
//     {
//         url: "https://processor2.nihilium.io",
//         is_tor: false,
//         jurisdiction: "US",
//         stake: BigInt(1000000000000000000),
//     },
//     {
//         url: "https://processor3.nihilium.io",
//         is_tor: false,
//         jurisdiction: "US",
//         stake: BigInt(1000000000000000000),
//     },
    
// ]

}

export async function getDatastreams(apiUrl: string = apiEndpoint): Promise<SelectableDataStream[]>{
    const response = await fetch(`${apiUrl}/${API_PATHS.GET_DATA_STREAMS}`);
    const data = await response.json();
    return data;
    // return [
    //     {
    //         url: "https://datastream1.nihilium.io",
    //         is_tor: false,
    //         jurisdiction: "US",
    //         stake: BigInt(1000000000000000000),
    //     },
    //     {
    //         url: "https://datastream2.nihilium.io",
    //         is_tor: false,
    //         jurisdiction: "US",
    //         stake: BigInt(1000000000000000000),
    //     },
    //     {
    //         url: "https://datastream3.nihilium.io",
    //         is_tor: false,
    //         jurisdiction: "US",
    //         stake: BigInt(1000000000000000000),
    //     },
        
        
    // ]
}


export type ProcessorEndpointOptions = {
    /**
     * Accept the hybrid verifying key a processor reports about itself when the registry entry
     * carries no key id to check it against. A processor that lies about its key can then issue
     * packages nobody can hold it to, so this is for local development and tests only.
     */
    allowUnregisteredKey?: boolean;
};

/**
 * Resolves a registry entry to the endpoint a sealing client needs. The hybrid verifying key is
 * large, so it is fetched from the processor; it is accepted only if it hashes to the key id the
 * registry entry states, and if the processor reports the same staked identity as the entry.
 */
export async function getProcessorEndpoint(
    processor: SelectableProcessor,
    opts: ProcessorEndpointOptions = {},
): Promise<nhsdk.types.ProcessorEndpoint> {
    const response = await axios.get(processor.url + nhsdk.types.PROTOCOL_PROCESSOR_PATHS.GET_IDENTITY);
    const identity = response.data?.result;
    if (!identity?.hybrid_verifying_key || !identity?.processor_id) {
        throw new Error(`Processor ${processor.url} did not report an identity`);
    }
    if (getAddress(identity.processor_id) !== getAddress(processor.ethAddress)) {
        throw new Error(
            `Processor ${processor.url} reports identity ${identity.processor_id}, the registry lists ${processor.ethAddress}`);
    }
    const keyId = keccak256(identity.hybrid_verifying_key);
    if (processor.hybridKeyId !== undefined) {
        if (keyId !== processor.hybridKeyId.toLowerCase()) {
            throw new Error(`Processor ${processor.url} reports a hybrid key that is not the one registered for it`);
        }
    } else if (!opts.allowUnregisteredKey) {
        throw new Error(
            `The registry entry of processor ${processor.url} carries no hybrid key id, so its key cannot be checked. ` +
            `Pass allowUnregisteredKey only for local development.`);
    }
    return {
        url: processor.url,
        is_tor: processor.is_tor ?? false,
        server_address: getAddress(processor.ethAddress),
        hybrid_verifying_key: identity.hybrid_verifying_key,
    };
}

/**
 * The endpoints of a stored seal's processors, for unsealing. Nothing has to be fetched or trusted:
 * the seal records each processor's URL and identity, and an unseal checks what a processor
 * releases against the package it committed to at sealing.
 */
export function sealProcessorEndpoints(seal: nhsdk.types.NihiliumSeal): nhsdk.types.ProcessorEndpoint[] {
    return seal.packages.map((pkg) => ({
        url: pkg.public_package.processor_url,
        is_tor: false,
        server_address: pkg.public_package.processor_id,
        // Only sealing reads this key; the package's hybrid signature was checked then.
        hybrid_verifying_key: "0x",
    }));
}

export async function getFullDatastreams(): Promise<nhsdk.DataStreamClient[]> {
    const dataStreams = await getDatastreams();
    return dataStreams.map(dataStream => new nhsdk.DataStreamClient(dataStream.url));
}
export async function getFullProcessors(opts: ProcessorEndpointOptions = {}): Promise<nhsdk.types.ProcessorEndpoint[]> {
    const processors = await getProcessors();
    return Promise.all(processors.map(async processor => await getProcessorEndpoint(processor, opts)));
}