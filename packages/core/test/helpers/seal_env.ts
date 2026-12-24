// Shared setup for tests that seal and unseal on Hardhat: the contracts of the default condition
// path, one data stream, and in-process processors reachable through a patched axios.post.
import hre from "hardhat";
import axios from "axios";

import { KeyBackend, LocalKeyBackend } from "../../src/lib/processor/key_backend";
import { Processor, ProcessorConfig } from "../../src/lib/processor/processor";
import { IDualDataStream } from "../../src/lib/data_stream/types";
import { EVMDataStreamDualMerkleNonZK } from "../../src/lib/data_stream/EVMDataStreamDualMerkleNonZK";
import { DataStreamFilePersistence } from "../../src/lib/persistence/DataStreamFilePersistence";
import { ProcessorEndpoint, PROTOCOL_PROCESSOR_PATHS } from "../../src/types/protocol/common";
import { createKeccakMerkelTree } from "../../src/lib/utils";
import { NETWORK_IDS, deployedProtocolContracts } from "../../src/static_contracts";

const { ethers } = hre;

export const randomWord = () => ethers.hexlify(ethers.randomBytes(32));

/** Deploys a contract and registers it under its name in the CUSTOM network's address map. */
export async function deploy(name: string, ...args: any[]) {
    const factory = await ethers.getContractFactory(name);
    const contract: any = await factory.deploy(...args);
    deployedProtocolContracts[NETWORK_IDS.CUSTOM][name] = {
        address: await contract.getAddress(),
        bytecode: factory.bytecode,
        abi: factory.interface.fragments.map((fragment: any) => fragment),
    };
    return contract;
}

export type SealEnvironment = {
    signers: any[];
    chainId: bigint;
    config: ProcessorConfig;
    data_stream: IDualDataStream;
    /** A processor whose staked identity is `signer`, with fresh local keys unless a backend is given. */
    newProcessor(signer: any, url: string, backend?: KeyBackend): Promise<{ processor: Processor, endpoint: ProcessorEndpoint }>;
};

export async function setupSealEnvironment(): Promise<SealEnvironment> {
    const signers = await ethers.getSigners();
    const chainId = (await ethers.provider.getNetwork()).chainId;
    const opening = await (await deploy("OpeningVerifier")).getAddress();
    const top = await deploy("TopLevelMerkleProof");
    const merkle = await deploy("MerkleTreeProof");
    const entry = await deploy("KeccakTreeEntry");
    const chained = await deploy("ChainedProofV2", opening, opening);

    const tree: any = await (await ethers.getContractFactory("EmpheralDualMerkleTreeKeccak")).deploy(signers[0], 24);
    const persistence = new DataStreamFilePersistence("./test_data/" + Date.now().toString(), createKeccakMerkelTree);
    const data_stream = new EVMDataStreamDualMerkleNonZK("test", persistence, await tree.getAddress(), signers[0], 0, 20, 10);
    await data_stream.initialize();

    const config: ProcessorConfig = {
        chained_proof: await chained.getAddress(),
        opening_verifier: opening,
        anchor: {
            keccak_tree_entry: await entry.getAddress(),
            merkle_tree_proof: await merkle.getAddress(),
            top_level_merkle_proof: await top.getAddress(),
        },
    };
    return {
        signers, chainId, config, data_stream,
        async newProcessor(signer, url, backend = new LocalKeyBackend(randomWord(), randomWord())) {
            const processor = new Processor(backend, signer, config);
            const identity = await processor.identity();
            return {
                processor,
                endpoint: { url, is_tor: false, server_address: identity.processor_id, hybrid_verifying_key: identity.hybrid_verifying_key },
            };
        },
    };
}

/** What the other end receives of a value sent as a JSON body. */
export const overTheWire = <T>(value: T): T => JSON.parse(JSON.stringify(value));

/**
 * Sends the two processor calls to in-process processors instead of over HTTP. `counters` counts
 * the calls per kind. Returns the function that restores axios.
 */
export function routeTo(processors: { [url: string]: Processor }, counters: { seal: number, unseal: number } = { seal: 0, unseal: 0 }) {
    const original = axios.post;
    (axios as any).post = async (url: string, sent: any) => {
        // Bodies and answers cross the wire as JSON, as they do over HTTP: a value that does not
        // survive that (a bigint, an undefined field) must fail here too.
        const body = overTheWire(sent);
        for (const [base, processor] of Object.entries(processors)) {
            if (url === base + PROTOCOL_PROCESSOR_PATHS.REQUEST_SEAL) {
                counters.seal++;
                return { status: 200, data: overTheWire(await processor.process_seal_request(body)) };
            }
            if (url === base + PROTOCOL_PROCESSOR_PATHS.REQUEST_UNSEAL) {
                counters.unseal++;
                return { status: 200, data: overTheWire(await processor.process_unseal_request(body)) };
            }
        }
        throw new Error("Unexpected POST in test: " + url);
    };
    return () => { (axios as any).post = original; };
}
