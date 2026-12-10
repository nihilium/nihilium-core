import { ethers as ethersjs } from "ethers";
import * as fs from "fs";
import * as path from "path";
import * as hre from "hardhat";
import * as dotenv from "dotenv";
import { VERIFIER_CONFIGS, PROXY_CONFIGS } from "./static_contracts";
import { assertEip2537, assertSetupAllowed } from "./preflight";
dotenv.config();

/**
 * DRY_RUN=1: run every check and print what would be deployed, with which arguments, but send no
 * transaction and write no file. Use it before a real run on a live chain.
 */
const DRY_RUN = !!process.env.DRY_RUN && process.env.DRY_RUN !== "0";

// Interface for deployed contract data
interface DeployedContract {
    name: string;
    address: string;
    bytecode: string;
    abi: any[];
    contract?: any;
}

// Interface for deployment file format (without bytecode)
interface DeploymentData {
    [contractName: string]: {
        address: string;
        abi: any[];
        /**
         * Resolved constructor arguments, recorded for proxies. Their bytecode does not change when
         * an address they forward to does, so these are what tell the next run to redeploy.
         */
        args?: any[];
    };
}

// Interface for bytecode map
interface BytecodeMap {
    [contractName: string]: string;
}

// A helper to deploy contracts and log the address
async function deployContract(
    contractName: string,
    factoryName: string,
    deployer: ethersjs.Wallet,
    gasPrice: bigint,
    nonce: number,
    // Constructor arguments
    ...args: any[]
): Promise<DeployedContract> {
    if (DRY_RUN) {
        console.log(`[dry run] would deploy ${contractName} with args ${JSON.stringify(args)}`);
        const factory = await (hre as any).ethers.getContractFactory(factoryName, deployer);
        return { name: contractName, address: `(dry run: new ${contractName})`, bytecode: factory.bytecode, abi: [] };
    }
    console.log(`Deploying ${contractName}...`);
    //const nonce = await deployer.provider?.getTransactionCount(deployer.address, "pending");
    const factory = await (hre as any).ethers.getContractFactory(factoryName, deployer);
    console.log(`Nonce: ${nonce}`);
    // Gas from an estimate plus 20% headroom: deploy costs differ a lot between chains (code deposit pricing), so a
    // fixed limit runs out on some of them. Capped at the per-transaction limit of 2^24 (EIP-7825).
    const deployTx = await factory.getDeployTransaction(...args);
    const estimate = await deployer.provider!.estimateGas({ ...deployTx, from: deployer.address });
    const gasLimit = [(estimate * 120n) / 100n, 16_777_216n].reduce((a, b) => (a < b ? a : b));
    console.log(`Gas estimate: ${estimate}, limit: ${gasLimit}`);
    const contract = await factory.deploy(...args, {
        gasPrice: gasPrice,
        gasLimit: gasLimit,
        nonce: nonce
    });
    await contract.waitForDeployment();
    const address = await contract.getAddress();

    // Get bytecode and ABI from the factory
    const bytecode = factory.bytecode;
    const abi = factory.interface.fragments.map((fragment: any) => fragment);

    console.log(`${contractName} deployed to:`, address);
    return { name: contractName, address, bytecode, abi, contract };
}

// A helper to deploy contracts from JSON artifacts
async function deployFromJson(
    contractName: string,
    jsonPath: string,
    deployer: ethersjs.Wallet,
    ...args: any[]
): Promise<DeployedContract> {
    console.log(`Deploying ${contractName} from ${jsonPath}...`);
    const contractJson = JSON.parse(fs.readFileSync(jsonPath, "utf-8"));
    const factory = new ethersjs.ContractFactory(contractJson.abi, contractJson.bytecode, deployer);
    const contract = await factory.deploy(...args);
    await contract.waitForDeployment();
    const address = await contract.getAddress();
    const bytecode = contractJson.bytecode;
    const abi = contractJson.abi;
    console.log(`${contractName} deployed to:`, address);
    return { name: contractName, address, bytecode, abi, contract };
}

// Helper to get contract bytecode and ABI from Hardhat artifacts
function getContractBytecode(contractPath: string): string {
    const artifactPath = path.join(__dirname, "../artifacts", contractPath + ".json");
    if (!fs.existsSync(artifactPath)) {
        throw new Error(`Artifact not found: ${artifactPath}`);
    }
    const artifact = JSON.parse(fs.readFileSync(artifactPath, "utf-8"));
    return artifact.bytecode;
}

// Helper to get contract ABI from Hardhat artifacts
function getContractABI(contractPath: string): any[] {
    const artifactPath = path.join(__dirname, "../artifacts", contractPath + ".json");
    if (!fs.existsSync(artifactPath)) {
        throw new Error(`Artifact not found: ${artifactPath}`);
    }
    const artifact = JSON.parse(fs.readFileSync(artifactPath, "utf-8"));
    return artifact.abi;
}

// Helper to load existing deployment data
function loadExistingDeployments(chainId: string): { deploymentData: DeploymentData; bytecodeMap: BytecodeMap; knownDeployedContracts: { [name: string]: string } } {
    const deploymentFilename = `deployed-contracts-${chainId}.json`;
    const deploymentByteCodeFilename = `deployed-contracts-bytecode-${chainId}.json`;
    const knownDeployedContractsFilename = `known_deployed_contracts-${chainId}.json`;
    const deploymentPath = path.join(__dirname, deploymentFilename);
    const deploymentByteCodePath = path.join(__dirname, deploymentByteCodeFilename);
    const knownDeployedContractsPath = path.join(__dirname, knownDeployedContractsFilename);
    const knownDeployedContracts: { [name: string]: string } = JSON.parse(fs.readFileSync(knownDeployedContractsPath, "utf-8"));
    const deploymentData: DeploymentData = {};
    const bytecodeMap: BytecodeMap = {};

    // Load bytecode from separate file if it exists
    if (fs.existsSync(deploymentByteCodePath)) {
        const existingBytecode = JSON.parse(fs.readFileSync(deploymentByteCodePath, "utf-8"));
        Object.assign(bytecodeMap, existingBytecode);
    }

    if (fs.existsSync(deploymentPath)) {
        const existingData = JSON.parse(fs.readFileSync(deploymentPath, "utf-8"));

        // Convert old format to new format if needed
        for (const [name, value] of Object.entries(existingData)) {
            if (typeof value === 'string') {
                // Old format: just addresses - need to fill in missing data
                deploymentData[name] = { address: value, abi: [] };
            } else if (typeof value === 'object' && value !== null) {
                const existing = value as any;
                // New format: remove bytecode from deployment data
                deploymentData[name] = {
                    address: existing.address || "",
                    abi: existing.abi || [],
                    ...(existing.args ? { args: existing.args } : {}),
                };
                // If bytecode exists in old format, migrate it to bytecode map
                if (existing.bytecode && !bytecodeMap[name]) {
                    bytecodeMap[name] = existing.bytecode;
                }
            }
        }

        console.log(`Loaded existing deployments for chain ${chainId}`);
        return { deploymentData, bytecodeMap, knownDeployedContracts };
    }

    console.log(`No existing deployments found for chain ${chainId}`);
    return { deploymentData, bytecodeMap, knownDeployedContracts };
}

/**
 * Bytecode without solc's trailing CBOR metadata. The metadata holds hashes of every source file
 * the contract imports, so editing an unrelated line in a shared file (a new constant in the
 * generated NihiliumParams.sol, say) changes it while the code itself is identical. Comparing it
 * would redeploy such a contract, and hand it a new address, for nothing.
 */
function withoutMetadata(bytecode: string): string {
    const hex = bytecode.startsWith("0x") ? bytecode.slice(2) : bytecode;
    if (hex.length < 4) return hex;
    const metadataBytes = parseInt(hex.slice(-4), 16);
    const cut = hex.length - 4 - 2 * metadataBytes;
    // Only strip when the length word points at a CBOR map (a2..a5); otherwise compare everything.
    return cut > 0 && /^a[2-5]$/.test(hex.slice(cut, cut + 2)) ? hex.slice(0, cut) : hex;
}

/** Constructor arguments in a comparable form: addresses are compared without regard to case. */
const normalizeArgs = (args: any[]): string => JSON.stringify(args, (_k, v) => (typeof v === "string" ? v.toLowerCase() : v));

// Helper to check if contract needs redeployment
function needsRedeployment(
    contractName: string,
    newBytecode: string,
    existingDeployments: DeploymentData,
    bytecodeMap: BytecodeMap,
    // Resolved constructor arguments, for contracts whose arguments can change between runs.
    args?: any[],
): boolean {
    const existing = existingDeployments[contractName];
    if (!existing || !existing.address) {
        console.log(`${contractName}: No existing deployment found - needs deployment`);
        return true;
    }

    const existingBytecode = bytecodeMap[contractName];
    if (!existingBytecode || withoutMetadata(existingBytecode) !== withoutMetadata(newBytecode)) {
        console.log(`${contractName}: Bytecode changed - needs redeployment`);
        return true;
    }

    if (args) {
        if (!existing.args) {
            // Never silently assumed equal: a proxy pinned to a retired verifier keeps "working"
            // while every new proof fails against it. Record what it was deployed with first.
            throw new Error(
                `${contractName}: the deployment record has no constructor arguments, so a changed ` +
                `argument cannot be detected. Add "args" to its entry in deployed-contracts-<chain>.json ` +
                `(the values it was deployed with), then re-run.`);
        }
        if (normalizeArgs(existing.args) !== normalizeArgs(args)) {
            console.log(`${contractName}: Constructor arguments changed - needs redeployment`);
            console.log(`  was: ${JSON.stringify(existing.args)}`);
            console.log(`  now: ${JSON.stringify(args)}`);
            return true;
        }
    }

    console.log(`${contractName}: Bytecode unchanged - skipping deployment (${existing.address})`);
    return false;
}

// Helper to save deployment state to files
function saveDeploymentState(chainId: string, deploymentData: DeploymentData, bytecodeMap: BytecodeMap): void {
    if (DRY_RUN) return;
    const deploymentFilename = `deployed-contracts-${chainId}.json`;
    const deploymentByteCodeFilename = `deployed-contracts-bytecode-${chainId}.json`;

    // Save deployment data (without bytecode)
    fs.writeFileSync(
        path.join(__dirname, deploymentFilename),
        JSON.stringify(deploymentData, null, 2)
    );

    // Save bytecode separately
    fs.writeFileSync(
        path.join(__dirname, deploymentByteCodeFilename),
        JSON.stringify(bytecodeMap, null, 2)
    );

    console.log(`Deployment state saved (${deploymentFilename}, ${deploymentByteCodeFilename})`);
}

async function main() {
    console.log("Starting deployment of static contracts...");

    // Load chain config from chain_config.json
    const configPath = path.resolve(__dirname, "chain_config.json");
    const chainConfig = JSON.parse(fs.readFileSync(configPath, "utf-8"));
    console.log(chainConfig);

    // Determine which network to use (default: ganache, or via CLI arg/env)
    let network = "ganache";

    // Use positional argument: npm run deploy -- privateKey networkName
    if (process.argv[2] && chainConfig[process.argv[2]]) {
        network = process.argv[2];
    }

    // Allow override via env
    if (process.env.DEPLOY_NETWORK && chainConfig[process.env.DEPLOY_NETWORK]) {
        network = process.env.DEPLOY_NETWORK;
    }

    const networkConfig = chainConfig[network];
    if (!networkConfig) {
        throw new Error(`Unknown network: ${network}`);
    }

    const privateKey = process.env.PRIVATE_KEY || process.argv[3] || "0x00c02c2c80ec46a6cbc5ccce6b0ce9e293c46a568cd2ffdfb69315efd7dafa36"; // Ganache default

    const rpcUrl = networkConfig.url;
    const chainId = BigInt(networkConfig.chainId);

    const provider = new ethersjs.JsonRpcProvider(rpcUrl, chainId);
    const wallet = new ethersjs.Wallet(privateKey, provider);

    // Set gas price for Ganache compatibility  
    const feeData = await provider.getFeeData();
    const baseGasPrice = feeData.gasPrice || ethersjs.parseUnits("20", "gwei");
    // Add 100% headroom so small base-fee drift between fetching and broadcasting
    // (common on Arbitrum) doesn't invalidate the tx. You still only pay the actual base fee.
    const gasPrice = (baseGasPrice * 200n) / 100n;
    console.log(`Base gas price: ${baseGasPrice} wei (${ethersjs.formatUnits(baseGasPrice, "gwei")} Gwei)`);
    console.log(`Using gas price with headroom: ${gasPrice} wei (${ethersjs.formatUnits(gasPrice, "gwei")} Gwei)`);

    console.log(`Deploying contracts with account: ${wallet.address}`);
    console.log(`Using RPC URL: ${rpcUrl} with Chain ID: ${chainId}`);

    assertSetupAllowed(chainId, [...VERIFIER_CONFIGS, ...PROXY_CONFIGS].map((c) => c.contractPath));
    await assertEip2537(provider, chainId);

    // It's good practice to compile contracts before deployment
    console.log("Compiling contracts with Hardhat...");
    await hre.run("compile", { force: true });
    console.log("Compilation complete.");

    // Load existing deployments
    const { deploymentData: existingDeployments, bytecodeMap: existingBytecodeMap, knownDeployedContracts } = loadExistingDeployments(chainId.toString());
    const deploymentData: DeploymentData = { ...existingDeployments };
    const bytecodeMap: BytecodeMap = { ...existingBytecodeMap };
    //TimeDelayProof
    var nonce = (await wallet.provider?.getTransactionCount(wallet.address, "pending")) || 0;
    // --- DEPLOY VERIFIERS ---
    // The contract set lives in static_contracts.ts so verify_static.ts sees exactly the same
    // list. Add contracts there, not here.
    const verifierConfigs = VERIFIER_CONFIGS;

    // Proxy verifiers -- contracts that take other verifiers' addresses as constructor
    // arguments. Shared with verify_static.ts; see static_contracts.ts for the arg-ref grammar.
    const proxyConfigs = PROXY_CONFIGS;

    const verifierAddresses: { [name: string]: string } = {};

    for (const config of verifierConfigs) {
        const contractBytecode = getContractBytecode(config.artifactPath);

        if (needsRedeployment(config.name, contractBytecode, existingDeployments, existingBytecodeMap)) {
            const verifier = await deployContract(config.name, config.contractPath, wallet, gasPrice, nonce);
            deploymentData[verifier.name] = {
                address: verifier.address,
                abi: verifier.abi
            };
            bytecodeMap[verifier.name] = verifier.bytecode;
            verifierAddresses[config.name] = verifier.address;
            nonce++;
            // Save state after successful deployment
            saveDeploymentState(chainId.toString(), deploymentData, bytecodeMap);
        } else {
            // If ABI is missing from existing deployment, add it
            const existing = existingDeployments[config.name];
            if (!existing.abi || existing.abi.length === 0) {
                existing.abi = getContractABI(config.artifactPath);
                deploymentData[config.name] = existing;
                // Save state after updating ABI
                saveDeploymentState(chainId.toString(), deploymentData, bytecodeMap);
            }
            verifierAddresses[config.name] = existing.address;
        }
    }
    /**
     * Record an alias as its own entry pointing at the same address. The bytecode is carried too,
     * because needsRedeployment looks up both deploymentData and bytecodeMap by name -- an alias
     * without it would look like a fresh contract and be "redeployed" on the next run.
     */
    const registerAliases = (aliases: string[] | undefined, address: string, abi: any, bytecode: string) => {
        for (const alias of aliases ?? []) {
            deploymentData[alias] = { address, abi };
            bytecodeMap[alias] = bytecode;
            verifierAddresses[alias] = address;
        }
    };

    /** Resolve one reference to an address, or undefined when this chain does not have it. */
    const resolveRef = (ref: string): string | undefined =>
        ref.startsWith("SELECT:")
            ? verifierAddresses[ref.slice("SELECT:".length)]
            : knownDeployedContracts[ref];

    for (const config of proxyConfigs) {
        const resolved: (string | string[])[] = [];
        let missing: string | undefined;

        for (const arg of config.args) {
            if (Array.isArray(arg)) {
                const addresses: string[] = [];
                for (const ref of arg) {
                    const address = resolveRef(ref);
                    if (!address) { missing = ref; break; }
                    addresses.push(address);
                }
                if (missing) break;
                resolved.push(addresses);
            } else {
                const address = resolveRef(arg);
                if (!address) { missing = arg; break; }
                resolved.push(address);
            }
        }

        if (missing) {
            console.log(
                `Skipping ${config.name}: "${missing}" is not deployed on chain ${chainId}. ` +
                `Add it to known_deployed_contracts-${chainId}.json once it exists there.`);
            continue;
        }

        const contractBytecode = getContractBytecode(config.artifactPath);
        if (needsRedeployment(config.name, contractBytecode, existingDeployments, existingBytecodeMap, resolved)) {
            const proxy = await deployContract(
                config.name, config.contractPath, wallet, gasPrice, nonce, ...resolved);
            deploymentData[proxy.name] = { address: proxy.address, abi: proxy.abi, args: resolved };
            bytecodeMap[proxy.name] = proxy.bytecode;
            verifierAddresses[config.name] = proxy.address;
            registerAliases(config.aliases, proxy.address, proxy.abi, proxy.bytecode);
            nonce++;
            // Save state after successful deployment
            saveDeploymentState(chainId.toString(), deploymentData, bytecodeMap);
        } else {
            // Nothing redeployed, but an alias added since the last run still needs recording.
            const existing = existingDeployments[config.name];
            registerAliases(config.aliases, existing.address, existing.abi, contractBytecode);
            saveDeploymentState(chainId.toString(), deploymentData, bytecodeMap);
        }
    }

    // --- DEPLOY CORE CONTRACTS ---

    // EmpheralMerkleTreeKeccak
    const empheralName = "EmpheralDualMerkleTreeKeccak";
    const empheralBytecode = getContractBytecode(`contracts/${empheralName}.sol/${empheralName}`);
    if (needsRedeployment(empheralName, empheralBytecode, existingDeployments, existingBytecodeMap)) {
        const empheralMerkleTree = await deployContract(empheralName, `contracts/${empheralName}.sol:${empheralName}`, wallet, gasPrice, nonce, wallet.address, 24);
        deploymentData[empheralMerkleTree.name] = {
            address: empheralMerkleTree.address,
            abi: empheralMerkleTree.abi
        };
        bytecodeMap[empheralMerkleTree.name] = empheralMerkleTree.bytecode;
        nonce++;
        // Save state after successful deployment
        saveDeploymentState(chainId.toString(), deploymentData, bytecodeMap);
    } else if (!existingDeployments[empheralName].abi || existingDeployments[empheralName].abi.length === 0) {
        existingDeployments[empheralName].abi = getContractABI(`contracts/${empheralName}.sol/${empheralName}`);
        deploymentData[empheralName] = existingDeployments[empheralName];
        // Save state after updating ABI
        saveDeploymentState(chainId.toString(), deploymentData, bytecodeMap);
    }

    // // SubTreeMerkleProof
    // const subTreeName = "SubTreeMerkleProof";
    // const subTreeBytecode = getContractBytecode(`contracts/proofs/${subTreeName}.sol/${subTreeName}`);
    // if (needsRedeployment(subTreeName, subTreeBytecode, existingDeployments)) {
    //     const subTreeMerkleTree = await deployContract(subTreeName, `contracts/proofs/${subTreeName}.sol:${subTreeName}`, wallet, gasPrice);
    //     deploymentData[subTreeMerkleTree.name] = {
    //         address: subTreeMerkleTree.address,
    //         bytecode: subTreeMerkleTree.bytecode,
    //         abi: subTreeMerkleTree.abi
    //     };
    // } else if (!existingDeployments[subTreeName].abi || existingDeployments[subTreeName].abi.length === 0) {
    //     existingDeployments[subTreeName].abi = getContractABI(`contracts/proofs/${subTreeName}.sol/${subTreeName}`);
    //     deploymentData[subTreeName] = existingDeployments[subTreeName];
    // }

    // // TopLevelMerkleProof
    // const topLevelName = "TopLevelMerkleProof";
    // const topLevelBytecode = getContractBytecode(`contracts/proofs/${topLevelName}.sol/${topLevelName}`);
    // if (needsRedeployment(topLevelName, topLevelBytecode, existingDeployments)) {
    //     const topLevelMerkleTree = await deployContract(topLevelName, `contracts/proofs/${topLevelName}.sol:${topLevelName}`, wallet, gasPrice);
    //     deploymentData[topLevelMerkleTree.name] = {
    //         address: topLevelMerkleTree.address,prfs
    // } else if (!existingDeployments[topLevelName].abi || existingDeployments[topLevelName].abi.length === 0) {
    //     existingDeployments[topLevelName].abi = getContractABI(`contracts/proofs/${topLevelName}.sol/${topLevelName}`);
    //     deploymentData[topLevelName] = existingDeployments[topLevelName];
    // }

    // ChainedProof
    const chainedProofName = "ChainedProofV2";
    const chainedProofBytecode = getContractBytecode(`contracts/${chainedProofName}.sol/${chainedProofName}`);
    if (needsRedeployment(chainedProofName, chainedProofBytecode, existingDeployments, existingBytecodeMap)) {
        // ChainedProofV2 takes two verifier addresses; both are the opening proof verifier.
        const chainedProof = await deployContract(
            chainedProofName,
            `contracts/${chainedProofName}.sol:${chainedProofName}`,
            wallet,
            gasPrice,
            nonce,
            verifierAddresses["opening_proof"],
            verifierAddresses["opening_proof"]
        );
        deploymentData[chainedProof.name] = {
            address: chainedProof.address,
            abi: chainedProof.abi
        };
        bytecodeMap[chainedProof.name] = chainedProof.bytecode;
        // Save state after successful deployment
        saveDeploymentState(chainId.toString(), deploymentData, bytecodeMap);
    } else if (!existingDeployments[chainedProofName].abi || existingDeployments[chainedProofName].abi.length === 0) {
        existingDeployments[chainedProofName].abi = getContractABI(`contracts/${chainedProofName}.sol/${chainedProofName}`);
        deploymentData[chainedProofName] = existingDeployments[chainedProofName];
        // Save state after updating ABI
        saveDeploymentState(chainId.toString(), deploymentData, bytecodeMap);
    }

    // // KeccakTreeEntry
    // const keccakTreeEntryName = "KeccakTreeEntry";
    // const keccakTreeEntryBytecode = getContractBytecode(`contracts/${keccakTreeEntryName}.sol/${keccakTreeEntryName}`);
    // if (needsRedeployment(keccakTreeEntryName, keccakTreeEntryBytecode, existingDeployments)) {
    //     const keccakTreeEntry = await deployContract(keccakTreeEntryName, `contracts/${keccakTreeEntryName}.sol:${keccakTreeEntryName}`, wallet, gasPrice);
    //     deploymentData[keccakTreeEntry.name] = {
    //         address: keccakTreeEntry.address,
    //         bytecode: keccakTreeEntry.bytecode,
    //         abi: keccakTreeEntry.abi
    //     };
    // } else if (!existingDeployments[keccakTreeEntryName].abi || existingDeployments[keccakTreeEntryName].abi.length === 0) {
    //     existingDeployments[keccakTreeEntryName].abi = getContractABI(`contracts/${keccakTreeEntryName}.sol/${keccakTreeEntryName}`);
    //     deploymentData[keccakTreeEntryName] = existingDeployments[keccakTreeEntryName];
    // }

    // // GreaterOrEqualThen
    // const greaterOrEqualThenName = "GreaterOrEqualThen";
    // const greaterOrEqualThenBytecode = getContractBytecode(`contracts/${greaterOrEqualThenName}.sol/${greaterOrEqualThenName}`);
    // if (needsRedeployment(greaterOrEqualThenName, greaterOrEqualThenBytecode, existingDeployments)) {
    //     const greaterOrEqualThen = await deployContract(greaterOrEqualThenName, `contracts/${greaterOrEqualThenName}.sol:${greaterOrEqualThenName}`, wallet, gasPrice);
    //     deploymentData[greaterOrEqualThen.name] = {
    //         address: greaterOrEqualThen.address,
    //         bytecode: greaterOrEqualThen.bytecode,
    //         abi: greaterOrEqualThen.abi
    //     };
    // } else if (!existingDeployments[greaterOrEqualThenName].abi || existingDeployments[greaterOrEqualThenName].abi.length === 0) {
    //     existingDeployments[greaterOrEqualThenName].abi = getContractABI(`contracts/${greaterOrEqualThenName}.sol/${greaterOrEqualThenName}`);
    //     deploymentData[greaterOrEqualThenName] = existingDeployments[greaterOrEqualThenName];
    // }

    // //SmallerThan
    // const smallerThanName = "SmallerThan";
    // const smallerThanBytecode = getContractBytecode(`contracts/${smallerThanName}.sol/${smallerThanName}`);
    // if (needsRedeployment(smallerThanName, smallerThanBytecode, existingDeployments)) {
    //     const smallerThan = await deployContract(smallerThanName, `contracts/${smallerThanName}.sol:${smallerThanName}`, wallet, gasPrice);
    //     deploymentData[smallerThan.name] = {
    //         address: smallerThan.address,
    //         bytecode: smallerThan.bytecode,
    //         abi: smallerThan.abi
    //     };
    // } else if (!existingDeployments[smallerThanName].abi || existingDeployments[smallerThanName].abi.length === 0) {
    //     existingDeployments[smallerThanName].abi = getContractABI(`contracts/${smallerThanName}.sol/${smallerThanName}`);
    //     deploymentData[smallerThanName] = existingDeployments[smallerThanName];
    // }

    // //EqualTo
    // const equalToName = "EqualTo";
    // const equalToBytecode = getContractBytecode(`contracts/${equalToName}.sol/${equalToName}`);
    // if (needsRedeployment(equalToName, equalToBytecode, existingDeployments)) {
    //     const equalTo = await deployContract(equalToName, `contracts/${equalToName}.sol:${equalToName}`, wallet, gasPrice);
    //     deploymentData[equalTo.name] = {
    //         address: equalTo.address,
    //         bytecode: equalTo.bytecode,
    //         abi: equalTo.abi
    //     };
    // } else if (!existingDeployments[equalToName].abi || existingDeployments[equalToName].abi.length === 0) {
    //     existingDeployments[equalToName].abi = getContractABI(`contracts/${equalToName}.sol/${equalToName}`);
    //     deploymentData[equalToName] = existingDeployments[equalToName];
    // }

    // //NotEqualTo
    // const notEqualToName = "NotEqualTo";
    // const notEqualToBytecode = getContractBytecode(`contracts/${notEqualToName}.sol/${notEqualToName}`);
    // if (needsRedeployment(notEqualToName, notEqualToBytecode, existingDeployments)) {
    //     const notEqualTo = await deployContract(notEqualToName, `contracts/${notEqualToName}.sol:${notEqualToName}`, wallet, gasPrice);
    //     deploymentData[notEqualTo.name] = {
    //         address: notEqualTo.address,
    //         bytecode: notEqualTo.bytecode,
    //         abi: notEqualTo.abi
    //     };
    // } else if (!existingDeployments[notEqualToName].abi || existingDeployments[notEqualToName].abi.length === 0) {
    //     existingDeployments[notEqualToName].abi = getContractABI(`contracts/${notEqualToName}.sol/${notEqualToName}`);
    //     deploymentData[notEqualToName] = existingDeployments[notEqualToName];
    // }

    // Convert back to simpler format for display
    const displayData: { [name: string]: string } = {};
    for (const [name, data] of Object.entries(deploymentData)) {
        displayData[name] = data.address;
    }
    console.log(JSON.stringify(displayData, null, 2));

    // Final save to ensure everything is persisted (though it should already be saved)
    saveDeploymentState(chainId.toString(), deploymentData, bytecodeMap);
    console.log(`\nFinal deployment state saved.`);
}

main().catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
