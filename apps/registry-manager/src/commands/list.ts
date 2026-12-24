import type { Argv } from "yargs";
import { Contract, JsonRpcProvider, ZeroAddress, isAddress } from "ethers";
import {
  ProcessorClient,
  datastreamRegistryAbi,
  registryContracts,
} from "@nihilium-pq/registry";
import type { ProcessorOnChainInfo } from "@nihilium-pq/registry";
import { getChainId, getRpcUrl } from "../config";
import {
  printException,
  printInfo,
  printProcessorListDetails,
  printRegistryStakeList,
  printSpinner,
  type RegistryStakeListRow,
} from "../ui/output";

type DatastreamInfoTuple = [string, bigint, bigint, bigint, boolean, [string, string, string, string]];
type PendingRemovalTuple = [bigint, bigint];

export const command = "list";
export const describe = "List processors and datastreams with stake and window periods, and the processor's hybrid key";

export function builder(yargs: Argv): Argv {
  return yargs.option("all", {
    alias: "a",
    type: "boolean",
    default: true,
    describe: "Include inactive operators too",
  });
}

export async function handler(argv: unknown): Promise<void> {
  const stop = printSpinner("Loading processors and datastreams…");
  try {
    const includeInactive = (argv as { all?: boolean }).all ?? true;
    const { rows, processors } = await loadRegistryStakeRows(includeInactive);
    stop();
    if (rows.length === 0) {
      printInfo("No processors or datastreams found.");
      return;
    }
    printRegistryStakeList(rows);
    // Slashing, stake hold and hybrid keys do not fit the table: one block per processor.
    for (const info of processors) printProcessorListDetails(info);
  } catch (e) {
    stop();
    printException(e);
    process.exit(1);
  }
}

async function loadRegistryStakeRows(
  includeInactive: boolean
): Promise<{ rows: RegistryStakeListRow[]; processors: ProcessorOnChainInfo[] }> {
  const chainId = getChainId();
  const rpcUrl = getRpcUrl();
  const provider = new JsonRpcProvider(rpcUrl);

  const processorAddress =
    process.env.PROCESSOR_REGISTRY_ADDRESS ?? registryContracts[chainId]?.processorRegistry;
  const datastreamAddress =
    process.env.DATASTREAM_REGISTRY_ADDRESS ?? registryContracts[chainId]?.datastreamRegistry;

  const rows: RegistryStakeListRow[] = [];
  const processors: ProcessorOnChainInfo[] = [];
  const skipReasons: string[] = [];

  if (isAddress(processorAddress) && isHexPrivateKey(process.env.PROCESSOR_PRIVATE_KEY)) {
    const loaded = await loadProcessorRows(
      processorAddress, rpcUrl, process.env.PROCESSOR_PRIVATE_KEY, includeInactive);
    rows.push(...loaded.rows);
    processors.push(...loaded.processors);
  } else {
    skipReasons.push("processor (set valid PROCESSOR_REGISTRY_ADDRESS and PROCESSOR_PRIVATE_KEY)");
  }

  // The DatastreamRegistry enumerates its operators, so listing it is read-only and
  // needs no key: only the registry address (built in per chain, or overridden).
  let datastreamListed = false;
  if (isAddress(datastreamAddress) && datastreamAddress !== ZeroAddress) {
    const datastreamContract = new Contract(datastreamAddress, datastreamRegistryAbi, provider);
    rows.push(...await loadDatastreamRows(datastreamContract, includeInactive));
    datastreamListed = true;
  } else {
    skipReasons.push(`datastream (no DatastreamRegistry for chain ${chainId}; set DATASTREAM_REGISTRY_ADDRESS)`);
  }

  if (rows.length === 0 && !datastreamListed) {
    throw new Error(`No registry could be listed; skipped: ${skipReasons.join(", ")}.`);
  }
  if (skipReasons.length > 0) {
    printInfo(`Skipping ${skipReasons.join(" and ")}.`);
  }

  return { rows, processors };
}

async function loadProcessorRows(
  registryAddress: string,
  rpcUrl: string,
  processorPrivateKey: string,
  includeInactive: boolean
): Promise<{ rows: RegistryStakeListRow[]; processors: ProcessorOnChainInfo[] }> {
  // The ProcessorRegistry does not enumerate its processors: the configured one is listed.
  const client = new ProcessorClient({
    ethPrivateKey:      processorPrivateKey,
    rpcEndpoint:        rpcUrl,
    contractAddress:    registryAddress,
    gracePeriodSeconds: 0,
    metadata:           { name: "", description: "", url: "", tor: "" },
  });
  await client.init();
  const info = await client.getOnChainInfo();
  if (!includeInactive && !info.isActive) return { rows: [], processors: [] };

  const tokens = [ZeroAddress];
  const rows: RegistryStakeListRow[] = [];

  for (const token of tokens) {
    const activeStake = await client.stake.getStake(token);
    const pending = await client.stake.getPendingRemoval(token);

    rows.push({
      kind: "Processor",
      address: info.address.toLowerCase(),
      name: info.metadata.name,
      active: info.isActive,
      gracePeriodSeconds: info.gracePeriodSeconds,
      pendingGracePeriodSeconds: info.pendingGracePeriodSeconds,
      token,
      activeStake,
      pendingRemovalAmount: pending?.amount ?? 0n,
      withdrawableAt: pending?.withdrawableAt ?? 0n,
    });
  }

  return { rows, processors: [info] };
}

function isHexPrivateKey(v: string | undefined): v is string {
  return typeof v === "string" && /^0x[0-9a-fA-F]{64}$/.test(v);
}

async function loadDatastreamRows(contract: Contract, includeInactive: boolean): Promise<RegistryStakeListRow[]> {
  const operators: string[] = await contract.getAllOperators();
  if (operators.length === 0) return [];

  const tokens = [ZeroAddress, ...await contract.getAllowedTokens() as string[]];
  const rows: RegistryStakeListRow[] = [];

  for (const operator of operators) {
    const info = await contract.getDatastreamInfo(operator) as DatastreamInfoTuple;
    const [streamContract, gracePeriodSeconds, pendingGracePeriodSeconds, , active, metadata] = info;
    if (!includeInactive && !active) continue;

    for (const token of tokens) {
      const activeStake = await contract.stakes(operator, token) as bigint;
      const pending = await contract.pendingRemovals(operator, token) as PendingRemovalTuple;
      const pendingAmount = pending[0];
      const withdrawableAt = pending[1] === 0n ? 0n : pending[1] + gracePeriodSeconds;

      rows.push({
        kind: "Datastream",
        address: operator,
        contract: streamContract,
        name: metadata[0],
        active,
        gracePeriodSeconds,
        pendingGracePeriodSeconds,
        token,
        activeStake,
        pendingRemovalAmount: pendingAmount,
        withdrawableAt,
      });
    }
  }

  return rows;
}
