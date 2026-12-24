import { keccak256 } from 'ethers';
import type { Processor } from '@nihilium-pq/core';
import type { EvidenceMeta } from './types';

/** What identifies a record: this processor, the chain, the package, and for an unseal the request. */
export async function buildEvidenceMeta(
  processor: Processor,
  packageBody: string,
  requestHash?: string,
): Promise<EvidenceMeta> {
  const [id, chainId] = await Promise.all([processor.identity(), processor.get_chain_id()]);
  const meta: EvidenceMeta = {
    chainId: String(chainId),
    processorId: id.processor_id,
    hybridKeyId: id.hybrid_key_id,
    packageHash: keccak256(packageBody),
  };
  if (requestHash) meta.requestHash = requestHash;
  return meta;
}
