import { Request, Response } from 'express';
import { Processor, isPublicRequest, types } from '@nihilium-pq/core';
import { buildEvidenceMeta } from '../evidence/helpers';
import { QuorumNotMetError, EvidenceStoreError } from '../evidence';

type SealRequest = types.SealRequest;
type UnsealRequest = types.UnsealRequest;

function sendError(res: Response, error: unknown): void {
  // The key service in an enclave decides for itself and says why: pass its verdict on. The usual
  // one is `condition_does_not_hold` (409) for a request that is valid at the latest block but not
  // yet at the finalized block the enclave looks at; the client asks again a few minutes later.
  if (error instanceof Error && error.name === 'EnclaveError') {
    const e = error as Error & { status?: number; code?: string };
    const status = e.status && e.status >= 400 && e.status < 600 ? e.status : 502;
    res.status(status).json({ error: e.code ?? 'key_service_error', message: e.message });
    return;
  }
  if (error instanceof QuorumNotMetError) {
    res.status(503).json(error.toJSON());
    return;
  }
  if (error instanceof EvidenceStoreError) {
    res.status(503).json({ error: 'evidence_store_error', message: error.message });
    return;
  }
  console.error('Error processing data:', error);
  res.status(500).json({ error: 'Internal server error' });
}

/**
 * Who this processor is. Informational: a client must take the hybrid verifying key from a source
 * it trusts (the registry, or an attestation), not from the processor it is about to check.
 */
export const identity = async (req: Request, res: Response): Promise<void> => {
  try {
    const processor: Processor = req.app.locals.processor;
    const [id, chain_id] = await Promise.all([processor.identity(), processor.get_chain_id()]);
    res.json({ result: {
        processor_id: id.processor_id,
        hybrid_verifying_key: id.hybrid_verifying_key,
        hybrid_key_id: id.hybrid_key_id,
        chain_id: chain_id.toString(),
        chained_proof_address: processor.config.chained_proof,
        opening_verifier_address: processor.config.opening_verifier,
    } });
  } catch (error) {
    sendError(res, error);
  }
}

/**
 * Sealing. The package and both signatures are stored before the answer leaves: the commitment
 * signature makes the stake liable for this package, so the operator keeps a record of having
 * issued it. Nothing in the record is secret (the one-time private keys in it are wrapped).
 */
export const request_seal = async (req: Request, res: Response): Promise<void> => {
  try {
    const data: SealRequest = req.body;
    const processor: Processor = req.app.locals.processor;
    const evidenceStore = req.app.locals.evidenceStore;
    const seal_response = await processor.process_seal_request(data);
    await evidenceStore.persist({
      op: 'seal',
      request: data,
      response: seal_response,
      meta: await buildEvidenceMeta(processor, seal_response.body),
    });
    res.status(200).json(seal_response);
  } catch (error) {
    sendError(res, error);
  }
};

/**
 * Unsealing. Carries no payment and no authorisation: the conditions are the only gate.
 *
 * Order matters. The request is verified, then stored, and only then are keys released. The
 * stored request is the operator's defence if the release is later challenged as early: it shows
 * the conditions that held. A release without a stored request must not happen, so a failed write
 * stops here with 503 and nothing is released. Released keys are never stored.
 *
 * The keys are released only to the reply key of the request, and only if the request's condition
 * path was proven for that key: `verify_unseal_request` refuses a path that names another one. So
 * a request that this service, or anyone in front of it, has seen cannot be sent again with a
 * reply key of their own, as long as its path has a step only its requester could produce.
 *
 * A request without a reply key asks for a release in the clear. That is answered on-chain, in a
 * forced execution (`Processor.release_for_chain`), never over this endpoint.
 */
export const request_unseal = async (req: Request, res: Response): Promise<void> => {
  const processor: Processor = req.app.locals.processor;
  const evidenceStore = req.app.locals.evidenceStore;
  const data: UnsealRequest = req.body;
  let inClear: boolean;
  try {
    inClear = isPublicRequest(data);
  } catch {
    res.status(400).json({ error: 'unseal_request_refused', message: 'The reply key is not valid hex' });
    return;
  }
  if (inClear) {
    res.status(400).json({
      error: 'unseal_request_refused',
      message: 'A request for a release in the clear is answered on-chain, in a forced execution, not here',
    });
    return;
  }
  let request_hash: string;
  try {
    request_hash = await processor.verify_unseal_request(data);
  } catch (error) {
    // Not valid: the conditions do not hold, or the request is not for a package of this processor.
    console.warn('Unseal request refused:', error instanceof Error ? error.message : error);
    res.status(400).json({ error: 'unseal_request_refused', message: error instanceof Error ? error.message : String(error) });
    return;
  }
  try {
    const meta = await buildEvidenceMeta(processor, data.body, request_hash);
    await evidenceStore.persist({ op: 'unseal', request: data, response: { request_hash }, meta });
    const unseal_response = await processor.release(data, request_hash);
    try {
      // What was signed, not what was released: the receipt names the keys only by their hash.
      await evidenceStore.persist({
        op: 'release',
        request: { request_hash },
        response: { keys_hash: unseal_response.keys_hash, receipt_signature: unseal_response.receipt_signature },
        meta,
      });
    } catch (error) {
      // The keys are released; withholding the answer would only make the client ask again.
      console.error('Release receipt could not be stored:', error);
    }
    res.status(200).json(unseal_response);
  } catch (error) {
    sendError(res, error);
  }
};
