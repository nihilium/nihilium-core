/**
 * The order in which the unseal endpoint does things, which is what makes the evidence store a
 * defence: verify, store the request, release, store the receipt. And what it must never do:
 * release without a stored request, or store released keys.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { identity, request_seal, request_unseal } from './processor';
import { QuorumNotMetError } from '../evidence';

const BODY = '0x' + '11'.repeat(1915);
const REQUEST_HASH = '0x' + 'aa'.repeat(32);

type Call = { what: string; arg?: any };

function setup(opts: { verify?: () => Promise<string>; persist?: (input: any) => Promise<void>; release?: () => Promise<any> } = {}) {
  const calls: Call[] = [];
  const processor = {
    identity: async () => ({ processor_id: '0xP', hybrid_verifying_key: '0xkey', hybrid_key_id: '0xid' }),
    get_chain_id: async () => 31337n,
    config: { chained_proof: '0xC', opening_verifier: '0xO' },
    process_seal_request: async (request: any) => {
      calls.push({ what: 'seal', arg: request });
      return { body: BODY, wrapped: '0x22', hybrid_signature: '0x33', commitment_signature: '0x44' };
    },
    verify_unseal_request: async (request: any) => {
      calls.push({ what: 'verify', arg: request });
      return opts.verify ? opts.verify() : REQUEST_HASH;
    },
    release: async (request: any, requestHash: string) => {
      calls.push({ what: 'release', arg: requestHash });
      return opts.release ? opts.release() : { reply: '0xsecretreply', keys_hash: '0xkeyshash', receipt_signature: '0xreceipt' };
    },
  };
  const evidenceStore = {
    persist: async (input: any) => {
      calls.push({ what: `persist:${input.op}`, arg: input });
      if (opts.persist) await opts.persist(input);
    },
  };
  const res: any = {
    statusCode: 0,
    body: undefined as any,
    status(code: number) { this.statusCode = code; return this; },
    json(body: any) { this.body = body; if (!this.statusCode) this.statusCode = 200; return this; },
  };
  const req = (body: any): any => ({ body, app: { locals: { processor, evidenceStore } } });
  return { calls, res, req, order: () => calls.map((c) => c.what) };
}

const unsealRequest = { body: BODY, wrapped: '0x22', openings: {}, reply_key: '0x55', unseal_proof_actions: [], proofs: [], public_signals: [], unseal_root_proof: { path_elements: [], path_indices: [] } };

test('unseal: verifies, stores the request, releases, then stores the receipt', async () => {
  const s = setup();
  await request_unseal(s.req(unsealRequest), s.res);
  assert.deepEqual(s.order(), ['verify', 'persist:unseal', 'release', 'persist:release']);
  assert.equal(s.res.statusCode, 200);
  assert.equal(s.res.body.reply, '0xsecretreply');

  const stored = s.calls.find((c) => c.what === 'persist:unseal')!.arg;
  assert.deepEqual(stored.request, unsealRequest);
  assert.equal(stored.response.request_hash, REQUEST_HASH);
  assert.equal(stored.meta.requestHash, REQUEST_HASH);
  assert.equal(stored.meta.processorId, '0xP');
  assert.match(stored.meta.packageHash, /^0x[0-9a-f]{64}$/);
});

test('unseal: the released keys are never stored, only the receipt', async () => {
  const s = setup();
  await request_unseal(s.req(unsealRequest), s.res);
  const everything = JSON.stringify(s.calls.filter((c) => c.what.startsWith('persist')).map((c) => c.arg));
  assert.ok(!everything.includes('0xsecretreply'), 'the reply must not reach the evidence store');
  const receipt = s.calls.find((c) => c.what === 'persist:release')!.arg;
  assert.deepEqual(receipt.response, { keys_hash: '0xkeyshash', receipt_signature: '0xreceipt' });
});

test('unseal: a request that does not hold is refused with 400 and leaves no trace', async () => {
  const s = setup({ verify: async () => { throw new Error('The condition path is not under the committed unseal root'); } });
  await request_unseal(s.req(unsealRequest), s.res);
  assert.deepEqual(s.order(), ['verify']);
  assert.equal(s.res.statusCode, 400);
  assert.equal(s.res.body.error, 'unseal_request_refused');
  assert.match(s.res.body.message, /not under the committed unseal root/);
});

test('unseal: a request for a release in the clear is refused before anything else happens', async () => {
  // Such a request has no reply key. Its keys would leave this service unencrypted; that is
  // only for a forced execution, where they are posted on-chain.
  for (const reply_key of ['0x', 'not hex']) {
    const s = setup();
    await request_unseal(s.req({ ...unsealRequest, reply_key }), s.res);
    assert.deepEqual(s.order(), [], reply_key);
    assert.equal(s.res.statusCode, 400);
    assert.equal(s.res.body.error, 'unseal_request_refused');
  }
});

test('unseal: no release when the request cannot be stored', async () => {
  const s = setup({ persist: async () => { throw new QuorumNotMetError(3, 5, 1, []); } });
  await request_unseal(s.req(unsealRequest), s.res);
  assert.deepEqual(s.order(), ['verify', 'persist:unseal']);
  assert.equal(s.res.statusCode, 503);
  assert.equal(s.res.body.error, 'evidence_quorum_not_met');
});

test('unseal: a receipt that cannot be stored does not withhold the answer', async () => {
  const s = setup({ persist: async (input) => { if (input.op === 'release') throw new Error('disk full'); } });
  await request_unseal(s.req(unsealRequest), s.res);
  assert.deepEqual(s.order(), ['verify', 'persist:unseal', 'release', 'persist:release']);
  assert.equal(s.res.statusCode, 200);
});

test('unseal: a key service failure after the request was stored gives 500, not a release', async () => {
  const s = setup({ release: async () => { throw new Error('wasm trap'); } });
  await request_unseal(s.req(unsealRequest), s.res);
  assert.deepEqual(s.order(), ['verify', 'persist:unseal', 'release']);
  assert.equal(s.res.statusCode, 500);
  assert.equal(s.res.body.reply, undefined);
});

test('unseal: an enclave key service that refuses is passed on with its reason', async () => {
  // e.g. the block that made the request valid is not final yet
  const refusal = Object.assign(new Error('Enclave key service: the path does not hold (condition_does_not_hold)'),
    { name: 'EnclaveError', status: 409, code: 'condition_does_not_hold' });
  const s = setup({ release: async () => { throw refusal; } });
  await request_unseal(s.req(unsealRequest), s.res);
  assert.deepEqual(s.order(), ['verify', 'persist:unseal', 'release']);
  assert.equal(s.res.statusCode, 409);
  assert.equal(s.res.body.error, 'condition_does_not_hold');
});

test('seal: the package is stored before it is returned, and not returned if it cannot be stored', async () => {
  const ok = setup();
  await request_seal(ok.req({ version: 1, commitments: '0x00' }), ok.res);
  assert.deepEqual(ok.order(), ['seal', 'persist:seal']);
  assert.equal(ok.res.statusCode, 200);
  assert.equal(ok.res.body.commitment_signature, '0x44');

  const failing = setup({ persist: async () => { throw new QuorumNotMetError(1, 1, 0, []); } });
  await request_seal(failing.req({ version: 1, commitments: '0x00' }), failing.res);
  assert.equal(failing.res.statusCode, 503);
  assert.equal(failing.res.body.commitment_signature, undefined);
});

test('identity: reports the staked identity, the hybrid key and the pinned contracts', async () => {
  const s = setup();
  await identity(s.req(undefined), s.res);
  assert.deepEqual(s.res.body.result, {
    processor_id: '0xP', hybrid_verifying_key: '0xkey', hybrid_key_id: '0xid', chain_id: '31337',
    chained_proof_address: '0xC', opening_verifier_address: '0xO',
  });
});
