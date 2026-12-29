// Runs one seal and unseal through both wasm builds (the Node build and the inlined web build)
// and checks the EIP-712 digests against ethers.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { randomBytes } from "node:crypto";

const require = createRequire(import.meta.url);
const { TypedDataEncoder, getBytes, hexlify } = require("ethers");

const CHAIN = 11155111n;
const fill = (b) => new Uint8Array(32).fill(b);
const concat = (list) => Uint8Array.from(list.flatMap((a) => Array.from(a)));
const same = (a, b) => assert.equal(hexlify(a), hexlify(b));

function roundTrip(seal, label) {
  const n = 3;
  const processors = Array.from({ length: n }, (_, i) => ({
    keys: new seal.ProcessorKeys(fill(10 + i), fill(50 + i)),
    id: new Uint8Array(20).fill(i + 1),
    openings: { rvPre: randomBytes(32), unsealRoot: fill(150 + i), metadataRoot: fill(7) },
  }));

  // sealing
  const packages = processors.map((p) => {
    const c = seal.commitments(p.openings.rvPre, p.openings.unsealRoot, p.openings.metadataRoot);
    const pkg = p.keys.createPackage(CHAIN, p.id, c);
    seal.verifyPackage(p.keys.verifyingKey(), pkg.body, pkg.signature);
    assert.equal(pkg.body.length, 1915);
    assert.equal(pkg.wrapped.length, 146);
    assert.equal(pkg.signature.length, 4759);
    const fields = new seal.PackageFields(pkg.body);
    assert.equal(fields.chainId, CHAIN);
    same(fields.processorId, p.id);
    same(fields.commitments, c);
    return { body: pkg.body, wrapped: pkg.wrapped, signature: pkg.signature, hash: fields.hash, nonce: fields.nonce };
  });
  assert.throws(() => seal.verifyPackage(processors[1].keys.verifyingKey(), packages[0].body, packages[0].signature));

  const bodies = concat(packages.map((p) => p.body));
  const vaultSeed = randomBytes(32);
  const access = Uint16Array.from([2, 0, 1, 2, 1, 2]); // {0,1} or {1,2}
  const ciphertext = seal.sealEncrypt(bodies, access, vaultSeed);
  assert.deepEqual(Array.from(seal.sealAccessStructure(ciphertext)), Array.from(access));
  assert.equal(seal.sealId(ciphertext).length, 32);

  // unsealing
  const requestHash = randomBytes(32);
  const released = processors.map((p, i) => {
    const reply = seal.replyKeygen();
    const [replySecret, replyPublic] = [reply.slice(0, 130), reply.slice(130)];
    const o = p.openings;
    assert.throws(() => p.keys.openRequest(packages[i].body, packages[i].wrapped, o.rvPre, fill(1), o.metadataRoot));
    const opened = p.keys.openRequest(packages[i].body, packages[i].wrapped, o.rvPre, o.unsealRoot, o.metadataRoot);
    same(opened.packageHash, packages[i].hash);
    same(opened.revealValue, seal.revealValue(o.rvPre, packages[i].nonce));
    assert.equal(opened.revealValue[0], 0, "the reveal value is below 2^248");
    same(opened.metadataRootHash, seal.metadataRootHash(o.metadataRoot));
    // the opening step carries the requester: the last three of its ten inputs depend on the reply key
    const inputs = opened.openingInputs(replyPublic);
    assert.equal(inputs.length, 320);
    same(inputs, seal.openingInputs(packages[i].body, o.rvPre, o.unsealRoot, o.metadataRoot, replyPublic));
    same(inputs.slice(0, 32), opened.revealValue);
    same(inputs.slice(224, 256), seal.requesterKeyHash(replyPublic));
    const inClear = opened.openingInputs(new Uint8Array(0));
    same(inClear.slice(0, 224), inputs.slice(0, 224));
    same(inClear.slice(224, 256), seal.requesterPublic());
    same(seal.requesterKeyHash(new Uint8Array(0)), seal.requesterPublic());
    assert.notEqual(hexlify(inClear.slice(224)), hexlify(inputs.slice(224)));
    if (i === 0) {
      // an empty reply key releases in the clear
      const again = p.keys.openRequest(packages[i].body, packages[i].wrapped, o.rvPre, o.unsealRoot, o.metadataRoot);
      const clear = again.release(new Uint8Array(0), requestHash);
      assert.equal(clear.clear, true);
      assert.equal(seal.checkReleased(clear.reply, packages[i].body), 3);
    }
    const release = opened.release(replyPublic, requestHash);
    assert.equal(release.clear, false);
    assert.throws(() => opened.release(replyPublic, requestHash), "a request releases once");
    const keys = seal.openReply(replySecret, packages[i].body, requestHash, release.reply);
    assert.equal(seal.checkReleased(keys, packages[i].body), 3);
    assert.equal(seal.checkReleased(keys, packages[(i + 1) % n].body), 0);
    same(seal.keysHash(keys), release.keysHash);
    return keys;
  });
  const pick = (ix) => [Uint16Array.from(ix), concat(ix.map((i) => released[i]))];
  same(seal.recoverVaultSeed(ciphertext, bodies, ...pick([0, 1])), vaultSeed);
  same(seal.recoverVaultSeed(ciphertext, bodies, ...pick([1, 2])), vaultSeed);
  assert.throws(() => seal.recoverVaultSeed(ciphertext, bodies, ...pick([0, 2])), /qualifying subset/);
  assert.throws(() => seal.recoverVaultSeed(ciphertext, bodies, Uint16Array.from([0, 1]), concat([released[0], released[0]])), /processor 1/);

  // vault
  const text = new TextEncoder().encode("payload");
  same(seal.payloadDecrypt(vaultSeed, seal.payloadEncrypt(vaultSeed, text)), text);
  const depositKey = seal.depositPublicKey(vaultSeed);
  same(seal.depositDecrypt(vaultSeed, seal.depositEncrypt(depositKey, text)), text);
  assert.throws(() => seal.depositDecrypt(fill(9), seal.depositEncrypt(depositKey, text)));

  // EIP-712 digests against ethers
  const domain = { name: "Nihilium", version: "0.6", chainId: CHAIN };
  const b32 = { type: "bytes32" };
  same(
    seal.packageDigest(CHAIN, packages[0].hash),
    getBytes(TypedDataEncoder.hash(domain, { SealPackage: [{ name: "packageHash", ...b32 }] }, { packageHash: packages[0].hash })),
  );
  const keysHash = seal.keysHash(released[0]);
  same(
    seal.receiptDigest(CHAIN, packages[0].hash, keysHash, requestHash),
    getBytes(
      TypedDataEncoder.hash(
        domain,
        { ReleaseReceipt: [{ name: "packageHash", ...b32 }, { name: "keysHash", ...b32 }, { name: "requestHash", ...b32 }] },
        { packageHash: packages[0].hash, keysHash, requestHash },
      ),
    ),
  );
  console.log(`${label}: seal, unseal, vault and digests ok`);
}

roundTrip(require("../pkg-node/nihilium_seal_wasm.cjs"), "node build");
roundTrip(await import("../pkg-web/inline.js"), "inlined web build");
