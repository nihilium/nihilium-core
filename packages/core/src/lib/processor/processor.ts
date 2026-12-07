import { cryptoTools } from '@nihilium/zkp-circuits';
import { hexToBytes } from '@noble/hashes/utils';
import { Signer } from 'ethers';

import { SingleSealRequest, SingleSealRequestResponse, SingleUnsealRequest, SingleSealUnsealRequestResponse } from '../../types/protocol/common';
import { GenericVerifyCollection } from '../unseal_conditions/generic_verify_collection';
import { toPaddedHex } from '../utils';

type Point = cryptoTools.Point;

/** Opening-proof public signal indices (see circom-circuits/circuits/nihilium_core.circom). */
const SIG = {
  UNSEAL_ROOT: 1,
  HASH_CT_EPHEMERAL: 3,
  HASH_CT_POINTS: 4,
  SIGNING_KEY: 5,
  HE_KEY: 7,
} as const;

const toDec = (v: bigint) => v.toString();
const pad16 = (xs: string[]) => [...xs, ...Array(16).fill('0')].slice(0, 16) as SingleSealRequestResponse['cyphertexts'];

/**
 * A processor: holds a Schnorr signing key and an ElGamal (HE) key, both on Bandersnatch.
 *
 * Seal: encrypts a fresh random share to its own HE key and signs (ciphertext, share·G, the client's
 * commitments, a random value). Unseal: decrypts the ciphertext a verified opening proof commits to.
 */
export class Processor {
  private signing: cryptoTools.Keypair;
  private he: cryptoTools.Keypair;
  private chained_proof_address: string;
  private forced_opening_address: string;
  private signer: Signer;

  /**
   * @param signingSecret hex secret (>= 16 bytes) the signing key is derived from
   * @param heSecret hex secret (>= 16 bytes) the HE key is derived from
   */
  constructor(signingSecret: string,
    heSecret: string,
    chained_proof_address: string,
    forced_opening_address: string,
    signer: Signer
  ) {
    this.signing = cryptoTools.deriveKeypair(signingSecret, 'signing');
    this.he = cryptoTools.deriveKeypair(heSecret, 'he');
    this.chained_proof_address = chained_proof_address;
    this.forced_opening_address = forced_opening_address;
    this.signer = signer;
  }

  async get_chain_id(): Promise<bigint> {
    const network = await this.signer.provider!.getNetwork();
    return network.chainId;
  }

  get_chained_proof_address(): string {
    return this.chained_proof_address;
  }

  get_forced_opening_address(): string {
    return this.forced_opening_address;
  }

  /** Builds the discrete-log table used to decode decrypted chunks, so the first unseal does not pay for it. */
  async initialize(): Promise<void> {
    cryptoTools.prepareDlogSolver();
  }

  async get_public_keys(): Promise<{ signing_public_key: [string, string], he_public_key: [string, string] }> {
    return {
      signing_public_key: this.signing.pubKey.map(toDec) as [string, string],
      he_public_key: this.he.pubKey.map(toDec) as [string, string],
    };
  }

  //TODO: should also be in an SGX/TEE environment
  async process_unseal_request(request: SingleUnsealRequest): Promise<SingleSealUnsealRequestResponse> {
    const opening = request.public_signals[0].map(s => BigInt(s));
    // The ciphertext to decrypt must be the one the opening proof commits to, under this processor's keys;
    // otherwise any verified chain would turn the processor into a decryption oracle for arbitrary ciphertexts.
    const ciphertext = cryptoTools.ciphertextFromFlat(request.cyphertexts, request.empheral_keys);
    const hashes = cryptoTools.hashTools.hashCiphertext(ciphertext);
    if (hashes.points !== opening[SIG.HASH_CT_POINTS] || hashes.ephemeral !== opening[SIG.HASH_CT_EPHEMERAL]) {
      throw new Error('Ciphertext does not match the opening proof');
    }
    const samePoint = (p: Point, i: number) => p[0] === opening[i] && p[1] === opening[i + 1];
    if (!samePoint(this.signing.pubKey, SIG.SIGNING_KEY)) {
      throw new Error('Opening proof was not signed by this processor');
    }
    if (!samePoint(this.he.pubKey, SIG.HE_KEY)) {
      throw new Error("Opening proof is not encrypted to this processor's HE key");
    }

    console.time('ChainedProofVerification');
    const verification_collection = new GenericVerifyCollection([],
      this.chained_proof_address,
      this.forced_opening_address,
      request.unseal_proof_actions,
      this.signer.provider!,
      this.signer);
    await verification_collection.initialize();
    //TODO This is a temp fix, we should consider how we handle keccak hashes as inputs in circuits
    const correctedPathRoot = BigInt(request.unseal_root_proof.pathRoot) % cryptoTools.FIELD_MODULUS;
    const proofBytes = request.proofs.map(proof => hexToBytes(proof.slice(2)));
    const toCheck = await verification_collection.getUnsealRoot(true, proofBytes, request.public_signals);
    const proofs = await verification_collection.verifySolidity(false, request.data_stream_address, proofBytes, request.public_signals);
    if (toCheck !== proofs) {
      throw new Error(`Invalid chained proof: expected ${toCheck} but got ${proofs}`);
    }
    if (correctedPathRoot !== opening[SIG.UNSEAL_ROOT]) {
      throw new Error(`Invalid unseal condition root: expected ${toPaddedHex(opening[SIG.UNSEAL_ROOT])} but got ${toPaddedHex(correctedPathRoot)}`);
    }
    console.timeEnd('ChainedProofVerification');

    console.time('HEDecrypt');
    const scalar = cryptoTools.HEDecrypt(this.he.privKey, ciphertext);
    console.timeEnd('HEDecrypt');
    return { unpacked_private_scalar: scalar.toString() };
  }

  //TODO make this run in an SGX/TEE environment
  //This is probably the only function that is required to be run in an SGX/TEE environment
  //The reason to this is for operational security and secure that the randomness doesn't leave the environment
  async process_seal_request(request: SingleSealRequest): Promise<SingleSealRequestResponse> {
    const commitments: cryptoTools.SealCommitments = {
      severed: BigInt(request.hashed_reveal_value_preimage),
      metadataCommit: BigInt(request.hashed_metadata_root),
      unsealRootCommit: BigInt(request.hashed_unseal_condition_root),
    };
    for (const [k, v] of Object.entries(commitments)) {
      if (v < 0n || v >= cryptoTools.FIELD_MODULUS) throw new Error(`Seal request ${k} is not a field element`);
    }
    const share = cryptoTools.generateRandom248BitNumber();
    const original = cryptoTools.HEEncrypt(share, this.he.pubKey);
    const cpk = cryptoTools.mulBase(share);
    const random = cryptoTools.generateRandom248BitNumber();
    const signature = cryptoTools.schnorrSign(this.signing.privKey,
      cryptoTools.hashTools.sealMessage(original, cpk, commitments, random));
    const flat = cryptoTools.ciphertextToFlat(original);

    return {
      address: request.address,
      circuit_id: request.circuit_id,
      cyphertexts: pad16(flat.cyphertexts),
      empheral_keys: pad16(flat.empheral_keys),
      signature_s: signature.s.toString(),
      signature_Rx: signature.R[0].toString(),
      signature_Ry: signature.R[1].toString(),
      new_public_key: cpk.map(toDec) as [string, string],
      severed_commitment_random_value: random.toString(),
      hashed_unseal_condition_root: request.hashed_unseal_condition_root.toString(),
      hashed_metadata_root: request.hashed_metadata_root.toString(),
    };
  }
}
