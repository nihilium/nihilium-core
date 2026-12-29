/**
 * SlashingClient
 *
 * TypeScript wrapper for SlashingAuthority.sol: the three ways a processor's stake is put at
 * risk, and the on-chain replay of a condition path that two of them need.
 *
 *   Wrong release     reportWrongRelease(evidence)                       one transaction
 *   Early release     claimEarlyRelease(...)  -> the processor answers with replayPath(...)
 *   Refusal           openForcedExecution(...) -> replayPath(...) -> the processor postKeys(...)
 *
 * A condition path is passed in the same shape an unseal request carries it (actions, proofs,
 * public signals, and the Merkle proof to the package's unseal root), so a stored request can be
 * replayed as it is.
 */

import {
  Contract,
  ContractTransactionResponse,
  JsonRpcProvider,
  Signer,
  Wallet,
  concat,
  getBytes,
  hexlify,
  keccak256,
  toBeHex,
  toUtf8Bytes,
  zeroPadValue,
} from "ethers";
import { rpcProvider } from "./provider";

/** Position of the requester key hash among the public signals of the opening step. */
const OPENING_REQUESTER_SIGNAL = 7;
/** The requester value of a path proven for a release in the clear (OpeningVerifier.REQUESTER_PUBLIC). */
const REQUESTER_PUBLIC = BigInt(keccak256(toUtf8Bytes("NIHILIUM-v0.6/requester/public"))) >> 8n;
import { slashingAuthorityAbi } from "./abis";

export interface SlashingClientConfig {
  /** JSON-RPC endpoint. */
  rpcEndpoint: string;
  /** Deployed SlashingAuthority contract address. */
  contractAddress: string;
  /** 0x-prefixed Ethereum private key; omit for a read-only client. */
  ethPrivateKey?: string;
  /** A signer to use instead of `ethPrivateKey` (for example one that manages nonces). */
  signer?: Signer;
}

/** A package and the processor's commitment to it. */
export interface PackageEvidence {
  /** The package body (1915 bytes, hex). */
  body: string;
  /** The processor's EIP-712 signature over the package hash. */
  commitmentSignature: string;
}

/** What `WrongReleaseError.evidence` of @nihilium-pq/core carries. */
export interface WrongReleaseEvidence {
  package_body: string;
  commitment_signature: string;
  request_hash: string;
  receipt_signature: string;
  /** The 130 released bytes: P-521 scalar (66), ML-KEM seed d (32), z (32). */
  released_keys: string;
  /** Bit 0 set: the P-521 key matches the package. Bit 1 set: the ML-KEM seed matches. */
  key_check: number;
}

/** One action of a condition path, as @nihilium-pq/core compiles it. */
export interface PathAction {
  action: string;
  params: { [key: string]: any };
}

/** A condition path with what proves it: the shape of an unseal request's path fields. */
export interface PathReplay {
  unseal_proof_actions: PathAction[];
  proofs: string[];
  public_signals: string[][];
  unseal_root_proof: { path_elements: string[]; path_indices: number[] };
}

export type CaseKind = "early_release" | "forced_execution";
export type CaseStatus = "none" | "replaying" | "keys_due" | "dismissed" | "answered" | "condemned";

export interface SlashingCase {
  id: bigint;
  kind: CaseKind;
  status: CaseStatus;
  processor: string;
  claimant: string;
  /** Who replays the condition path: the processor (early release) or the claimant (forced execution). */
  prover: string;
  packageHash: string;
  unsealRoot: string;
  steps: bigint;
  deadline: bigint;
  bond: bigint;
  curveKeyPosted: boolean;
  latticeKeyPosted: boolean;
}

const STATUSES: CaseStatus[] = ["none", "replaying", "keys_due", "dismissed", "answered", "condemned"];
const word = (v: bigint | number | string) => zeroPadValue(toBeHex(BigInt(v)), 32);

/** The arguments `SlashingAuthority.replay` takes for one action of a path. */
export function encodeReplayAction(
  action: PathAction,
  proof: string,
  publicSignals: string[],
): { rawBytes: string; publicInputs: string[] } {
  const p = action.params;
  switch (action.action) {
    case "prepare_next_proof":
      return {
        rawBytes: proof,
        publicInputs: [word(p.verifier_address), word(p.verifier_must_be_true ? 1 : 0), ...publicSignals.map(word)],
      };
    case "static_input":
      return { rawBytes: "0x", publicInputs: [word(p.public_input_index), word(p.value)] };
    case "pass_signal":
      return {
        rawBytes: "0x",
        publicInputs: [...p.public_input_indexes.map(word), ...p.output_signal_indexes.map(word)],
      };
    case "chain_proof_verify":
      return { rawBytes: "0x", publicInputs: [word(p.mask)] };
    case "validate_data_root":
      return { rawBytes: "0x", publicInputs: [word(p.address), word(p.output_signal_index)] };
    default:
      throw new Error(`SlashingClient: unknown path action "${action.action}"`);
  }
}

export class SlashingClient {
  private readonly provider: JsonRpcProvider;
  private readonly contract: Contract;
  private readonly canWrite: boolean;

  constructor(config: SlashingClientConfig) {
    this.provider = rpcProvider(config.rpcEndpoint);
    const runner = config.signer ?? (config.ethPrivateKey ? new Wallet(config.ethPrivateKey, this.provider) : undefined);
    this.canWrite = runner !== undefined;
    this.contract = new Contract(config.contractAddress, slashingAuthorityAbi, runner ?? this.provider);
  }

  private async send(tx: Promise<ContractTransactionResponse>): Promise<void> {
    if (!this.canWrite) throw new Error("SlashingClient: read-only (no key or signer configured)");
    await (await tx).wait();
  }

  // -------------------------------------------------------------------------
  // Wrong release
  // -------------------------------------------------------------------------

  /**
   * Report a processor that signed a receipt for keys which are not its package's. Takes the
   * evidence a client collects when it meets one (`WrongReleaseError.evidence`). The half that is
   * shown to be wrong is the first one that fails the client's check.
   */
  async reportWrongRelease(evidence: WrongReleaseEvidence): Promise<void> {
    if (evidence.key_check === 3) {
      throw new Error("SlashingClient: these released keys match the package; there is nothing to report");
    }
    const lattice = (evidence.key_check & 1) === 1; // the P-521 half is right, so the lattice half is the wrong one
    await this.send(this.contract.reportWrongRelease(
      evidence.package_body, evidence.commitment_signature, evidence.request_hash,
      evidence.receipt_signature, evidence.released_keys, lattice,
    ));
  }

  // -------------------------------------------------------------------------
  // Early release
  // -------------------------------------------------------------------------

  /**
   * Claim that a private key of a package is out without its conditions having held. Posts the
   * early-release bond. `key` is the P-521 scalar (66 bytes) or, with `lattice`, the ML-KEM seed d.
   * @returns the id of the case the processor now has to answer
   */
  async claimEarlyRelease(pkg: PackageEvidence, key: string, lattice: boolean): Promise<bigint> {
    const bond = await this.contract.earlyReleaseBond() as bigint;
    await this.send(this.contract.claimEarlyRelease(pkg.body, pkg.commitmentSignature, key, lattice, { value: bond }));
    return this.openCaseOf(pkg.body);
  }

  // -------------------------------------------------------------------------
  // Forced execution
  // -------------------------------------------------------------------------

  /**
   * Start a forced execution against a processor that does not answer an unseal request. Posts
   * the forced-execution bond. The caller then replays its condition path (`replayPath`).
   *
   * The path must be one proven for a release in the clear: the keys end up on-chain, readable
   * by everyone, and a processor can only post keys for a request that asked for that.
   */
  async openForcedExecution(pkg: PackageEvidence): Promise<bigint> {
    const bond = await this.contract.forcedExecutionBond() as bigint;
    await this.send(this.contract.openForcedExecution(pkg.body, pkg.commitmentSignature, { value: bond }));
    return this.openCaseOf(pkg.body);
  }

  /**
   * The processor's answer in a forced execution: post the package's one-time private keys.
   * `released` is the 130 bytes a release carries (P-521 scalar, then the seed halves d and z);
   * the scalar and d go on-chain.
   */
  async postKeys(caseId: bigint, body: string, released: string): Promise<void> {
    const bytes = getBytes(released);
    if (bytes.length !== 130) throw new Error("SlashingClient: released key material is 130 bytes");
    await this.send(this.contract.postCurveKey(caseId, body, hexlify(bytes.slice(0, 66))));
    await this.send(this.contract.postLatticeKey(caseId, body, hexlify(bytes.slice(66, 98))));
  }

  /**
   * The keys posted in a forced execution, in the 130-byte form a client's recovery takes, or
   * null while one of them is missing. The second seed half is not posted and is returned as
   * zeros: it does not affect the decapsulation of a valid ciphertext.
   */
  async postedKeys(caseId: bigint): Promise<string | null> {
    const curve = await this.contract.queryFilter(this.contract.filters.CurveKeyPosted(caseId));
    const lattice = await this.contract.queryFilter(this.contract.filters.LatticeKeyPosted(caseId));
    if (curve.length === 0 || lattice.length === 0) return null;
    const x = (curve[0] as any).args.x as string;
    const d = (lattice[0] as any).args.d as string;
    return concat([x, d, zeroPadValue("0x", 32)]);
  }

  // -------------------------------------------------------------------------
  // Replay
  // -------------------------------------------------------------------------

  /**
   * Replay a condition path in a case, one transaction per action, and conclude with the Merkle
   * proof to the package's unseal root. The caller must be the case's prover. Each proof is
   * verified on-chain in the block its transaction lands in.
   */
  async replayPath(caseId: bigint, path: PathReplay): Promise<void> {
    if (path.proofs.length !== path.public_signals.length) {
      throw new Error("SlashingClient: one list of public signals per proof is required");
    }
    // Checked here before anything is sent: the contract refuses it in the first action.
    if ((await this.getCase(caseId)).kind === "forced_execution"
      && BigInt(path.public_signals[0]?.[OPENING_REQUESTER_SIGNAL] ?? 0) !== REQUESTER_PUBLIC) {
      throw new Error("SlashingClient: a forced execution needs a path proven for a release in the clear. "
        + "The keys of a request made for a reply key go to that key only; build the request again for a "
        + "release in the clear (NihiliumUnsealingClient.build_unseal_request with { public: true }).");
    }
    let proofIndex = -1;
    for (const action of path.unseal_proof_actions) {
      if (action.action === "prepare_next_proof") proofIndex += 1;
      const { rawBytes, publicInputs } = encodeReplayAction(
        action, path.proofs[proofIndex] ?? "0x", path.public_signals[proofIndex] ?? []);
      await this.send(this.contract.replay(caseId, action.action, rawBytes, publicInputs));
    }
    const leafIndex = path.unseal_root_proof.path_indices
      .reduce((acc, bit, level) => acc | (BigInt(bit) << BigInt(level)), 0n);
    await this.send(this.contract.concludeReplay(caseId, path.unseal_root_proof.path_elements.map(word), leafIndex));
  }

  /** Start the replay of a case over (prover only). The deadline does not move. */
  async resetReplay(caseId: bigint): Promise<void> {
    await this.send(this.contract.resetReplay(caseId));
  }

  // -------------------------------------------------------------------------
  // Closing
  // -------------------------------------------------------------------------

  /** Close a case whose deadline passed without the answer that was due. Anyone may. */
  async closeExpired(caseId: bigint): Promise<void> {
    await this.send(this.contract.closeExpired(caseId));
  }

  /** Take all stake a condemned processor holds in `token` (zero address: ETH). Anyone may. */
  async slash(processor: string, token: string): Promise<void> {
    await this.send(this.contract.slash(processor, token));
  }

  /** Collect bonds owed to the configured account. */
  async withdraw(): Promise<void> {
    await this.send(this.contract.withdraw());
  }

  // -------------------------------------------------------------------------
  // Views
  // -------------------------------------------------------------------------

  async isCondemned(processor: string): Promise<boolean> {
    return await this.contract.condemned(processor) as boolean;
  }

  async owed(account: string): Promise<bigint> {
    return await this.contract.owed(account) as bigint;
  }

  /** The id of the open case on a package; throws if there is none. */
  async openCaseOf(body: string): Promise<bigint> {
    const id = await this.contract.openCaseOf(keccak256(body)) as bigint;
    if (id === 0n) throw new Error("SlashingClient: no open case on this package");
    return id;
  }

  async getCase(caseId: bigint): Promise<SlashingCase> {
    const c = await this.contract.getCase(caseId);
    return {
      id: caseId,
      kind: Number(c.kind) === 0 ? "early_release" : "forced_execution",
      status: STATUSES[Number(c.status)],
      processor: c.processor,
      claimant: c.claimant,
      prover: c.prover,
      packageHash: c.packageHash,
      unsealRoot: c.unsealRoot,
      steps: c.steps,
      deadline: c.deadline,
      bond: c.bond,
      curveKeyPosted: c.curveKeyPosted,
      latticeKeyPosted: c.latticeKeyPosted,
    };
  }
}
