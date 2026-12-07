// ChainedProofV2's Solidity dry-runs must agree with the TypeScript reference on both execution paths:
// the processor's local VM, and the network fallback it takes when a verifier calls contracts the VM does
// not hold (ZKEmailProof -> DKIM registry + RSA verifiers). The fallback used to return the hash string
// while callers read `result[0]` -- its first character, "0" -- so every ZKEmail unseal failed with
// "hash mismatch: local=0x… solidity=0" although the chain verified on-chain.
import { expect } from "chai";
import { ethers } from "hardhat";
import { ChainedProofV2, ProvingStateV2 } from "../src/lib/unseal_conditions/ChainedProofV2";

const ZERO32 = "0x" + "00".repeat(32);

describe("ChainedProofV2 dry-run: local VM and network fallback", () => {
  let chained: ChainedProofV2;
  let direct: string;     // pure verifier: runs in the local VM
  let forwarding: string; // forwards to a contract the VM never loads: network fallback
  let rejecting: string;  // forwards to a verifier that returns false

  before(async () => {
    const signer = await ethers.provider.getSigner();
    const yes = await (await ethers.getContractFactory("TestVerifyAlwaysTrue")).deploy();
    const no = await (await ethers.getContractFactory("TestVerifyAlwaysFalse")).deploy();
    const fwd = await ethers.getContractFactory("ForwardingVerifier");
    direct = await yes.getAddress();
    // A separate instance the local VM is never told about, so the forwarded call cannot run there.
    const hidden = await (await ethers.getContractFactory("TestVerifyAlwaysTrue")).deploy();
    forwarding = await (await fwd.deploy(await hidden.getAddress())).getAddress();
    rejecting = await (await fwd.deploy(await no.getAddress())).getAddress();
    const contract = await (await ethers.getContractFactory("ChainedProofV2")).deploy(direct, direct);
    const address = await contract.getAddress();
    chained = new ChainedProofV2(address, address, ethers.provider, signer);
    await chained.initializeSolidity();
  });

  const state = (verifier: string): ProvingStateV2 => ({
    current_hash: "0x3eb2f8aba4c90aeb982550afc06359136ac21d2c90a624b22e0ccaafdd640998",
    current_index: 0,
    verifier_must_be_true: true,
    outputs: [ZERO32.slice(0, -2) + "01", ZERO32.slice(0, -2) + "02"],
    prepared_public_inputs: [ZERO32.slice(0, -2) + "07", ZERO32.slice(0, -2) + "08"],
    prepared_proof: "0x1234",
    proof_verifier: verifier,
    initiator: ethers.ZeroAddress,
  });

  async function expectedHash(s: ProvingStateV2, mask: bigint): Promise<string> {
    return ChainedProofV2.hashState(await ChainedProofV2.dryrun_chain_proof_verify(s, mask, false));
  }

  it("agrees with the reference when the verifier runs in the local VM", async () => {
    const s = state(direct);
    const out = await chained.solidity_dryrun_chain_proof_verify(s, 2n, false);
    expect(ChainedProofV2.hashState(out)).to.equal(await expectedHash(s, 2n));
  });

  it("agrees with the reference when the verifier forces the network fallback", async () => {
    const s = state(forwarding);
    const out = await chained.solidity_dryrun_chain_proof_verify(s, 2n, false);
    expect(ChainedProofV2.hashState(out)).to.equal(await expectedHash(s, 2n));
  });

  it("still rejects through the fallback when the forwarded verifier says no", async () => {
    let error: unknown;
    try {
      await chained.solidity_dryrun_chain_proof_verify(state(rejecting), 2n, false);
    } catch (e) {
      error = e;
    }
    expect(String(error)).to.match(/revert|Panic|ASSERT/i);
  });
});
