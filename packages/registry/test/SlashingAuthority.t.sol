// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
pragma experimental ABIEncoderV2;

import {Test} from "forge-std/Test.sol";
import {ChainedProofV2} from "@nihilium/core/contracts/ChainedProofV2.sol";
import {OpeningVerifier} from "@nihilium/core/contracts/proofs/OpeningVerifier.sol";
import {IVerifier} from "@nihilium/core/contracts/Interfaces.sol";
import {ProcessorRegistry} from "../contracts/src/ProcessorRegistry.sol";
import {ConditionVerifierRegistry} from "../contracts/src/ConditionVerifierRegistry.sol";
import {SlashingAuthority} from "../contracts/src/SlashingAuthority.sol";
import {ConditionRole, ConditionKind} from "../contracts/src/Interfaces.sol";

contract AlwaysTrue is IVerifier {
    function verify(bytes calldata, bytes32[] calldata) external pure returns (bool) {
        return true;
    }
}

contract AlwaysFalse is IVerifier {
    function verify(bytes calldata, bytes32[] calldata) external pure returns (bool) {
        return false;
    }
}

/// @notice The three slashing cases end to end, with stake that really moves.
///
/// Key material is real: the package body, its one-time P-521 and ML-KEM-1024 public keys and
/// the matching private keys come from the vectors of the Rust crate `nihilium-seal`
/// (apps/tee-verifier/crates/seal-crypto/tests/vectors/protocol.json). The test rewrites the
/// body's chain id, processor id and commitments, and signs it with a test key, since only the
/// EIP-712 commitment signature is checked on-chain.
contract SlashingAuthorityTest is Test {
    uint256 internal constant WINDOW = 3 days;
    uint256 internal constant EARLY_BOND = 0.2 ether;
    uint256 internal constant FORCED_BOND = 0.3 ether;
    uint256 internal constant STAKE = 10 ether;

    bytes32 private constant TAG_RV = keccak256("NIHILIUM-v0.6/rv");
    bytes32 private constant TAG_ROOT = keccak256("NIHILIUM-v0.6/root");
    bytes32 private constant TAG_META = keccak256("NIHILIUM-v0.6/meta");
    bytes32 private constant TAG_REVEAL = keccak256("NIHILIUM-v0.6/reveal");
    bytes32 private constant TAG_METADATA_ROOT_HASH = keccak256("NIHILIUM-v0.6/metadata-root-hash");
    bytes32 private constant TAG_BOUND_RV = keccak256("NIHILIUM-v0.6/bound-rv");
    bytes32 private constant TAG_BOUND_META = keccak256("NIHILIUM-v0.6/bound-meta");
    /// The requester value of a path proven for a release in the clear.
    bytes32 private constant REQUESTER_PUBLIC = bytes32(uint256(keccak256("NIHILIUM-v0.6/requester/public")) >> 8);
    /// The hash of some requester's reply key: any value below 2^248.
    bytes32 private constant SOME_REQUESTER = bytes32(uint256(keccak256("a reply key")) >> 8);

    ChainedProofV2 internal chainedProof;
    OpeningVerifier internal opening;
    AlwaysTrue internal alwaysTrue;
    AlwaysFalse internal alwaysFalse;
    ProcessorRegistry internal registry;
    SlashingAuthority internal authority;

    address internal committee = makeAddr("committee");
    address internal rewards = makeAddr("rewards");
    address internal claimant = makeAddr("claimant");
    uint256 internal processorKey = 0xA11CE;
    address internal processor;

    // from the crate vectors
    string internal vectors;
    bytes internal vectorBody;
    bytes internal x; // P-521 scalar, 66 bytes
    bytes32 internal d; // ML-KEM seed
    bytes32 internal z;

    // openings of the test package, and the tree its unseal root commits to
    bytes32 internal rvPre = keccak256("rv pre");
    bytes32 internal metadataRoot = keccak256("metadata root");
    bytes32 internal sibling0 = keccak256("another path");
    bytes32 internal sibling1 = keccak256("the other half of the tree");
    uint256 internal constant LEAF_INDEX = 1; // right child at level 0, left at level 1

    bytes internal body;
    bytes internal commitment;
    bytes32 internal packageHash;

    function setUp() public {
        processor = vm.addr(processorKey);
        vectors = vm.readFile("../../apps/tee-verifier/crates/seal-crypto/tests/vectors/protocol.json");
        vectorBody = vm.parseJsonBytes(vectors, ".processors[0].package_body");
        x = vm.parseJsonBytes(vectors, ".processors[0].released_x");
        d = vm.parseJsonBytes32(vectors, ".processors[0].released_d");
        z = vm.parseJsonBytes32(vectors, ".processors[0].released_z");

        opening = new OpeningVerifier();
        alwaysTrue = new AlwaysTrue();
        alwaysFalse = new AlwaysFalse();
        chainedProof = new ChainedProofV2(address(opening), address(opening));
        registry = new ProcessorRegistry(committee, rewards, committee);
        authority = new SlashingAuthority(
            address(chainedProof),
            address(opening),
            address(0),
            address(registry),
            // deployed from their artifacts: they have their own compiler profile
            deployCode("P521.sol:P521KeyCheck"),
            deployCode("MLKEM1024.sol:MLKEM1024KeyCheck"),
            WINDOW,
            EARLY_BOND,
            FORCED_BOND
        );
        vm.prank(committee);
        registry.setSlashingAuthority(address(authority));

        vm.deal(processor, 100 ether);
        vm.deal(claimant, 100 ether);
        vm.startPrank(processor);
        registry.register(7 days, "p", "d", "http://p", "");
        registry.addStake{value: STAKE}(address(0), STAKE);
        vm.stopPrank();

        (body, commitment) = _package(_unsealRoot(_goodPathHash()), processorKey);
        packageHash = keccak256(body);
    }

    // ------------------------------------------------------------------ helpers

    /// The vector's package with this chain, this processor and commitments to the test openings.
    function _package(bytes32 unsealRoot, uint256 signer) internal view returns (bytes memory b, bytes memory sig) {
        b = vectorBody;
        _put(b, 2, bytes32(block.chainid));
        address id = vm.addr(processorKey);
        for (uint256 i = 0; i < 20; i++) {
            b[34 + i] = bytes20(id)[i];
        }
        _put(b, 1787, keccak256(abi.encodePacked(TAG_RV, rvPre)));
        _put(b, 1819, keccak256(abi.encodePacked(TAG_ROOT, unsealRoot, rvPre)));
        _put(b, 1851, keccak256(abi.encodePacked(TAG_META, metadataRoot, rvPre)));
        sig = _sign(signer, authority.packageDigest(keccak256(b)));
    }

    function _put(bytes memory b, uint256 offset, bytes32 word) internal pure {
        for (uint256 i = 0; i < 32; i++) {
            b[offset + i] = word[i];
        }
    }

    function _sign(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _nonce() internal view returns (bytes32 n) {
        bytes memory b = vectorBody;
        assembly {
            n := mload(add(add(b, 32), 1883))
        }
    }

    /// The hash of the path [opening step, one more step on `second`], as ChainedProofV2 chains it.
    function _pathHash(address second, bool secondMustHold) internal view returns (bytes32 h) {
        h = keccak256(abi.encodePacked(address(opening)));
        h = keccak256(abi.encodePacked(h, address(opening), true)); // prepare
        h = keccak256(abi.encodePacked(h, address(opening), uint256(0))); // verify, mask 0
        h = keccak256(abi.encodePacked(h, second, secondMustHold));
        h = keccak256(abi.encodePacked(h, second, uint256(0)));
    }

    function _goodPathHash() internal view returns (bytes32) {
        return _pathHash(address(alwaysTrue), true);
    }

    function _unsealRoot(bytes32 leaf) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(keccak256(abi.encodePacked(sibling0, leaf)), sibling1));
    }

    function _proof() internal view returns (bytes32[] memory p) {
        p = new bytes32[](2);
        p[0] = sibling0;
        p[1] = sibling1;
    }

    /// The opening step of a path proven for a release in the clear, which every kind of case accepts.
    function _openingInputs(bytes memory b, bytes32 unsealRoot, bytes32 preimage) internal view returns (bytes32[] memory) {
        return _openingInputsFor(b, unsealRoot, preimage, REQUESTER_PUBLIC);
    }

    function _openingInputsFor(bytes memory b, bytes32 unsealRoot, bytes32 preimage, bytes32 requester)
        internal
        view
        returns (bytes32[] memory in_)
    {
        in_ = new bytes32[](12);
        in_[0] = bytes32(uint256(uint160(address(opening))));
        in_[1] = bytes32(uint256(1));
        in_[2] = bytes32(uint256(keccak256(abi.encodePacked(TAG_REVEAL, preimage, _nonce()))) >> 8);
        in_[3] = unsealRoot;
        in_[4] = bytes32(uint256(keccak256(abi.encodePacked(TAG_METADATA_ROOT_HASH, metadataRoot))) >> 8);
        bytes32 cRv;
        bytes32 cRoot;
        bytes32 cMeta;
        assembly {
            cRv := mload(add(add(b, 32), 1787))
            cRoot := mload(add(add(b, 32), 1819))
            cMeta := mload(add(add(b, 32), 1851))
        }
        in_[5] = cRv;
        in_[6] = cRoot;
        in_[7] = cMeta;
        in_[8] = _nonce();
        in_[9] = requester;
        in_[10] = bytes32(uint256(keccak256(abi.encodePacked(TAG_BOUND_RV, in_[2], requester))) >> 8);
        in_[11] = bytes32(uint256(keccak256(abi.encodePacked(TAG_BOUND_META, in_[4], requester))) >> 8);
    }

    /// The public inputs of the proof itself: a replay's inputs without the verifier and the flag.
    function _tail(bytes32[] memory in_) internal pure returns (bytes32[] memory out) {
        out = new bytes32[](in_.length - 2);
        for (uint256 i = 0; i < out.length; i++) {
            out[i] = in_[i + 2];
        }
    }

    function _one(uint256 v) internal pure returns (bytes32[] memory a) {
        a = new bytes32[](1);
        a[0] = bytes32(v);
    }

    function _prepare(address verifier, bool mustHold) internal pure returns (bytes32[] memory a) {
        a = new bytes32[](3);
        a[0] = bytes32(uint256(uint160(verifier)));
        a[1] = bytes32(uint256(mustHold ? 1 : 0));
        a[2] = bytes32(0); // ChainedProofV2 wants at least one public input per proof
    }

    /// Replays the good path as `prover` and concludes.
    function _replayGoodPath(uint256 caseId, address prover) internal {
        _replayGoodPathFor(caseId, prover, REQUESTER_PUBLIC);
    }

    /// The good path of a request made for `requester`.
    function _replayGoodPathFor(uint256 caseId, address prover, bytes32 requester) internal {
        bytes32 root = _unsealRoot(_goodPathHash());
        vm.startPrank(prover);
        authority.replay(
            caseId, "prepare_next_proof", abi.encodePacked(rvPre, root, metadataRoot), _openingInputsFor(body, root, rvPre, requester)
        );
        authority.replay(caseId, "chain_proof_verify", "", _one(0));
        authority.replay(caseId, "prepare_next_proof", "", _prepare(address(alwaysTrue), true));
        authority.replay(caseId, "chain_proof_verify", "", _one(0));
        authority.concludeReplay(caseId, _proof(), LEAF_INDEX);
        vm.stopPrank();
    }

    function _released(bytes memory scalar, bytes32 seed) internal view returns (bytes memory) {
        return abi.encodePacked(scalar, seed, z);
    }

    function _receipt(uint256 signer, bytes memory released, bytes32 requestHash) internal view returns (bytes memory) {
        return _sign(signer, authority.receiptDigest(packageHash, keccak256(released), requestHash));
    }

    function _flipLast(bytes memory b) internal pure returns (bytes memory out) {
        out = bytes.concat(b);
        out[out.length - 1] = bytes1(uint8(out[out.length - 1]) ^ 1);
    }

    function _status(uint256 caseId) internal view returns (SlashingAuthority.CaseStatus) {
        return authority.getCase(caseId).status;
    }

    // ------------------------------------------------------------------ digests

    function test_digestsMatchTheRustCrate() public {
        vm.chainId(vm.parseJsonUint(vectors, ".chain_id"));
        bytes32 hash = vm.parseJsonBytes32(vectors, ".processors[0].package_hash");
        assertEq(keccak256(vectorBody), hash, "package hash");
        assertEq(authority.packageDigest(hash), vm.parseJsonBytes32(vectors, ".processors[0].package_digest"), "package digest");
        assertEq(
            authority.receiptDigest(
                hash, vm.parseJsonBytes32(vectors, ".processors[0].keys_hash"), vm.parseJsonBytes32(vectors, ".request_hash")
            ),
            vm.parseJsonBytes32(vectors, ".processors[0].receipt_digest"),
            "receipt digest"
        );
        // the receipt names the released keys by the hash of x || d || z
        assertEq(keccak256(abi.encodePacked(x, d, z)), vm.parseJsonBytes32(vectors, ".processors[0].keys_hash"), "keys hash");
    }

    // ------------------------------------------------------------------ wrong release

    function test_wrongRelease_curveHalf_takesTheStake() public {
        bytes memory released = _released(_flipLast(x), d);
        bytes32 requestHash = keccak256("request");
        authority.reportWrongRelease(body, commitment, requestHash, _receipt(processorKey, released, requestHash), released, false);

        assertTrue(authority.condemned(processor));
        assertEq(rewards.balance, 0);
        authority.slash(processor, address(0));
        assertEq(rewards.balance, STAKE, "the whole stake goes to the reward recipient");
        assertEq(registry.stakes(processor, address(0)), 0);
        assertFalse(registry.isActive(processor));
        assertGt(registry.getProcessorInfo(processor).slashedAt, 0);
    }

    function test_wrongRelease_latticeHalf() public {
        bytes memory released = _released(x, d ^ bytes32(uint256(1)));
        bytes32 requestHash = keccak256("request");
        bytes memory receipt = _receipt(processorKey, released, requestHash);
        // the P-521 half is right, so naming it proves nothing
        vm.expectRevert("SlashingAuthority: the released key matches the package");
        authority.reportWrongRelease(body, commitment, requestHash, receipt, released, false);
        authority.reportWrongRelease(body, commitment, requestHash, receipt, released, true);
        assertTrue(authority.condemned(processor));
    }

    function test_wrongRelease_honestReceiptIsNoEvidence() public {
        bytes memory released = _released(x, d);
        bytes32 requestHash = keccak256("request");
        bytes memory receipt = _receipt(processorKey, released, requestHash);
        vm.expectRevert("SlashingAuthority: the released key matches the package");
        authority.reportWrongRelease(body, commitment, requestHash, receipt, released, false);
        vm.expectRevert("SlashingAuthority: the released key matches the package");
        authority.reportWrongRelease(body, commitment, requestHash, receipt, released, true);
        assertFalse(authority.condemned(processor));
        vm.expectRevert("SlashingAuthority: processor is not condemned");
        authority.slash(processor, address(0));
    }

    function test_wrongRelease_needsTheProcessorsOwnSignatures() public {
        bytes memory released = _released(_flipLast(x), d);
        bytes32 requestHash = keccak256("request");
        // a receipt signed by someone else
        bytes memory forged = _receipt(0xBAD, released, requestHash);
        vm.expectRevert("SlashingAuthority: receipt not signed by the processor");
        authority.reportWrongRelease(body, commitment, requestHash, forged, released, false);
        // a receipt for another request
        bytes memory receipt = _receipt(processorKey, released, requestHash);
        vm.expectRevert("SlashingAuthority: receipt not signed by the processor");
        authority.reportWrongRelease(body, commitment, keccak256("other request"), receipt, released, false);
        // a receipt for other key material than what is shown
        vm.expectRevert("SlashingAuthority: receipt not signed by the processor");
        authority.reportWrongRelease(body, commitment, requestHash, receipt, _released(x, d), false);
        // a package the processor did not commit to
        (bytes memory otherBody, bytes memory otherSig) = _package(keccak256("root"), 0xBAD);
        vm.expectRevert("SlashingAuthority: package not signed by the processor it names");
        authority.reportWrongRelease(otherBody, otherSig, requestHash, receipt, released, false);
        // a body changed after signing
        bytes memory changed = bytes.concat(body);
        changed[100] = bytes1(uint8(changed[100]) ^ 1);
        vm.expectRevert("SlashingAuthority: package not signed by the processor it names");
        authority.reportWrongRelease(changed, commitment, requestHash, receipt, released, false);
        assertFalse(authority.condemned(processor));
    }

    function test_packageOfAnotherChainOrUnknownProcessorIsRefused() public {
        bytes memory released = _released(_flipLast(x), d);
        bytes memory receipt = _receipt(processorKey, released, bytes32(0));
        vm.chainId(1);
        vm.expectRevert("SlashingAuthority: package of another chain");
        authority.reportWrongRelease(body, commitment, bytes32(0), receipt, released, false);
        vm.chainId(31337);

        // an identity that never registered
        uint256 stranger = 0x5712A46E12;
        bytes memory b = bytes.concat(body);
        for (uint256 i = 0; i < 20; i++) {
            b[34 + i] = bytes20(vm.addr(stranger))[i];
        }
        bytes memory sig = _sign(stranger, authority.packageDigest(keccak256(b)));
        vm.expectRevert("SlashingAuthority: unknown processor");
        authority.reportWrongRelease(b, sig, bytes32(0), receipt, released, false);

        vm.expectRevert("SlashingAuthority: bad package length");
        authority.reportWrongRelease(hex"0001", commitment, bytes32(0), receipt, released, false);
    }

    // ------------------------------------------------------------------ early release

    function test_earlyRelease_undefended_takesTheStakeAndReturnsTheBond() public {
        // the processor has part of its stake on the way out
        vm.prank(processor);
        registry.signalStakeRemoval(address(0), 4 ether);

        vm.prank(claimant);
        uint256 caseId = authority.claimEarlyRelease{value: EARLY_BOND}(body, commitment, x, false);
        assertEq(uint256(_status(caseId)), uint256(SlashingAuthority.CaseStatus.REPLAYING));
        assertEq(authority.getCase(caseId).prover, processor);

        vm.expectRevert("SlashingAuthority: the deadline has not passed");
        authority.closeExpired(caseId);

        // The grace period of the removal ends, and nobody has closed the case for a long time:
        // the stake is still held.
        vm.warp(block.timestamp + 90 days);
        vm.prank(processor);
        vm.expectRevert("ProcessorRegistry: stake is held for an open case");
        registry.finalizeStakeRemoval(address(0));

        authority.closeExpired(caseId);
        assertEq(uint256(_status(caseId)), uint256(SlashingAuthority.CaseStatus.CONDEMNED));
        assertTrue(authority.condemned(processor));
        assertEq(authority.owed(claimant), EARLY_BOND);
        vm.prank(claimant);
        authority.withdraw();
        assertEq(claimant.balance, 100 ether);

        authority.slash(processor, address(0));
        assertEq(rewards.balance, STAKE, "active stake and the pending removal");
    }

    function test_earlyRelease_byTheLatticeKey() public {
        vm.prank(claimant);
        uint256 caseId = authority.claimEarlyRelease{value: EARLY_BOND}(body, commitment, abi.encodePacked(d), true);
        assertEq(uint256(_status(caseId)), uint256(SlashingAuthority.CaseStatus.REPLAYING));
    }

    function test_earlyRelease_needsARealKeyAndTheBond() public {
        vm.startPrank(claimant);
        vm.expectRevert("SlashingAuthority: not a private key of this package");
        authority.claimEarlyRelease{value: EARLY_BOND}(body, commitment, _flipLast(x), false);
        vm.expectRevert("SlashingAuthority: not a private key of this package");
        authority.claimEarlyRelease{value: EARLY_BOND}(body, commitment, abi.encodePacked(d ^ bytes32(uint256(1))), true);
        vm.expectRevert("SlashingAuthority: wrong bond");
        authority.claimEarlyRelease{value: EARLY_BOND - 1}(body, commitment, x, false);
        vm.expectRevert("SlashingAuthority: bad scalar length");
        authority.claimEarlyRelease{value: EARLY_BOND}(body, commitment, abi.encodePacked(d), false);
        authority.claimEarlyRelease{value: EARLY_BOND}(body, commitment, x, false);
        vm.expectRevert("SlashingAuthority: a case on this package is open");
        authority.claimEarlyRelease{value: EARLY_BOND}(body, commitment, x, false);
        vm.stopPrank();
    }

    function test_earlyRelease_defended_theClaimantPays() public {
        vm.prank(claimant);
        uint256 caseId = authority.claimEarlyRelease{value: EARLY_BOND}(body, commitment, x, false);

        _replayGoodPath(caseId, processor);

        assertEq(uint256(_status(caseId)), uint256(SlashingAuthority.CaseStatus.DISMISSED));
        assertFalse(authority.condemned(processor));
        assertEq(authority.owed(processor), EARLY_BOND);
        assertEq(authority.owed(claimant), 0);
        assertTrue(authority.conditionsShown(packageHash));

        // the same key cannot be used against this package again
        vm.prank(claimant);
        vm.expectRevert("SlashingAuthority: the conditions of this package were shown to hold");
        authority.claimEarlyRelease{value: EARLY_BOND}(body, commitment, x, false);

        // and the stake is free again: the hold ends with the last open case
        assertEq(authority.openCases(processor), 0);
        vm.startPrank(processor);
        registry.signalStakeRemoval(address(0), STAKE);
        vm.warp(block.timestamp + 7 days + 1);
        registry.finalizeStakeRemoval(address(0));
        vm.stopPrank();
        vm.expectRevert("SlashingAuthority: case is not open");
        authority.closeExpired(caseId);
    }

    function test_replay_mustStartWithTheOpeningStepOnThisPackage() public {
        vm.prank(claimant);
        uint256 caseId = authority.claimEarlyRelease{value: EARLY_BOND}(body, commitment, x, false);
        bytes32 root = _unsealRoot(_goodPathHash());
        bytes memory openingProof = abi.encodePacked(rvPre, root, metadataRoot);

        vm.prank(claimant);
        vm.expectRevert("SlashingAuthority: not the prover of this case");
        authority.replay(caseId, "prepare_next_proof", openingProof, _openingInputs(body, root, rvPre));

        vm.startPrank(processor);
        // another verifier first
        bytes32[] memory other = _openingInputs(body, root, rvPre);
        other[0] = bytes32(uint256(uint160(address(alwaysTrue))));
        vm.expectRevert("SlashingAuthority: the path must start with the opening step");
        authority.replay(caseId, "prepare_next_proof", openingProof, other);
        // an opening step that is allowed to fail
        bytes32[] memory mayFail = _openingInputs(body, root, rvPre);
        mayFail[1] = bytes32(0);
        vm.expectRevert("SlashingAuthority: the opening step must hold");
        authority.replay(caseId, "prepare_next_proof", openingProof, mayFail);
        // the commitments of another package
        bytes32[] memory foreign = _openingInputs(body, root, rvPre);
        foreign[6] = keccak256("another c_root");
        vm.expectRevert("SlashingAuthority: the opening step is not on this package");
        authority.replay(caseId, "prepare_next_proof", openingProof, foreign);
        // not a prepare at all
        vm.expectRevert("SlashingAuthority: the path must start with the opening step");
        authority.replay(caseId, "chain_proof_verify", "", _one(0));

        // prepared correctly; nothing may come between preparing and verifying it
        authority.replay(caseId, "prepare_next_proof", openingProof, _openingInputs(body, root, rvPre));
        bytes32[] memory overwrite = new bytes32[](2);
        overwrite[0] = bytes32(uint256(1));
        overwrite[1] = keccak256("another root");
        vm.expectRevert("SlashingAuthority: the opening step must be verified first");
        authority.replay(caseId, "static_input", "", overwrite);
        vm.stopPrank();
    }

    function test_replay_openingsThatDoNotOpenTheCommitmentsFail() public {
        vm.prank(claimant);
        uint256 caseId = authority.claimEarlyRelease{value: EARLY_BOND}(body, commitment, x, false);
        // A root the package did not commit to, with the package's own commitments in the inputs.
        bytes32 otherRoot = keccak256("a root of my choosing");
        vm.startPrank(processor);
        authority.replay(
            caseId, "prepare_next_proof", abi.encodePacked(rvPre, otherRoot, metadataRoot), _openingInputs(body, otherRoot, rvPre)
        );
        vm.expectRevert(); // the opening verifier says no, ChainedProofV2 asserts
        authority.replay(caseId, "chain_proof_verify", "", _one(0));
        vm.stopPrank();
    }

    function test_replay_aPathThatIsNotUnderTheRootDoesNotDefend() public {
        vm.prank(claimant);
        uint256 caseId = authority.claimEarlyRelease{value: EARLY_BOND}(body, commitment, x, false);
        bytes32 root = _unsealRoot(_goodPathHash());
        vm.startPrank(processor);
        // the opening step alone: it verifies, but the package is bound to a longer path
        authority.replay(caseId, "prepare_next_proof", abi.encodePacked(rvPre, root, metadataRoot), _openingInputs(body, root, rvPre));
        vm.expectRevert("SlashingAuthority: the opening step has not been verified");
        authority.concludeReplay(caseId, _proof(), LEAF_INDEX);
        authority.replay(caseId, "chain_proof_verify", "", _one(0));
        vm.expectRevert("SlashingAuthority: the path is not under the package's unseal root");
        authority.concludeReplay(caseId, _proof(), LEAF_INDEX);

        // the right path with the Merkle proof of another position
        authority.replay(caseId, "prepare_next_proof", "", _prepare(address(alwaysTrue), true));
        authority.replay(caseId, "chain_proof_verify", "", _one(0));
        vm.expectRevert("SlashingAuthority: the path is not under the package's unseal root");
        authority.concludeReplay(caseId, _proof(), 0);

        // one step too many
        authority.replay(caseId, "prepare_next_proof", "", _prepare(address(alwaysTrue), true));
        authority.replay(caseId, "chain_proof_verify", "", _one(0));
        vm.expectRevert("SlashingAuthority: the path is not under the package's unseal root");
        authority.concludeReplay(caseId, _proof(), LEAF_INDEX);

        // start over and do it right
        authority.resetReplay(caseId);
        vm.stopPrank();
        _replayGoodPath(caseId, processor);
        assertEq(uint256(_status(caseId)), uint256(SlashingAuthority.CaseStatus.DISMISSED));
    }

    function test_replay_aStepThatDoesNotVerifyStopsTheReplay() public {
        // a package bound to a path whose second step is a verifier that says no
        (bytes memory b, bytes memory sig) = _package(_unsealRoot(_pathHash(address(alwaysFalse), true)), processorKey);
        vm.prank(claimant);
        uint256 caseId = authority.claimEarlyRelease{value: EARLY_BOND}(b, sig, x, false);
        bytes32 root = _unsealRoot(_pathHash(address(alwaysFalse), true));
        vm.startPrank(processor);
        authority.replay(caseId, "prepare_next_proof", abi.encodePacked(rvPre, root, metadataRoot), _openingInputs(b, root, rvPre));
        authority.replay(caseId, "chain_proof_verify", "", _one(0));
        authority.replay(caseId, "prepare_next_proof", "", _prepare(address(alwaysFalse), true));
        vm.expectRevert();
        authority.replay(caseId, "chain_proof_verify", "", _one(0));
        vm.stopPrank();
        // no defence is possible: the conditions of this package cannot hold
        vm.warp(block.timestamp + WINDOW + 1);
        authority.closeExpired(caseId);
        assertTrue(authority.condemned(processor));
    }

    function test_replay_isClosedAfterTheDeadline() public {
        vm.prank(claimant);
        uint256 caseId = authority.claimEarlyRelease{value: EARLY_BOND}(body, commitment, x, false);
        bytes32 root = _unsealRoot(_goodPathHash());
        vm.warp(block.timestamp + WINDOW + 1);
        vm.prank(processor);
        vm.expectRevert("SlashingAuthority: past the deadline");
        authority.replay(caseId, "prepare_next_proof", abi.encodePacked(rvPre, root, metadataRoot), _openingInputs(body, root, rvPre));
    }

    // ------------------------------------------------------------------ forced execution

    function test_forcedExecution_answered_theKeysArePostedAndTheClaimantPays() public {
        vm.prank(claimant);
        uint256 caseId = authority.openForcedExecution{value: FORCED_BOND}(body, commitment);
        assertEq(authority.getCase(caseId).prover, claimant);

        // no keys are due before the request is shown to hold
        vm.prank(processor);
        vm.expectRevert("SlashingAuthority: no keys are due in this case");
        authority.postCurveKey(caseId, body, x);

        _replayGoodPath(caseId, claimant);
        assertEq(uint256(_status(caseId)), uint256(SlashingAuthority.CaseStatus.KEYS_DUE));

        vm.startPrank(processor);
        vm.expectRevert("SlashingAuthority: not the package's P-521 key");
        authority.postCurveKey(caseId, body, _flipLast(x));
        vm.expectRevert("SlashingAuthority: not the package's ML-KEM seed");
        authority.postLatticeKey(caseId, body, d ^ bytes32(uint256(1)));
        vm.expectRevert("SlashingAuthority: not the package of this case");
        authority.postCurveKey(caseId, vectorBody, x);

        vm.expectEmit(true, true, false, true);
        emit SlashingAuthority.CurveKeyPosted(caseId, packageHash, x);
        authority.postCurveKey(caseId, body, x);
        assertEq(uint256(_status(caseId)), uint256(SlashingAuthority.CaseStatus.KEYS_DUE), "one half is not an answer");
        vm.expectEmit(true, true, false, true);
        emit SlashingAuthority.LatticeKeyPosted(caseId, packageHash, d);
        authority.postLatticeKey(caseId, body, d);
        vm.stopPrank();

        assertEq(uint256(_status(caseId)), uint256(SlashingAuthority.CaseStatus.ANSWERED));
        assertFalse(authority.condemned(processor));
        assertEq(authority.owed(processor), FORCED_BOND, "the bond pays for the on-chain answer");
        // a published key is no evidence of an early release
        vm.prank(claimant);
        vm.expectRevert("SlashingAuthority: the conditions of this package were shown to hold");
        authority.claimEarlyRelease{value: EARLY_BOND}(body, commitment, x, false);
    }

    function test_forcedExecution_unanswered_takesTheStake() public {
        vm.prank(claimant);
        uint256 caseId = authority.openForcedExecution{value: FORCED_BOND}(body, commitment);
        _replayGoodPath(caseId, claimant);

        // one half posted is still a refusal
        vm.prank(processor);
        authority.postCurveKey(caseId, body, x);

        vm.expectRevert("SlashingAuthority: the deadline has not passed");
        authority.closeExpired(caseId);
        vm.warp(block.timestamp + WINDOW + 1);
        vm.prank(processor);
        vm.expectRevert("SlashingAuthority: past the deadline");
        authority.postLatticeKey(caseId, body, d);

        authority.closeExpired(caseId);
        assertEq(uint256(_status(caseId)), uint256(SlashingAuthority.CaseStatus.CONDEMNED));
        assertEq(authority.owed(claimant), FORCED_BOND);
        authority.slash(processor, address(0));
        assertEq(rewards.balance, STAKE);
    }

    function test_forcedExecution_needsAPathProvenForAReleaseInTheClear() public {
        assertEq(authority.REQUESTER_PUBLIC(), REQUESTER_PUBLIC);
        assertEq(opening.REQUESTER_PUBLIC(), REQUESTER_PUBLIC);
        vm.prank(claimant);
        uint256 caseId = authority.openForcedExecution{value: FORCED_BOND}(body, commitment);
        bytes32 root = _unsealRoot(_goodPathHash());
        bytes memory openingProof = abi.encodePacked(rvPre, root, metadataRoot);

        // A request made for a reply key: its keys go to that key only, so nobody can be made to
        // post them. This is also what stops a second party that saw such a request from forcing
        // its keys into the open.
        bytes32[] memory forAKey = _openingInputsFor(body, root, rvPre, SOME_REQUESTER);
        assertTrue(opening.verify(openingProof, _tail(forAKey)));
        vm.prank(claimant);
        vm.expectRevert("SlashingAuthority: a forced execution needs a path proven for a release in the clear");
        authority.replay(caseId, "prepare_next_proof", openingProof, forAKey);

        _replayGoodPath(caseId, claimant);
        assertEq(uint256(_status(caseId)), uint256(SlashingAuthority.CaseStatus.KEYS_DUE));
    }

    function test_earlyRelease_defendedWithTheRequestThatWasServed_whoeverItWasFor() public {
        vm.prank(claimant);
        uint256 caseId = authority.claimEarlyRelease{value: EARLY_BOND}(body, commitment, x, false);
        // the processor replays the request it served, which was made for some requester's reply key
        _replayGoodPathFor(caseId, processor, SOME_REQUESTER);
        assertEq(uint256(_status(caseId)), uint256(SlashingAuthority.CaseStatus.DISMISSED));
        assertFalse(authority.condemned(processor));
    }

    function test_forcedExecution_requestNeverShown_costsTheClaimant() public {
        vm.prank(claimant);
        uint256 caseId = authority.openForcedExecution{value: FORCED_BOND}(body, commitment);
        vm.warp(block.timestamp + WINDOW + 1);
        authority.closeExpired(caseId);
        assertEq(uint256(_status(caseId)), uint256(SlashingAuthority.CaseStatus.DISMISSED));
        assertFalse(authority.condemned(processor));
        assertEq(authority.owed(processor), FORCED_BOND);
        assertFalse(authority.conditionsShown(packageHash));
    }

    function test_forcedExecution_onlyTheClaimantReplays() public {
        vm.prank(claimant);
        uint256 caseId = authority.openForcedExecution{value: FORCED_BOND}(body, commitment);
        bytes32 root = _unsealRoot(_goodPathHash());
        vm.prank(processor);
        vm.expectRevert("SlashingAuthority: not the prover of this case");
        authority.replay(caseId, "prepare_next_proof", abi.encodePacked(rvPre, root, metadataRoot), _openingInputs(body, root, rvPre));
        vm.prank(claimant);
        vm.expectRevert("SlashingAuthority: wrong bond");
        authority.openForcedExecution{value: FORCED_BOND + 1}(body, commitment);
    }

    function test_theStakeIsHeldUntilTheLastCaseCloses() public {
        // two packages of the same processor, one case each
        (bytes memory b2, bytes memory sig2) = _package(keccak256("another root"), processorKey);
        vm.startPrank(claimant);
        uint256 first = authority.openForcedExecution{value: FORCED_BOND}(body, commitment);
        uint256 second = authority.openForcedExecution{value: FORCED_BOND}(b2, sig2);
        vm.stopPrank();
        assertEq(authority.openCases(processor), 2);
        assertEq(registry.stakeLockedUntil(processor), type(uint256).max);

        vm.warp(block.timestamp + WINDOW + 1);
        authority.closeExpired(first);
        assertEq(registry.stakeLockedUntil(processor), type(uint256).max, "one case is still open");
        authority.closeExpired(second);
        assertEq(registry.stakeLockedUntil(processor), 0);
        assertEq(authority.owed(processor), 2 * FORCED_BOND);
    }

    // ------------------------------------------------------------------ verifier registry

    function test_withAVerifierRegistry_onlyRegisteredVerifiersReplay() public {
        ConditionVerifierRegistry conditions = new ConditionVerifierRegistry(committee);
        SlashingAuthority strict = new SlashingAuthority(
            address(chainedProof), address(opening), address(conditions), address(registry),
            address(authority.p521()), address(authority.mlkem()), WINDOW, EARLY_BOND, FORCED_BOND
        );
        vm.prank(committee);
        registry.setSlashingAuthority(address(strict));

        vm.prank(claimant);
        uint256 caseId = strict.openForcedExecution{value: FORCED_BOND}(body, commitment);
        bytes32 root = _unsealRoot(_goodPathHash());
        bytes memory openingProof = abi.encodePacked(rvPre, root, metadataRoot);
        vm.prank(claimant);
        vm.expectRevert("SlashingAuthority: verifier not approved");
        strict.replay(caseId, "prepare_next_proof", openingProof, _openingInputs(body, root, rvPre));

        vm.startPrank(committee);
        conditions.register(address(opening), ConditionRole.CONDITION, ConditionKind.PURE, new address[](0), "opening", "opening step");
        vm.stopPrank();
        vm.startPrank(claimant);
        strict.replay(caseId, "prepare_next_proof", openingProof, _openingInputs(body, root, rvPre));
        strict.replay(caseId, "chain_proof_verify", "", _one(0));
        // the second step's verifier is not registered
        vm.expectRevert("SlashingAuthority: verifier not approved");
        strict.replay(caseId, "prepare_next_proof", "", _prepare(address(alwaysTrue), true));
        vm.stopPrank();
    }

    // ------------------------------------------------------------------ bonds

    function test_withdraw_paysOnlyWhatIsOwed() public {
        vm.expectRevert("SlashingAuthority: nothing owed");
        authority.withdraw();
        vm.prank(claimant);
        uint256 caseId = authority.claimEarlyRelease{value: EARLY_BOND}(body, commitment, x, false);
        _replayGoodPath(caseId, processor);
        uint256 before = processor.balance;
        vm.prank(processor);
        authority.withdraw();
        assertEq(processor.balance, before + EARLY_BOND);
        assertEq(address(authority).balance, 0);
        vm.prank(processor);
        vm.expectRevert("SlashingAuthority: nothing owed");
        authority.withdraw();
    }
}
