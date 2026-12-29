// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./IVerifier.sol";

/// @title OpeningVerifier
/// @notice The first step of every unseal chain. The requester reveals the three values that a
/// seal package committed to, and this contract checks that they open the commitments. The step
/// also carries the hash of the key the requester wants the released keys encrypted to.
/// @dev Pure: no state, no proof system. It replaces the zero-knowledge opening proof.
///
/// `proof` is the opening, 96 bytes: `rvPre || unsealRoot || metadataRoot`.
///
/// `publicInputs`, in order:
///   0. the reveal value `RV`: Keccak("reveal", rvPre, nonce) cut to 248 bits. This is the value
///      that must be in the datastream; later steps take it from here.
///   1. the unseal root: the Merkle root over the condition paths the package is bound to
///   2. the metadata root hash, also 248 bits
///   3. `c_rv`, 4. `c_root`, 5. `c_meta`: the commitments in the package
///   6. the package nonce
///   7. the requester key hash: Keccak("requester", reply key) cut to 248 bits, or the reserved
///      value `REQUESTER_PUBLIC` for a release in the clear. Created per unseal request.
///   8. the bound reveal value: Keccak("bound-rv", input 0, input 7) cut to 248 bits
///   9. the bound metadata root hash: Keccak("bound-meta", input 2, input 7) cut to 248 bits
///
/// A processor checks inputs 3 to 6 against its own signed package, and input 7 against the reply
/// key of the request: it releases keys to that key only.
///
/// Input 7 is not checked here against anything: this contract never sees the reply key, and
/// anyone who knows the openings can compute this step for a key of their own. What ties a
/// condition path to one requester is a later step that takes input 7, 8 or 9 as one of its own
/// inputs and cannot be redone by someone else: a proof with a secret witness, or a signature.
/// Inputs 8 and 9 exist for steps with a single slot to tie a value to: 8 names this package and
/// this requester, 9 this seal (every package of a seal has the same metadata root) and this
/// requester.
///
/// Inputs 0, 2, 7, 8 and 9 are 248 bits so that they fit the field of any proof system a later
/// step uses.
///
/// The domain tags are the Keccak-256 hashes of the labels in the Rust crate `nihilium-seal`.
contract OpeningVerifier is IVerifier {
    bytes32 private constant TAG_RV = keccak256("NIHILIUM-v0.6/rv");
    bytes32 private constant TAG_ROOT = keccak256("NIHILIUM-v0.6/root");
    bytes32 private constant TAG_META = keccak256("NIHILIUM-v0.6/meta");
    bytes32 private constant TAG_REVEAL = keccak256("NIHILIUM-v0.6/reveal");
    bytes32 private constant TAG_METADATA_ROOT_HASH = keccak256("NIHILIUM-v0.6/metadata-root-hash");
    bytes32 private constant TAG_BOUND_RV = keccak256("NIHILIUM-v0.6/bound-rv");
    bytes32 private constant TAG_BOUND_META = keccak256("NIHILIUM-v0.6/bound-meta");

    /// The requester key hash that asks for a release in the clear.
    bytes32 public constant REQUESTER_PUBLIC = bytes32(uint256(keccak256("NIHILIUM-v0.6/requester/public")) >> 8);

    function verify(bytes calldata proof, bytes32[] calldata publicInputs) external pure returns (bool) {
        if (proof.length != 96 || publicInputs.length != 10) return false;
        bytes32 rvPre = bytes32(proof[0:32]);
        bytes32 unsealRoot = bytes32(proof[32:64]);
        bytes32 metadataRoot = bytes32(proof[64:96]);
        bytes32 requester = publicInputs[7];
        return publicInputs[0] == _to248(keccak256(abi.encodePacked(TAG_REVEAL, rvPre, publicInputs[6])))
            && publicInputs[1] == unsealRoot
            && publicInputs[2] == _to248(keccak256(abi.encodePacked(TAG_METADATA_ROOT_HASH, metadataRoot)))
            && publicInputs[3] == keccak256(abi.encodePacked(TAG_RV, rvPre))
            && publicInputs[4] == keccak256(abi.encodePacked(TAG_ROOT, unsealRoot, rvPre))
            && publicInputs[5] == keccak256(abi.encodePacked(TAG_META, metadataRoot, rvPre))
            && uint256(requester) >> 248 == 0
            && publicInputs[8] == _to248(keccak256(abi.encodePacked(TAG_BOUND_RV, publicInputs[0], requester)))
            && publicInputs[9] == _to248(keccak256(abi.encodePacked(TAG_BOUND_META, publicInputs[2], requester)));
    }

    function _to248(bytes32 value) private pure returns (bytes32) {
        return bytes32(uint256(value) >> 8);
    }
}
