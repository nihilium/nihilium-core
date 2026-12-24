// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./IVerifier.sol";

/// @title OpeningVerifier
/// @notice The first step of every unseal chain. The requester reveals the three values that a
/// seal package committed to, and this contract checks that they open the commitments.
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
///
/// A processor checks inputs 3 to 6 against its own signed package. Inputs 0 and 2 are 248 bits
/// so that they fit the field of any proof system a later step uses.
///
/// The domain tags are the Keccak-256 hashes of the labels in the Rust crate `nihilium-seal`.
contract OpeningVerifier is IVerifier {
    bytes32 private constant TAG_RV = keccak256("NIHILIUM-v0.6/rv");
    bytes32 private constant TAG_ROOT = keccak256("NIHILIUM-v0.6/root");
    bytes32 private constant TAG_META = keccak256("NIHILIUM-v0.6/meta");
    bytes32 private constant TAG_REVEAL = keccak256("NIHILIUM-v0.6/reveal");
    bytes32 private constant TAG_METADATA_ROOT_HASH = keccak256("NIHILIUM-v0.6/metadata-root-hash");

    function verify(bytes calldata proof, bytes32[] calldata publicInputs) external pure returns (bool) {
        if (proof.length != 96 || publicInputs.length != 7) return false;
        bytes32 rvPre = bytes32(proof[0:32]);
        bytes32 unsealRoot = bytes32(proof[32:64]);
        bytes32 metadataRoot = bytes32(proof[64:96]);
        return publicInputs[0] == _to248(keccak256(abi.encodePacked(TAG_REVEAL, rvPre, publicInputs[6])))
            && publicInputs[1] == unsealRoot
            && publicInputs[2] == _to248(keccak256(abi.encodePacked(TAG_METADATA_ROOT_HASH, metadataRoot)))
            && publicInputs[3] == keccak256(abi.encodePacked(TAG_RV, rvPre))
            && publicInputs[4] == keccak256(abi.encodePacked(TAG_ROOT, unsealRoot, rvPre))
            && publicInputs[5] == keccak256(abi.encodePacked(TAG_META, metadataRoot, rvPre));
    }

    function _to248(bytes32 value) private pure returns (bytes32) {
        return bytes32(uint256(value) >> 8);
    }
}
