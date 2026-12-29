// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
pragma experimental ABIEncoderV2;

import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/Strings.sol";

import "./IVerifier.sol";




/// @title VerifyECDSA
/// @notice A secp256k1 signature by a given address over a given 32-byte value.
/// @dev `proof` is the signature, 65 bytes: `r || s || v`, with `v` 27 or 28 (0 or 1 is accepted
/// and read as 27 or 28). `publicSignals[0]` is the signer's address in the low 20 bytes,
/// `publicSignals[1]` the value that was signed, as it is: no prefix is added before recovery.
///
/// In an unseal chain the signed value is passed in from an earlier step. When that is the opening
/// step's bound reveal value, the signature approves one request of one requester.
contract VerifyECDSA is IVerifier {
  /// Half the order of secp256k1. A signature with a larger `s` has a second, equally valid form;
  /// only the lower one is accepted.
  uint256 private constant HALF_ORDER = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

  function verify(bytes calldata proof, bytes32[] calldata publicSignals) external pure returns (bool) {
    require(publicSignals.length == 2, "Invalid public signals length");
    require(proof.length == 65, "Invalid signature length");

    address signerAddress = address(uint160(uint256(publicSignals[0])));
    bytes32 r = bytes32(proof[0:32]);
    bytes32 s = bytes32(proof[32:64]);
    uint8 v = uint8(proof[64]);

    // ecrecover takes 27 or 28. Signatures are also written with 0 or 1.
    if (v < 27) {
      v += 27;
    }
    if (v != 27 && v != 28) return false;
    if (uint256(s) > HALF_ORDER) return false;

    address recoveredAddress = ecrecover(publicSignals[1], v, r, s);
    return recoveredAddress != address(0) && recoveredAddress == signerAddress;
  }
}
