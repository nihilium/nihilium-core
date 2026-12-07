// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {Poseidon2Lib} from "../lib/generated/Poseidon2Lib.sol";

/// @dev Test-only exposure of the generated Poseidon2 library.
contract Poseidon2Harness {
    function permute(uint256 a, uint256 b, uint256 c) external pure returns (uint256, uint256, uint256) {
        return Poseidon2Lib.permute(a, b, c);
    }

    function hash(uint256 domain, uint256[] calldata inputs) external pure returns (uint256) {
        return Poseidon2Lib.hash(domain, inputs);
    }

    function hashGas(uint256 domain, uint256[] calldata inputs) external view returns (uint256 out, uint256 gasUsed) {
        uint256 g = gasleft();
        out = Poseidon2Lib.hash(domain, inputs);
        gasUsed = g - gasleft();
    }
}
