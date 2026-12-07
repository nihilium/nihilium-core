// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {Poseidon2Lib} from "../lib/generated/Poseidon2Lib.sol";
import {NihiliumParams} from "../lib/generated/NihiliumParams.sol";
import "./IVerifier.sol";

/**
 * @title Poseidon2Verifier
 * @notice Unseal condition "the caller knows a preimage of this hash". It uses the suite's Poseidon2 sponge
 *         (HorizenLabs BLS12-381 t = 3, p2-sponge-v1, domain USER_PREIMAGE) from the generated Poseidon2Lib, so it
 *         matches nihilium-crypto and the circuits exactly.
 */
contract Poseidon2Verifier is IVerifier {
    /**
     * @param proof must be empty
     * @param publicSignals [input0, input1, input2, expectedHash]. input1 / input2 are optional: zero means absent,
     *        and input2 requires input1. All inputs must be canonical BLS12-381 Fr elements.
     * @return true iff the sponge over the present inputs equals expectedHash. Never reverts on bad input.
     */
    function verify(bytes calldata proof, bytes32[] calldata publicSignals) external pure returns (bool) {
        if (publicSignals.length != 4 || proof.length != 0) return false;
        uint256 a = uint256(publicSignals[0]);
        uint256 b = uint256(publicSignals[1]);
        uint256 c = uint256(publicSignals[2]);
        uint256 p = NihiliumParams.FIELD_MODULUS;
        if (a >= p || b >= p || c >= p) return false;
        uint256 result;
        if (b == 0 && c == 0) {
            result = Poseidon2Lib.hash1(NihiliumParams.DOMAIN_USER_PREIMAGE, a);
        } else if (b != 0 && c == 0) {
            result = Poseidon2Lib.hash2(NihiliumParams.DOMAIN_USER_PREIMAGE, a, b);
        } else if (b != 0 && c != 0) {
            result = Poseidon2Lib.hash3(NihiliumParams.DOMAIN_USER_PREIMAGE, a, b, c);
        } else {
            return false; // input2 without input1
        }
        return bytes32(result) == publicSignals[3];
    }
}
