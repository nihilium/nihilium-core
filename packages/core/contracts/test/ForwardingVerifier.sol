// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {IVerifier} from "../proofs/IVerifier.sol";

/// Test-only: a verifier that forwards to another contract, the way ZKEmailProof forwards to the DKIM
/// registry and the RSA verifiers. The processor's local VM loads only the verifier it is told about,
/// so a call through this one cannot run there and has to fall back to the network.
contract ForwardingVerifier is IVerifier {
    IVerifier private immutable inner;

    constructor(IVerifier _target) {
        inner = _target;
    }

    function verify(bytes calldata proof, bytes32[] calldata publicInputs) external view returns (bool) {
        return inner.verify(proof, publicInputs);
    }
}

/// Test-only: rejects everything.
contract TestVerifyAlwaysFalse is IVerifier {
    function verify(bytes calldata, bytes32[] calldata) external pure returns (bool) {
        return false;
    }
}
