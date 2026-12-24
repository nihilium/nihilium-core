// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Test-only fixtures for the Rust integration tests (tests/integration). Importing the
// real contracts here makes forge emit their artifacts under out/.
import {ChainedProofV2} from "@nihilium/core/contracts/ChainedProofV2.sol";
import {IVerifier, IDataStream} from "@nihilium/core/contracts/Interfaces.sol";
import {ValueInjection} from "@nihilium/core/contracts/proofs/ValueInjection.sol";
import {ManualChoice} from "@nihilium/core/contracts/proofs/ManualChoice.sol";
import {OpeningVerifier} from "@nihilium/core/contracts/proofs/OpeningVerifier.sol";
import {KeccakTreeEntry} from "@nihilium/core/contracts/proofs/KeccakTreeEntry.sol";
import {MerkleTreeProof} from "@nihilium/core/contracts/proofs/MerkleTreeProof.sol";
import {TopLevelMerkleProof} from "@nihilium/core/contracts/proofs/TopLevelMerkleProof.sol";
import {ConditionVerifierRegistry} from "@nihilium/registry/ConditionVerifierRegistry.sol";

/// Datastream whose known roots are set directly.
contract MockDatastream is IDataStream {
    mapping(bytes32 => bool) public known;

    function setKnown(bytes32 root) external {
        known[root] = true;
    }

    function isKnownDualRoot(bytes32 root) external view returns (bool) {
        return known[root];
    }
}

/// Exposes the one DatastreamRegistry view the verifier uses.
contract MockDatastreamRegistry {
    mapping(address => bool) public contractRegistered;

    function register(address a) external {
        contractRegistered[a] = true;
    }
}

/// Forwards to another verifier: a nested CALL (STATICCALL) the inspector must see.
contract NestedVerifier is IVerifier {
    address public immutable inner;

    constructor(address _inner) {
        inner = _inner;
    }

    function verify(bytes calldata p, bytes32[] calldata x) external view returns (bool) {
        return IVerifier(inner).verify(p, x);
    }
}

/// Runs another contract's code via DELEGATECALL.
contract DelegatingVerifier {
    address public immutable lib;

    constructor(address _lib) {
        lib = _lib;
    }

    function verify(bytes calldata p, bytes32[] calldata x) external returns (bool) {
        (bool ok, bytes memory r) =
            lib.delegatecall(abi.encodeWithSelector(IVerifier.verify.selector, p, x));
        require(ok, "delegate failed");
        return abi.decode(r, (bool));
    }
}

/// Reads EXTCODEHASH of x[0] (as an address) and accepts if it has code.
contract ExtCodeVerifier {
    function verify(bytes calldata, bytes32[] calldata x) external view returns (bool) {
        return address(uint160(uint256(x[0]))).codehash != bytes32(0);
    }
}

/// x[0] must equal blockhash(block.number - 1): exercises BLOCKHASH via EIP-2935.
contract ParentHashVerifier {
    function verify(bytes calldata, bytes32[] calldata x) external view returns (bool) {
        return x[0] == blockhash(block.number - 1);
    }
}

/// x[0] must equal block.timestamp: shows the env comes from the verified header.
contract TimestampVerifier {
    function verify(bytes calldata, bytes32[] calldata x) external view returns (bool) {
        return uint256(x[0]) == block.timestamp;
    }
}

/// Reads BLOBBASEFEE, which the evaluator refuses.
contract BlobFeeVerifier {
    function verify(bytes calldata, bytes32[] calldata x) external view returns (bool) {
        return uint256(x[0]) != block.blobbasefee + 1;
    }
}

/// Burns all gas.
contract GasBurner {
    function verify(bytes calldata, bytes32[] calldata) external view returns (bool) {
        uint256 i;
        while (true) {
            i++;
        }
        return i == 0;
    }
}
