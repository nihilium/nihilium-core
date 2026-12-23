//! Solidity ABI surface used by the verifier.
//!
//! These declarations mirror, by hand, the deployed contracts in
//! `packages/core/contracts/ChainedProofV2.sol`,
//! `packages/registry/contracts/src/ConditionVerifierRegistry.sol` and
//! `packages/registry/contracts/src/DatastreamRegistry.sol`, plus this app's own
//! `contracts/src/ImageRegistry.sol`. Only the functions the verifier calls are
//! declared. The integration tests deploy the real contracts, so any drift shows up
//! as a test failure.

use alloy_sol_types::sol;

sol! {
    /// `ProvingStateV2` from ChainedProofV2.sol (field order is ABI-significant).
    #[derive(Debug, Default, PartialEq, Eq)]
    struct ProvingStateV2 {
        bytes32 current_hash;
        uint256 current_index;
        bytes32[] outputs;
        bytes32[] prepared_public_inputs;
        bytes prepared_proof;
        bool verifier_must_be_true;
        address proof_verifier;
        address initiator;
    }

    interface IChainedProofV2 {
        function _dryrun_prepare_next_proof(ProvingStateV2 calldata state, address _verifier, bool _verifierMustBeTrue, bytes32[] calldata _publicInputs, bytes calldata _proof) external pure returns (ProvingStateV2 memory);
        function _dryrun_validate_data_root(ProvingStateV2 calldata state, address datastream, uint256 output_signal_index) external view returns (ProvingStateV2 memory);
        function _dryrun_chain_static_input(ProvingStateV2 calldata state, bytes32 value, uint256 public_input_index) external pure returns (ProvingStateV2 memory);
        function _dryrun_chain_pass_signal(ProvingStateV2 calldata state, uint256[2] calldata public_input_indexes, uint256[2] calldata output_indexes) external pure returns (ProvingStateV2 memory);
        function _dryrun_chain_proof_verify(ProvingStateV2 calldata state, uint256 mask, bool ignore_proof) external view returns (ProvingStateV2 memory);
        function hashProvingState(ProvingStateV2 calldata state) external pure returns (bytes32);
    }

    interface IConditionVerifierRegistry {
        function isRegistered(address verifier) external view returns (bool);
        function verifyIntegrity(address verifier) external view returns (bool);
        function isActive(address addr) external view returns (bool);
        function getCodeHash(address addr) external view returns (bytes32);
    }

    interface IDatastreamRegistry {
        function contractRegistered(address) external view returns (bool);
    }

    interface IImageRegistry {
        struct Image {
            bytes32 imageId;
            bytes20 sourceCommit;
            bytes32 buildManifestHash;
            bytes32 policyHash;
            uint64 proposedAt;
            uint64 activeFrom;
            uint64 revokedAt;
        }
        function isAcceptable(bytes32 imageId) external view returns (bool);
        function status(bytes32 imageId) external view returns (Image memory);
    }
}
