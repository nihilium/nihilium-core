// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

// Re-use the core IDataStream interface so DatastreamRegistry can validate
// that registered contracts expose the expected API.
import "@nihilium/core/contracts/Interfaces.sol";
import "@nihilium/core/contracts/ChainedProofV2.sol";

// ─────────────────────────────────────────────────────────────────────────────
// Processor Registry
// ─────────────────────────────────────────────────────────────────────────────

interface IProcessorRegistry {
    /// @notice Returns true if `processor` is registered and not slashed.
    function isActive(address processor) external view returns (bool);

    /// @notice Returns true if `processor` has ever registered, whatever its state now.
    function isKnown(address processor) external view returns (bool);
}

/// @notice What the slashing authority needs of the processor registry.
interface IProcessorStake is IProcessorRegistry {
    function setStakeLock(address processor, uint256 until) external;
    function slash(address processor, address token) external;
}

// ─────────────────────────────────────────────────────────────────────────────
// Datastream Registry
// ─────────────────────────────────────────────────────────────────────────────

interface IDatastreamRegistry {
    /// @notice Returns true if `operator` is registered, staked, and active.
    function isActiveOperator(address operator) external view returns (bool);

    /// @notice Returns the IDataStream contract address registered by `operator`.
    function getDatastreamContract(address operator) external view returns (address);
}

// ─────────────────────────────────────────────────────────────────────────────
// Condition Verifier Registry
// ─────────────────────────────────────────────────────────────────────────────

/// @notice How a registered contract behaves when a processor executes it.
///         PURE: reads no storage on any account. The code alone determines the result, so
///               a processor loads the bytecode once and never has to sync anything.
///         VIEW: reads storage, but only of the contracts listed as its `stateDeps`. The result
///               depends on the block it is evaluated at, so a processor must keep that storage
///               in sync (ZKPassportProof's learned verifier table, ZKEmailProof's DKIM registry).
enum ConditionKind {
    PURE,
    VIEW
}

/// @notice Why a contract is in the registry.
///         CONDITION:  may be used as the IVerifier of an unseal-condition chain step.
///         DEPENDENCY: never a condition itself, but a condition reads its storage or runs its
///                     code, so a processor must have it loaded (DKIMRegistry, the email
///                     Groth16 verifiers behind ZKEmailProof, ChainedProofV2).
enum ConditionRole {
    CONDITION,
    DEPENDENCY
}

interface IConditionVerifierRegistry {
    /// @notice Returns true if `verifier` is active with role CONDITION.
    function isRegistered(address verifier) external view returns (bool);

    /// @notice Returns true if the live bytecode of `verifier`, and of every state
    ///         dependency it declares, still matches the hashes captured at registration.
    function verifyIntegrity(address verifier) external view returns (bool);

    /// @notice PURE or VIEW, as declared at registration.
    function getKind(address verifier) external view returns (ConditionKind);

    /// @notice The contracts whose storage `verifier` reads (empty for PURE).
    function getStateDeps(address verifier) external view returns (address[] memory);
}

// ─────────────────────────────────────────────────────────────────────────────
// Key checks
// ─────────────────────────────────────────────────────────────────────────────

/// @notice Is `x` (66 bytes, big-endian) the private scalar of the P-521 point `point`
///         (133 bytes, uncompressed)? Deployed from verifiers/P521.sol.
interface IP521KeyCheck {
    function isKeyPair(bytes calldata x, bytes calldata point) external pure returns (bool);
}

/// @notice Is `ek` (1568 bytes) the ML-KEM-1024 encapsulation key generated from the seed `d`?
///         Deployed from verifiers/MLKEM1024.sol.
interface IMLKEM1024KeyCheck {
    function isKeyPair(bytes32 d, bytes calldata ek) external pure returns (bool);
}
