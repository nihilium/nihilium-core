// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title ImageRegistry
/// @notice On-chain list of acceptable TEE verifier images (spec §8).
///
///         - Adding an image is timelocked: `propose` makes it acceptable only after
///           `DELAY`, so anyone can rebuild the image and check its `imageId` first.
///         - Revocation is immediate and permanent: a revoked id never becomes acceptable
///           again, and cannot be proposed again.
///         - Not upgradeable. Role changes are two-step and timelocked by the same `DELAY`.
///
///         imageId = keccak256(abi.encode(uint8 platform, bytes mrtd, bytes rtmr0, bytes rtmr1,
///                                        bytes rtmr2, bytes32 composeHash, bytes32 policyHash))
///         One id per deployed VM configuration (RTMR0 depends on it).
contract ImageRegistry {
    struct Image {
        bytes32 imageId;
        bytes20 sourceCommit;
        bytes32 buildManifestHash;
        bytes32 policyHash;
        uint64 proposedAt;
        uint64 activeFrom;
        uint64 revokedAt;
    }

    /// @notice Timelock for adding images and for role changes, in seconds.
    uint64 public immutable DELAY;

    address public governance;
    address public guardian;

    address public pendingGovernance;
    uint64 public pendingGovernanceAt;
    address public pendingGuardian;
    uint64 public pendingGuardianAt;

    mapping(bytes32 => Image) private _images;
    bytes32[] private _ids;

    event ImageProposed(bytes32 indexed imageId, bytes20 sourceCommit, bytes32 buildManifestHash);
    event ImageActivationScheduled(bytes32 indexed imageId, bytes32 policyHash, uint64 activeFrom);
    event ImageRevoked(bytes32 indexed imageId, string reason);
    event GovernanceTransferProposed(address indexed to, uint64 executableAt);
    event GovernanceTransferred(address indexed from, address indexed to);
    event GuardianTransferProposed(address indexed to, uint64 executableAt);
    event GuardianTransferred(address indexed from, address indexed to);

    error NotGovernance();
    error NotGovernanceOrGuardian();
    error NotPending();
    error TooEarly(uint64 executableAt);
    error ZeroImageId();
    error AlreadyProposed(bytes32 imageId);
    error UnknownImage(bytes32 imageId);
    error AlreadyRevoked(bytes32 imageId);
    error ZeroAddress();
    error ZeroDelay();

    modifier onlyGovernance() {
        if (msg.sender != governance) revert NotGovernance();
        _;
    }

    constructor(address _governance, address _guardian, uint64 _delay) {
        if (_governance == address(0) || _guardian == address(0)) revert ZeroAddress();
        if (_delay == 0) revert ZeroDelay();
        governance = _governance;
        guardian = _guardian;
        DELAY = _delay;
    }

    // ---------------------------------------------------------------- images

    /// @notice Schedule an image. `proposedAt`, `activeFrom` and `revokedAt` in `img` are
    ///         ignored: the registry sets them.
    function propose(Image calldata img) external onlyGovernance {
        if (img.imageId == bytes32(0)) revert ZeroImageId();
        if (_images[img.imageId].proposedAt != 0) revert AlreadyProposed(img.imageId);
        uint64 nowTs = uint64(block.timestamp);
        uint64 activeFrom = nowTs + DELAY;
        _images[img.imageId] = Image({
            imageId: img.imageId,
            sourceCommit: img.sourceCommit,
            buildManifestHash: img.buildManifestHash,
            policyHash: img.policyHash,
            proposedAt: nowTs,
            activeFrom: activeFrom,
            revokedAt: 0
        });
        _ids.push(img.imageId);
        emit ImageProposed(img.imageId, img.sourceCommit, img.buildManifestHash);
        emit ImageActivationScheduled(img.imageId, img.policyHash, activeFrom);
    }

    /// @notice Revoke immediately and permanently (also before activation).
    function revoke(bytes32 imageId, string calldata reason) external {
        if (msg.sender != governance && msg.sender != guardian) revert NotGovernanceOrGuardian();
        Image storage i = _images[imageId];
        if (i.proposedAt == 0) revert UnknownImage(imageId);
        if (i.revokedAt != 0) revert AlreadyRevoked(imageId);
        i.revokedAt = uint64(block.timestamp);
        emit ImageRevoked(imageId, reason);
    }

    function isAcceptable(bytes32 imageId) external view returns (bool) {
        Image storage i = _images[imageId];
        return i.proposedAt != 0 && i.revokedAt == 0 && block.timestamp >= i.activeFrom;
    }

    function status(bytes32 imageId) external view returns (Image memory) {
        return _images[imageId];
    }

    function imageCount() external view returns (uint256) {
        return _ids.length;
    }

    function imageIdAt(uint256 index) external view returns (bytes32) {
        return _ids[index];
    }

    // ----------------------------------------------------------------- roles

    function proposeGovernance(address to) external onlyGovernance {
        if (to == address(0)) revert ZeroAddress();
        pendingGovernance = to;
        pendingGovernanceAt = uint64(block.timestamp) + DELAY;
        emit GovernanceTransferProposed(to, pendingGovernanceAt);
    }

    function acceptGovernance() external {
        if (msg.sender != pendingGovernance) revert NotPending();
        if (block.timestamp < pendingGovernanceAt) revert TooEarly(pendingGovernanceAt);
        emit GovernanceTransferred(governance, msg.sender);
        governance = msg.sender;
        pendingGovernance = address(0);
        pendingGovernanceAt = 0;
    }

    function proposeGuardian(address to) external onlyGovernance {
        if (to == address(0)) revert ZeroAddress();
        pendingGuardian = to;
        pendingGuardianAt = uint64(block.timestamp) + DELAY;
        emit GuardianTransferProposed(to, pendingGuardianAt);
    }

    function acceptGuardian() external {
        if (msg.sender != pendingGuardian) revert NotPending();
        if (block.timestamp < pendingGuardianAt) revert TooEarly(pendingGuardianAt);
        emit GuardianTransferred(guardian, msg.sender);
        guardian = msg.sender;
        pendingGuardian = address(0);
        pendingGuardianAt = 0;
    }

    /// @notice Cancel any pending role transfer.
    function cancelPending() external onlyGovernance {
        pendingGovernance = address(0);
        pendingGovernanceAt = 0;
        pendingGuardian = address(0);
        pendingGuardianAt = 0;
    }
}
