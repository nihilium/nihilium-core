// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "./Interfaces.sol";

/// @title ProcessorRegistry
/// @notice Permissionless registry for Nihilium processors.
///
///         Identity
///         ────────
///         A processor is its Ethereum address: the address that registers, stakes, and signs
///         (EIP-712) the commitment on every seal package and the receipt of every release. It
///         is the `processor id` inside a package. Slashing evidence is checked against it.
///
///         Registration and staking are intentionally separate:
///           1. `register()`: creates the processor record with metadata.
///           2. `addStake(token, amount)`: deposit ETH or any ERC-20 as stake.
///              Multiple tokens may be staked simultaneously.
///           3. `signalStakeRemoval(token, amount)`: begin the grace-period
///              countdown for a specific token amount.
///           4. `finalizeStakeRemoval(token)`: withdraw after the grace period, unless the
///              slashing authority holds the stake for an open case.
///
///         Stake tokens
///         ────────────
///         ETH (address(0)) or any ERC-20 token address may be used.
///
///         Slashing
///         ────────
///         The `slashingAuthority` calls `slash(processor, token)` to forfeit all stake in a
///         given token, including a pending removal. All slashed funds are sent to the
///         configurable `rewardRecipient` address. While a case against a processor is open the
///         authority holds its stake with `setStakeLock`, so a withdrawal cannot outrun the case.
///
///         Hybrid keys
///         ───────────
///         Packages are also signed by the processor's key service with a hybrid key (ECDSA
///         P-521 + ML-DSA-87). No contract checks that signature; clients do. The registry
///         stores the key's id (keccak256 of the encoded key) and publishes the key itself in
///         an event, so that a client can check the key a processor hands it. A key id is never
///         removed: a retired key keeps its owner and its retirement time, so old packages stay
///         attributable.
///
///         Each key carries a class. GUARDIAN: the operator holds the key. TEE: the operator
///         states that the key lives in an enclave. The registry does not verify that
///         statement; a client verifies the enclave's attestation itself before relying on it.
contract ProcessorRegistry is ReentrancyGuard, IProcessorRegistry {
    using SafeERC20 for IERC20;

    // -------------------------------------------------------------------------
    // Types
    // -------------------------------------------------------------------------

    /// @dev Where the operator says the hybrid key is held. Declared, not verified here.
    enum ProcessorClass { GUARDIAN, TEE }

    /// @dev Encoded hybrid verifying key: P-521 point (133 bytes) then ML-DSA-87 key (2592 bytes).
    uint256 public constant HYBRID_KEY_LENGTH = 2725;

    /// @dev Per-key record. Key ID = keccak256(encoded hybrid verifying key).
    struct KeyInfo {
        address        owner;          // processor Ethereum address
        ProcessorClass class;
        bytes32        platform;       // free-form tag of the enclave platform, e.g. "tdx"; zero for GUARDIAN
        uint256        addedAt;        // block.timestamp when registered
        uint256        deactivatedAt;  // block.timestamp when deactivated; 0 = active
    }

    /// @dev Human-readable metadata.
    struct ProcessorMetadata {
        string name;
        string description;
        string url;   // clearnet API endpoint
        string tor;   // .onion address
    }

    /// @dev Per-processor state (no stake stored here — see `stakes` mapping).
    struct ProcessorInfo {
        uint256 gracePeriodSeconds;
        uint256 pendingGracePeriodSeconds;
        uint256 pendingGracePeriodRequestedAt;
        bool    active;
        uint256 slashedAt;   // block.timestamp of the first slash; 0 = never slashed
        ProcessorMetadata metadata;
    }

    /// @dev A pending stake-removal request for one token.
    struct PendingRemoval {
        uint256 amount;
        uint256 signaledAt; // block.timestamp when signalled; 0 = none pending
    }

    // -------------------------------------------------------------------------
    // State
    // -------------------------------------------------------------------------

    mapping(address => ProcessorInfo) public processors;
    /// @dev True once an address has registered; never cleared.
    mapping(address => bool)          public everRegistered;
    mapping(bytes32 => KeyInfo)       public keys;
    mapping(address => bytes32[])     public processorKeys;
    /// @dev The processor's current hybrid key id; zero if it has none.
    mapping(address => bytes32)       public activeKey;
    /// @dev Stake of a processor cannot be withdrawn before this time (set by the slashing authority).
    mapping(address => uint256)       public stakeLockedUntil;

    /// @dev stakes[processor][token] — token == address(0) means ETH.
    mapping(address => mapping(address => uint256))          public stakes;
    /// @dev pendingRemovals[processor][token].
    mapping(address => mapping(address => PendingRemoval))   public pendingRemovals;

    address public committee;
    /// @dev Receives all slashed stake.  Defaults to committee at construction;
    ///      independently settable by the committee.
    address public rewardRecipient;
    /// @dev The address that can slash keys and processors. Should be a contract
    address public slashingAuthority;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    event ProcessorRegistered(address indexed processor, uint256 gracePeriodSeconds);

    event StakeAdded(
        address indexed processor,
        address indexed token,
        uint256 amount,
        uint256 newTotal
    );
    event StakeRemovalSignalled(
        address indexed processor,
        address indexed token,
        uint256 amount,
        uint256 withdrawableAfterTimestamp
    );
    event StakeRemovalFinalized(
        address indexed processor,
        address indexed token,
        uint256 amount
    );

    /// @dev `hybridVerifyingKey` is the full encoded key; `keyId` is its keccak256.
    event KeyAdded(
        address indexed processor,
        bytes32 indexed keyId,
        ProcessorClass class,
        bytes32 platform,
        bytes hybridVerifyingKey
    );
    event KeyDeactivated(
        address indexed processor,
        bytes32 indexed keyId,
        uint256 deactivatedAt
    );

    event MetadataUpdated(address indexed processor);

    event GracePeriodUpdateQueued(
        address indexed processor,
        uint256 newGracePeriodSeconds,
        uint256 effectiveAfterTimestamp
    );
    event GracePeriodUpdated(address indexed processor, uint256 newGracePeriodSeconds);

    event Slashed(
        address indexed processor,
        address indexed token,
        uint256 amount,
        address rewardRecipient
    );
    event StakeLocked(address indexed processor, uint256 until);

    event CommitteeTransferred(address indexed oldCommittee, address indexed newCommittee);
    event RewardRecipientUpdated(address indexed oldRecipient, address indexed newRecipient);
    event SlashingAuthorityUpdated(address indexed oldAuthority, address indexed newAuthority);

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------

    modifier onlyCommittee() {
        require(msg.sender == committee, "ProcessorRegistry: not committee");
        _;
    }

    modifier onlySlashingAuthority() {
        require(msg.sender == slashingAuthority, "ProcessorRegistry: not slashing authority");
        _;
    }

    modifier onlyActiveProcessor(address processor) {
        require(processors[processor].active, "ProcessorRegistry: not active");
        _;
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    constructor(address _committee, address _rewardRecipient, address _slashingAuthority) {
        require(_committee         != address(0), "ProcessorRegistry: zero committee");
        require(_rewardRecipient   != address(0), "ProcessorRegistry: zero rewardRecipient");
        require(_slashingAuthority != address(0), "ProcessorRegistry: zero slashingAuthority");

        committee          = _committee;
        rewardRecipient    = _rewardRecipient;
        slashingAuthority  = _slashingAuthority;
    }

    // -------------------------------------------------------------------------
    // Registration  (no stake required)
    // -------------------------------------------------------------------------

    /// @notice Register as a processor.  No stake is required at this step.
    ///         Use `addStake` to deposit stake after registration.
    function register(
        uint256 gracePeriodSeconds,
        string calldata name,
        string calldata description,
        string calldata url,
        string calldata tor
    ) external {
        require(!everRegistered[msg.sender],     "ProcessorRegistry: already registered");
        require(gracePeriodSeconds > 0,          "ProcessorRegistry: grace period must be > 0");

        processors[msg.sender] = ProcessorInfo({
            gracePeriodSeconds:             gracePeriodSeconds,
            pendingGracePeriodSeconds:      0,
            pendingGracePeriodRequestedAt: 0,
            active:                        true,
            slashedAt:                     0,
            metadata: ProcessorMetadata({
                name:        name,
                description: description,
                url:         url,
                tor:         tor
            })
        });

        everRegistered[msg.sender] = true;
        emit ProcessorRegistered(msg.sender, gracePeriodSeconds);
    }

    // -------------------------------------------------------------------------
    // Stake management
    // -------------------------------------------------------------------------

    /// @notice Deposit stake in ETH or an ERC-20 token.
    ///         For ETH: pass `token = address(0)` and send `amount` as msg.value.
    ///         For ERC-20: approve this contract first, then call with `token` and `amount`.
    /// Since this protocol is permissionless, any ERC-20 token can be used as stake
    /// However!!!! Since stablecoins have blacklists, you should not use them as stake.
    /// The default API will ignore blacklistable tokens as stake.
    function addStake(address token, uint256 amount)
        external
        payable
        nonReentrant
        onlyActiveProcessor(msg.sender)
    {
        require(amount > 0, "ProcessorRegistry: amount must be > 0");

        if (token == address(0)) {
            require(msg.value == amount, "ProcessorRegistry: ETH amount mismatch");
        } else {
            require(msg.value == 0, "ProcessorRegistry: ETH sent with token stake");
            IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
        }

        stakes[msg.sender][token] += amount;
        emit StakeAdded(msg.sender, token, amount, stakes[msg.sender][token]);
    }

    /// @notice Signal intent to remove `amount` of `token` stake.
    ///         The amount is reserved (deducted from active stake) immediately;
    ///         withdrawal becomes possible after `gracePeriodSeconds` elapse.
    ///         Only one pending removal per token is allowed at a time.
    function signalStakeRemoval(address token, uint256 amount)
        external
        onlyActiveProcessor(msg.sender)
    {
        require(amount > 0, "ProcessorRegistry: amount must be > 0");
        require(
            stakes[msg.sender][token] >= amount,
            "ProcessorRegistry: insufficient stake"
        );
        require(
            pendingRemovals[msg.sender][token].signaledAt == 0,
            "ProcessorRegistry: removal already pending for this token"
        );

        // Reserve the amount immediately.
        stakes[msg.sender][token] -= amount;
        pendingRemovals[msg.sender][token] = PendingRemoval({
            amount:     amount,
            signaledAt: block.timestamp
        });

        uint256 gracePeriod = processors[msg.sender].gracePeriodSeconds;
        emit StakeRemovalSignalled(
            msg.sender,
            token,
            amount,
            block.timestamp + gracePeriod
        );
    }

    /// @notice Finalise a pending stake removal once the grace period has elapsed.
    function finalizeStakeRemoval(address token)
        external
        nonReentrant
        onlyActiveProcessor(msg.sender)
    {
        PendingRemoval storage pr = pendingRemovals[msg.sender][token];
        require(pr.signaledAt != 0, "ProcessorRegistry: no pending removal");
        require(
            block.timestamp >= pr.signaledAt + processors[msg.sender].gracePeriodSeconds,
            "ProcessorRegistry: grace period not elapsed"
        );
        require(
            block.timestamp >= stakeLockedUntil[msg.sender],
            "ProcessorRegistry: stake is held for an open case"
        );

        uint256 amount = pr.amount;
        pr.amount     = 0;
        pr.signaledAt = 0;

        emit StakeRemovalFinalized(msg.sender, token, amount);
        _transfer(token, msg.sender, amount);
    }

    // -------------------------------------------------------------------------
    // Key management
    // -------------------------------------------------------------------------

    /// @notice Register the hybrid verifying key of the caller's key service and make it the
    ///         caller's current key. A previous key is retired, not removed.
    /// @param hybridVerifyingKey  The encoded key (2725 bytes). Only its hash is stored; the key
    ///                            itself is published in the KeyAdded event.
    /// @param class               GUARDIAN or TEE, as the operator declares it.
    /// @param platform            Tag of the enclave platform for TEE; must be zero for GUARDIAN.
    function setHybridKey(bytes calldata hybridVerifyingKey, ProcessorClass class, bytes32 platform)
        external
        onlyActiveProcessor(msg.sender)
        returns (bytes32 keyId)
    {
        require(hybridVerifyingKey.length == HYBRID_KEY_LENGTH, "ProcessorRegistry: bad hybrid key length");
        require(
            class == ProcessorClass.TEE || platform == bytes32(0),
            "ProcessorRegistry: platform is for TEE keys"
        );
        keyId = keccak256(hybridVerifyingKey);
        // One owner per key, for ever: a key that could change hands would make old packages ambiguous.
        require(keys[keyId].owner == address(0), "ProcessorRegistry: key already registered");

        bytes32 previous = activeKey[msg.sender];
        if (previous != bytes32(0)) {
            keys[previous].deactivatedAt = block.timestamp;
            emit KeyDeactivated(msg.sender, previous, block.timestamp);
        }
        keys[keyId] = KeyInfo({
            owner:         msg.sender,
            class:         class,
            platform:      platform,
            addedAt:       block.timestamp,
            deactivatedAt: 0
        });
        processorKeys[msg.sender].push(keyId);
        activeKey[msg.sender] = keyId;

        emit KeyAdded(msg.sender, keyId, class, platform, hybridVerifyingKey);
    }

    /// @notice Retire the caller's current hybrid key without replacing it (records block.timestamp).
    function deactivateKey(bytes32 keyId) external {
        KeyInfo storage k = keys[keyId];
        require(k.owner == msg.sender,  "ProcessorRegistry: not key owner");
        require(k.deactivatedAt == 0,   "ProcessorRegistry: key already inactive");
        k.deactivatedAt = block.timestamp;
        activeKey[msg.sender] = bytes32(0);
        emit KeyDeactivated(msg.sender, keyId, block.timestamp);
    }

    // -------------------------------------------------------------------------
    // Metadata
    // -------------------------------------------------------------------------

    function updateMetadata(
        string calldata name,
        string calldata description,
        string calldata url,
        string calldata tor
    ) external onlyActiveProcessor(msg.sender) {
        ProcessorMetadata storage m = processors[msg.sender].metadata;
        m.name        = name;
        m.description = description;
        m.url         = url;
        m.tor         = tor;
        emit MetadataUpdated(msg.sender);
    }

    // -------------------------------------------------------------------------
    // Grace period changes
    // -------------------------------------------------------------------------

    /// @notice Queue a grace period change.  Takes effect only after the current
    ///         period has elapsed from the request timestamp (§8.4).
    function setGracePeriod(uint256 newGracePeriodSeconds)
        external
        onlyActiveProcessor(msg.sender)
    {
        require(newGracePeriodSeconds > 0, "ProcessorRegistry: must be > 0");
        ProcessorInfo storage p = processors[msg.sender];

        p.pendingGracePeriodSeconds      = newGracePeriodSeconds;
        p.pendingGracePeriodRequestedAt = block.timestamp;

        emit GracePeriodUpdateQueued(
            msg.sender,
            newGracePeriodSeconds,
            block.timestamp + p.gracePeriodSeconds
        );
    }

    /// @notice Materialise a queued grace period change once eligible.
    function applyPendingGracePeriod() external onlyActiveProcessor(msg.sender) {
        ProcessorInfo storage p = processors[msg.sender];
        require(p.pendingGracePeriodSeconds != 0, "ProcessorRegistry: no pending update");
        require(
            block.timestamp >= p.pendingGracePeriodRequestedAt + p.gracePeriodSeconds,
            "ProcessorRegistry: current grace period not yet elapsed"
        );

        uint256 newGrace = p.pendingGracePeriodSeconds;
        p.gracePeriodSeconds             = newGrace;
        p.pendingGracePeriodSeconds      = 0;
        p.pendingGracePeriodRequestedAt = 0;

        emit GracePeriodUpdated(msg.sender, newGrace);
    }

    // -------------------------------------------------------------------------
    // Slashing  (one strike, per token)
    // -------------------------------------------------------------------------

    /// @notice Hold the stake of `processor` until `until`: no removal can be finalised before.
    ///         The slashing authority holds the stake while a case against the processor is
    ///         open, so that a withdrawal cannot complete while the case is being decided, and
    ///         lifts the hold (`until` in the past) when no case is left.
    function setStakeLock(address processor, uint256 until) external onlySlashingAuthority {
        require(everRegistered[processor], "ProcessorRegistry: unknown processor");
        stakeLockedUntil[processor] = until;
        emit StakeLocked(processor, until);
    }

    /// @notice Forfeit all stake of `processor` in `token`, including a pending removal, and
    ///         deactivate the processor and its current hybrid key. Callable once per token:
    ///         a processor with stake in several tokens is slashed for each.
    ///
    ///         Called exclusively by the `slashingAuthority`, which has verified the evidence
    ///         on-chain.
    ///
    /// @param processor  The staked identity that signed the evidence.
    /// @param token      Token to forfeit (address(0) = ETH).
    function slash(address processor, address token)
        external
        onlySlashingAuthority
        nonReentrant
    {
        require(everRegistered[processor], "ProcessorRegistry: unknown processor");
        ProcessorInfo storage p = processors[processor];
        if (p.slashedAt == 0) {
            p.slashedAt = block.timestamp;
        }
        p.active = false;

        bytes32 keyId = activeKey[processor];
        if (keyId != bytes32(0)) {
            keys[keyId].deactivatedAt = block.timestamp;
            activeKey[processor] = bytes32(0);
            emit KeyDeactivated(processor, keyId, block.timestamp);
        }

        // Forfeit active stake.
        uint256 activeStake = stakes[processor][token];
        if (activeStake > 0) {
            stakes[processor][token] = 0;
        }

        // Also forfeit any pending removal for this token: the funds were only reserved.
        PendingRemoval storage pr = pendingRemovals[processor][token];
        uint256 pendingAmount = pr.amount;
        if (pendingAmount > 0) {
            pr.amount     = 0;
            pr.signaledAt = 0;
        }

        uint256 total = activeStake + pendingAmount;
        emit Slashed(processor, token, total, rewardRecipient);

        if (total > 0) {
            _transfer(token, rewardRecipient, total);
        }
    }

    // -------------------------------------------------------------------------
    // Governance
    // -------------------------------------------------------------------------

    function transferCommittee(address newCommittee) external onlyCommittee {
        require(newCommittee != address(0), "ProcessorRegistry: zero address");
        emit CommitteeTransferred(committee, newCommittee);
        committee = newCommittee;
    }

    function setRewardRecipient(address newRecipient) external onlyCommittee {
        require(newRecipient != address(0), "ProcessorRegistry: zero address");
        emit RewardRecipientUpdated(rewardRecipient, newRecipient);
        rewardRecipient = newRecipient;
    }

    function setSlashingAuthority(address newAuthority) external onlyCommittee {
        require(newAuthority != address(0), "ProcessorRegistry: zero address");
        emit SlashingAuthorityUpdated(slashingAuthority, newAuthority);
        slashingAuthority = newAuthority;
    }

    // -------------------------------------------------------------------------
    // View helpers
    // -------------------------------------------------------------------------

    /// @inheritdoc IProcessorRegistry
    function isActive(address processor) external view override returns (bool) {
        return processors[processor].active;
    }

    /// @inheritdoc IProcessorRegistry
    function isKnown(address processor) external view override returns (bool) {
        return everRegistered[processor];
    }

    /// @notice The processor that owns, or owned, the hybrid key `keyId`; zero if unknown.
    function keyOwner(bytes32 keyId) external view returns (address) {
        return keys[keyId].owner;
    }

    function getProcessorInfo(address processor) external view returns (ProcessorInfo memory) {
        return processors[processor];
    }

    function getKeyInfo(bytes32 keyId) external view returns (KeyInfo memory) {
        return keys[keyId];
    }

    function isKeyActive(bytes32 keyId) external view returns (bool) {
        KeyInfo storage k = keys[keyId];
        return k.owner != address(0) && k.deactivatedAt == 0;
    }

    function getProcessorKeys(address processor) external view returns (bytes32[] memory) {
        return processorKeys[processor];
    }

    /// @notice Timestamp after which a pending removal can be finalised.
    ///         Returns 0 if no removal is pending for this token.
    function removalAvailableAt(address processor, address token)
        external
        view
        returns (uint256)
    {
        PendingRemoval storage pr = pendingRemovals[processor][token];
        if (pr.signaledAt == 0) return 0;
        return pr.signaledAt + processors[processor].gracePeriodSeconds;
    }

    // -------------------------------------------------------------------------
    // Internal
    // -------------------------------------------------------------------------

    function _transfer(address token, address to, uint256 amount) private {
        if (token == address(0)) {
            (bool ok,) = to.call{value: amount}("");
            require(ok, "ProcessorRegistry: ETH transfer failed");
        } else {
            IERC20(token).safeTransfer(to, amount);
        }
    }
}
