// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./Interfaces.sol";

/// @title ConditionVerifierRegistry
/// @notice Committee-gated registry of the contracts a processor needs in order to evaluate
///         unseal conditions (§3.5, §5.1, §5.5).
///
///         Every entry declares, explicitly, how a processor has to treat it:
///
///           role  CONDITION   usable as the IVerifier of a chain step:
///                             verify(bytes proof, bytes32[] publicSignals) → bool
///                 DEPENDENCY  not a condition, but a condition runs its code or reads its
///                             storage, so it has to be loaded too.
///
///           kind  PURE        reads no storage on any account. Load the code once; the result
///                             never depends on the block.
///                 VIEW        reads storage, limited to the declared `stateDeps`. The result
///                             depends on the block, so the processor has to keep the storage of
///                             those contracts in sync. ZKPassportProof is the canonical case:
///                             `verify` reads the verifier table it learned from ZKPassport.
///
///         Contracts reached only through a CALL from PURE code (for example the Honk verifiers
///         ZKPassportProof routes to) need no entry: their code can be loaded on demand and they
///         hold no state of interest.
///
///         All registered logic must be non-upgradeable. The registry captures each contract's
///         extcodehash at registration, and `verifyIntegrity` re-checks it, together with the
///         hashes of every state dependency, before a proof-chain step is trusted (§5.5).
///
///         History is kept: every registration opens a window and deregistration closes it, so
///         `wasRegisteredAt` stays correct across deregister / re-register cycles and slash
///         challenges can still confirm what was approved at sealing time.
contract ConditionVerifierRegistry is IConditionVerifierRegistry {

    // -------------------------------------------------------------------------
    // Types
    // -------------------------------------------------------------------------

    struct Entry {
        bool          active;
        ConditionRole role;
        ConditionKind kind;
        /// @dev extcodehash of the contract when it was (last) registered.
        bytes32       codeHash;
        /// @dev VIEW only: contracts whose storage this one reads. May include itself.
        ///      Every entry other than the contract itself must be registered in this registry.
        address[]     stateDeps;
        /// @dev Canonical name, the key used in deployed-contracts-<chain>.json.
        string        name;
        string        description;
    }

    /// @dev One active window. `toBlock == 0` means the window is still open.
    struct Registration {
        uint64 fromBlock;
        uint64 toBlock;
    }

    // -------------------------------------------------------------------------
    // State
    // -------------------------------------------------------------------------

    mapping(address => Entry) private _entries;
    mapping(address => Registration[]) private _history;
    /// @dev keccak256(name) → address, for canonical names and aliases alike.
    mapping(bytes32 => address) private _byName;
    /// @dev Every address ever registered, in first-registration order.
    address[] private _all;

    address public committee;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    /// @dev Carries the full entry so the registry can be rebuilt from logs alone.
    event Registered(
        address indexed addr,
        ConditionRole role,
        ConditionKind kind,
        bytes32 codeHash,
        address[] stateDeps,
        string name,
        string description,
        uint256 atBlock
    );

    event Deregistered(address indexed addr, uint256 atBlock);

    /// @dev Emitted for canonical names (on register) and for aliases.
    event NameSet(bytes32 indexed nameHash, string name, address indexed addr);

    event CommitteeTransferred(address indexed oldCommittee, address indexed newCommittee);

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------

    modifier onlyCommittee() {
        require(msg.sender == committee, "ConditionVerifierRegistry: not committee");
        _;
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    constructor(address _committee) {
        require(_committee != address(0), "ConditionVerifierRegistry: zero address");
        committee = _committee;
    }

    // -------------------------------------------------------------------------
    // Committee — registration
    // -------------------------------------------------------------------------

    /// @notice Register a condition or a dependency.
    ///
    ///         The committee is responsible for confirming that the contract is
    ///         non-upgradeable and that `kind` / `stateDeps` describe what it actually reads.
    ///         The registry can only enforce the shape: PURE has no dependencies, VIEW has at
    ///         least one, and every dependency other than the contract itself is already
    ///         registered (so its code hash is pinned as well).
    ///
    /// @param addr         Contract address. Must have code.
    /// @param role         CONDITION or DEPENDENCY.
    /// @param kind         PURE or VIEW.
    /// @param stateDeps    VIEW only: the contracts whose storage `addr` reads.
    /// @param name         Canonical name. Must not be held by another active entry.
    /// @param description  Human-readable label for off-chain tooling.
    function register(
        address addr,
        ConditionRole role,
        ConditionKind kind,
        address[] calldata stateDeps,
        string calldata name,
        string calldata description
    ) external onlyCommittee {
        require(addr != address(0), "ConditionVerifierRegistry: zero address");
        require(!_entries[addr].active, "ConditionVerifierRegistry: already registered");
        require(bytes(name).length != 0, "ConditionVerifierRegistry: empty name");

        bytes32 codeHash = _codeHash(addr);
        require(
            codeHash != bytes32(0) && codeHash != keccak256(""),
            "ConditionVerifierRegistry: no code at address"
        );

        if (kind == ConditionKind.PURE) {
            require(stateDeps.length == 0, "ConditionVerifierRegistry: PURE has no state deps");
        } else {
            require(stateDeps.length != 0, "ConditionVerifierRegistry: VIEW needs state deps");
        }
        for (uint256 i = 0; i < stateDeps.length; ++i) {
            address dep = stateDeps[i];
            require(dep != address(0), "ConditionVerifierRegistry: zero dep");
            require(
                dep == addr || _entries[dep].active,
                "ConditionVerifierRegistry: dep not registered"
            );
            for (uint256 j = 0; j < i; ++j) {
                require(stateDeps[j] != dep, "ConditionVerifierRegistry: duplicate dep");
            }
        }

        _claimName(name, addr);

        if (_history[addr].length == 0) {
            _all.push(addr);
        }
        _history[addr].push(Registration({fromBlock: uint64(block.number), toBlock: 0}));

        Entry storage e = _entries[addr];
        e.active      = true;
        e.role        = role;
        e.kind        = kind;
        e.codeHash    = codeHash;
        e.stateDeps   = stateDeps;
        e.name        = name;
        e.description = description;

        emit Registered(addr, role, kind, codeHash, stateDeps, name, description, block.number);
    }

    /// @notice Deregister an entry. The record and its history are kept; the entry may be
    ///         registered again later, which opens a new window.
    ///
    ///         Deregistering a dependency does not cascade, but every condition that lists it
    ///         as a state dependency fails `verifyIntegrity` from then on.
    function deregister(address addr) external onlyCommittee {
        require(_entries[addr].active, "ConditionVerifierRegistry: not active");

        _entries[addr].active = false;
        Registration[] storage h = _history[addr];
        h[h.length - 1].toBlock = uint64(block.number);

        emit Deregistered(addr, block.number);
    }

    /// @notice Point an extra name at an active entry, e.g. ZKPassportAgeProof → ZKPassportProof.
    function setAlias(string calldata name, address addr) external onlyCommittee {
        require(bytes(name).length != 0, "ConditionVerifierRegistry: empty name");
        require(_entries[addr].active, "ConditionVerifierRegistry: not active");
        _claimName(name, addr);
    }

    // -------------------------------------------------------------------------
    // Governance
    // -------------------------------------------------------------------------

    function transferCommittee(address newCommittee) external onlyCommittee {
        require(newCommittee != address(0), "ConditionVerifierRegistry: zero address");
        emit CommitteeTransferred(committee, newCommittee);
        committee = newCommittee;
    }

    // -------------------------------------------------------------------------
    // Views — IConditionVerifierRegistry
    // -------------------------------------------------------------------------

    /// @inheritdoc IConditionVerifierRegistry
    function isRegistered(address verifier) external view override returns (bool) {
        Entry storage e = _entries[verifier];
        return e.active && e.role == ConditionRole.CONDITION;
    }

    /// @notice True if the entry is active, its live code matches the registered hash, and
    ///         every state dependency is still active with unchanged code.
    ///
    ///         Processors MUST call this before trusting a proof-chain step (§5.5). A false
    ///         return means some code changed underneath (an upgrade proxy) or a dependency was
    ///         withdrawn; the processor should refuse the step and report it.
    /// @inheritdoc IConditionVerifierRegistry
    function verifyIntegrity(address verifier) external view override returns (bool) {
        Entry storage e = _entries[verifier];
        if (!e.active || _codeHash(verifier) != e.codeHash) return false;

        address[] storage deps = e.stateDeps;
        for (uint256 i = 0; i < deps.length; ++i) {
            address dep = deps[i];
            if (dep == verifier) continue;
            Entry storage d = _entries[dep];
            if (!d.active || _codeHash(dep) != d.codeHash) return false;
        }
        return true;
    }

    /// @inheritdoc IConditionVerifierRegistry
    function getKind(address addr) external view override returns (ConditionKind) {
        return _entries[addr].kind;
    }

    /// @inheritdoc IConditionVerifierRegistry
    function getStateDeps(address addr) external view override returns (address[] memory) {
        return _entries[addr].stateDeps;
    }

    // -------------------------------------------------------------------------
    // Views — entries
    // -------------------------------------------------------------------------

    function isActive(address addr) external view returns (bool) {
        return _entries[addr].active;
    }

    /// @notice True if the entry reads chain state, i.e. a processor has to sync it.
    function isView(address addr) external view returns (bool) {
        return _entries[addr].kind == ConditionKind.VIEW;
    }

    function getRole(address addr) external view returns (ConditionRole) {
        return _entries[addr].role;
    }

    function getCodeHash(address addr) external view returns (bytes32) {
        return _entries[addr].codeHash;
    }

    /// @notice The full entry, active or not.
    function getEntry(address addr) external view returns (Entry memory) {
        return _entries[addr];
    }

    /// @notice The address a canonical name or alias points to (zero if never assigned).
    ///         The entry may have been deregistered since; check `isActive`.
    function addressOf(string calldata name) external view returns (address) {
        return _byName[keccak256(bytes(name))];
    }

    function getHistory(address addr) external view returns (Registration[] memory) {
        return _history[addr];
    }

    /// @notice Whether `addr` was active at `blockNumber`, across all of its windows.
    function wasRegisteredAt(address addr, uint256 blockNumber) external view returns (bool) {
        Registration[] storage h = _history[addr];
        for (uint256 i = 0; i < h.length; ++i) {
            if (blockNumber < h[i].fromBlock) continue;
            if (h[i].toBlock == 0 || blockNumber < h[i].toBlock) return true;
        }
        return false;
    }

    /// @notice Every address ever registered, including deregistered ones.
    function getAllEntries() external view returns (address[] memory) {
        return _all;
    }

    /// @notice Every active address, whatever its role.
    function getActiveEntries() external view returns (address[] memory) {
        return _filterActive(false, ConditionRole.CONDITION);
    }

    /// @notice Active addresses with the given role: CONDITION for the valid unseal
    ///         conditions, DEPENDENCY for what has to be loaded alongside them.
    function getActiveByRole(ConditionRole role) external view returns (address[] memory) {
        return _filterActive(true, role);
    }

    // -------------------------------------------------------------------------
    // Internal
    // -------------------------------------------------------------------------

    /// @dev A name may move to a new address only when its current holder is inactive, so a
    ///      redeployment can take over its predecessor's name but never an entry in use.
    function _claimName(string calldata name, address addr) private {
        bytes32 h = keccak256(bytes(name));
        address holder = _byName[h];
        require(
            holder == address(0) || holder == addr || !_entries[holder].active,
            "ConditionVerifierRegistry: name taken"
        );
        _byName[h] = addr;
        emit NameSet(h, name, addr);
    }

    function _filterActive(bool byRole, ConditionRole role)
        private
        view
        returns (address[] memory result)
    {
        uint256 count = 0;
        for (uint256 i = 0; i < _all.length; ++i) {
            if (_matches(_all[i], byRole, role)) ++count;
        }
        result = new address[](count);
        uint256 j = 0;
        for (uint256 i = 0; i < _all.length; ++i) {
            if (_matches(_all[i], byRole, role)) result[j++] = _all[i];
        }
    }

    function _matches(address addr, bool byRole, ConditionRole role) private view returns (bool) {
        Entry storage e = _entries[addr];
        return e.active && (!byRole || e.role == role);
    }

    function _codeHash(address addr) private view returns (bytes32 h) {
        assembly {
            h := extcodehash(addr)
        }
    }
}
