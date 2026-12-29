// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
pragma experimental ABIEncoderV2;

import "@nihilium/core/contracts/ChainedProofV2.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "./Interfaces.sol";

/// @title SlashingAuthority
/// @notice Decides, from evidence checked on-chain, whether a processor loses its stake.
///
/// A processor's part in a seal is a package: one-time P-521 and ML-KEM-1024 public keys, the
/// commitments of the seal, and the processor's EIP-712 commitment signature over the package
/// hash. The private halves of those keys are released when a request shows that a condition
/// path under the package's committed root holds. Everything this contract decides follows from
/// that package and its signature. Three things are punishable:
///
///   Wrong release.   The processor signed a receipt for released key material that does not
///                    match the package's public keys. The receipt and the key material are the
///                    whole proof; there is nothing to answer, so this takes one transaction.
///
///   Early release.   Someone holds a private key of a package. Holding it proves nothing by
///                    itself, since a rightful requester also receives it. So the processor is
///                    given a window to show a request under which the release was due: it
///                    replays a condition path on-chain and proves the path is under the
///                    package's root. If it cannot, the key left without the conditions holding.
///
///   Refusal.         A requester whose conditions hold gets no answer. The requester replays
///                    its condition path on-chain; the processor must then post the private
///                    keys in a window (forced execution). If it does not, it refused.
///
/// The on-chain replay drives ChainedProofV2 step by step, exactly as a processor replays a
/// request off-chain. The first step is always the opening step on the package's commitments.
///
/// The opening step also names who the keys go to: the hash of the requester's reply key, which
/// later steps of the path can be bound to. A processor releases only to that key, so the keys
/// of a path proven for a reply key cannot be posted here by anyone. A forced execution
/// therefore needs a path proven for the reserved requester value that stands for "in the
/// clear": the requester builds it for this purpose and thereby consents to publication. An
/// early-release defence replays the request the processor served, whoever it was for.
///
/// Bonds. An early-release claim and a forced execution each make the processor spend gas on an
/// answer, and anyone who unsealed rightfully holds what it takes to open one. So the claimant
/// posts a bond: it goes to the processor when the processor answers, and back to the claimant
/// when the processor is condemned. Sized near the cost of answering, a bond makes a false claim
/// cost its author and a refusal earn its processor nothing.
///
/// A replay evaluates conditions on the chain state of the block it runs in. A condition that
/// held when a key was released and no longer holds cannot be replayed; processors must only
/// serve conditions that stay provable (see the whitepaper, slashing).
contract SlashingAuthority is ReentrancyGuard {
    // ------------------------------------------------------------------ package layout

    uint256 private constant BODY_LENGTH = 1915;
    uint256 private constant BODY_VERSION = 1;
    uint256 private constant OFF_CHAIN_ID = 2;
    uint256 private constant OFF_PROCESSOR = 34;
    uint256 private constant OFF_POINT = 54;
    uint256 private constant OFF_EK = 187;
    uint256 private constant OFF_WRAPPED_HASH = 1755;
    uint256 private constant OFF_C_RV = 1787;
    uint256 private constant OFF_C_ROOT = 1819;
    uint256 private constant OFF_C_META = 1851;
    uint256 private constant OFF_NONCE = 1883;

    /// @dev Released key material: P-521 scalar (66 bytes), then the ML-KEM seed d and z (32 each).
    uint256 private constant RELEASED_LENGTH = 130;
    uint256 private constant SCALAR_LENGTH = 66;

    // ------------------------------------------------------------------ EIP-712

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId)");
    bytes32 private constant NAME_HASH = keccak256("Nihilium");
    bytes32 private constant VERSION_HASH = keccak256("0.6");
    bytes32 private constant PACKAGE_TYPEHASH = keccak256("SealPackage(bytes32 packageHash)");
    bytes32 private constant RECEIPT_TYPEHASH =
        keccak256("ReleaseReceipt(bytes32 packageHash,bytes32 keysHash,bytes32 requestHash)");

    // ------------------------------------------------------------------ opening step

    uint256 private constant OPENING_INPUTS = 10;
    uint256 private constant OPENING_UNSEAL_ROOT = 1;
    uint256 private constant OPENING_C_RV = 3;
    uint256 private constant OPENING_C_ROOT = 4;
    uint256 private constant OPENING_C_META = 5;
    uint256 private constant OPENING_NONCE = 6;
    uint256 private constant OPENING_REQUESTER = 7;

    /// @dev The requester value of a path proven for a release in the clear (see OpeningVerifier).
    bytes32 public constant REQUESTER_PUBLIC = bytes32(uint256(keccak256("NIHILIUM-v0.6/requester/public")) >> 8);

    // ------------------------------------------------------------------ configuration

    ChainedProofV2 public immutable chainedProofV2;
    /// @dev The mandatory first step of every replay.
    address public immutable openingVerifier;
    /// @dev If set, every verifier of a replay must be registered and unchanged. Zero: any verifier.
    IConditionVerifierRegistry public immutable conditionVerifierRegistry;
    IProcessorStake public immutable processorRegistry;
    IP521KeyCheck public immutable p521;
    IMLKEM1024KeyCheck public immutable mlkem;

    /// @dev Time a party has for each on-chain answer.
    uint256 public immutable responseWindowSeconds;
    uint256 public immutable earlyReleaseBond;
    uint256 public immutable forcedExecutionBond;

    // ------------------------------------------------------------------ cases

    enum CaseKind {
        EARLY_RELEASE,
        FORCED_EXECUTION
    }

    enum CaseStatus {
        NONE,
        /// Waiting for the replay: by the processor (early release) or the requester (forced execution).
        REPLAYING,
        /// Forced execution only: the request holds, the processor must post the keys.
        KEYS_DUE,
        /// Ended in the processor's favour.
        DISMISSED,
        /// Forced execution only: the keys were posted.
        ANSWERED,
        /// Ended against the processor.
        CONDEMNED
    }

    struct Case {
        CaseKind kind;
        CaseStatus status;
        address processor;
        address claimant;
        /// Who replays the condition path.
        address prover;
        bytes32 packageHash;
        bytes32 cRv;
        bytes32 cRoot;
        bytes32 cMeta;
        bytes32 nonce;
        /// The root the package's commitment opens to; known once the opening step is prepared.
        bytes32 unsealRoot;
        /// Actions applied so far.
        uint256 steps;
        uint256 deadline;
        uint256 bond;
        bool curveKeyPosted;
        bool latticeKeyPosted;
        ProvingStateV2 state;
    }

    uint256 public caseCount;
    mapping(uint256 => Case) private cases;
    /// @dev The open case on a package, if any.
    mapping(bytes32 => uint256) public openCaseOf;
    /// @dev Open cases per processor. Its stake is held while this is not zero.
    mapping(address => uint256) public openCases;
    /// @dev Packages for which a replay succeeded: their conditions have been shown to hold.
    mapping(bytes32 => bool) public conditionsShown;
    /// @dev Processors whose stake may be taken.
    mapping(address => bool) public condemned;
    /// @dev Bonds owed, to be collected with `withdraw`.
    mapping(address => uint256) public owed;

    event WrongRelease(address indexed processor, bytes32 indexed packageHash, bytes32 requestHash, bytes32 keysHash, bool lattice);
    event CaseOpened(uint256 indexed caseId, CaseKind kind, address indexed processor, bytes32 indexed packageHash, address claimant, uint256 deadline);
    event ReplayProgressed(uint256 indexed caseId, uint256 steps, bytes32 pathHash);
    event ReplayReset(uint256 indexed caseId);
    event KeysDue(uint256 indexed caseId, uint256 deadline);
    /// @dev The one-time private keys of a package, posted in a forced execution.
    event CurveKeyPosted(uint256 indexed caseId, bytes32 indexed packageHash, bytes x);
    event LatticeKeyPosted(uint256 indexed caseId, bytes32 indexed packageHash, bytes32 d);
    event CaseClosed(uint256 indexed caseId, CaseStatus status);
    event Condemned(address indexed processor);

    constructor(
        address _chainedProofV2,
        address _openingVerifier,
        address _conditionVerifierRegistry,
        address _processorRegistry,
        address _p521,
        address _mlkem,
        uint256 _responseWindowSeconds,
        uint256 _earlyReleaseBond,
        uint256 _forcedExecutionBond
    ) {
        require(_chainedProofV2 != address(0), "SlashingAuthority: zero chainedProofV2");
        require(_openingVerifier != address(0), "SlashingAuthority: zero openingVerifier");
        require(_processorRegistry != address(0), "SlashingAuthority: zero processorRegistry");
        require(_p521 != address(0) && _mlkem != address(0), "SlashingAuthority: zero key check");
        require(_responseWindowSeconds > 0, "SlashingAuthority: zero response window");

        chainedProofV2 = ChainedProofV2(_chainedProofV2);
        openingVerifier = _openingVerifier;
        conditionVerifierRegistry = IConditionVerifierRegistry(_conditionVerifierRegistry);
        processorRegistry = IProcessorStake(_processorRegistry);
        p521 = IP521KeyCheck(_p521);
        mlkem = IMLKEM1024KeyCheck(_mlkem);
        responseWindowSeconds = _responseWindowSeconds;
        earlyReleaseBond = _earlyReleaseBond;
        forcedExecutionBond = _forcedExecutionBond;
    }

    // ------------------------------------------------------------------ wrong release

    /// @notice A processor signed a receipt for key material that is not its package's.
    /// @param body                 the package body (1915 bytes)
    /// @param commitmentSignature  the processor's EIP-712 signature over the package hash
    /// @param requestHash          the request the receipt was given for
    /// @param receiptSignature     the processor's EIP-712 signature over the release receipt
    /// @param released             the released key material (130 bytes) the receipt names by hash
    /// @param lattice              which half is wrong: false the P-521 scalar, true the ML-KEM seed
    function reportWrongRelease(
        bytes calldata body,
        bytes calldata commitmentSignature,
        bytes32 requestHash,
        bytes calldata receiptSignature,
        bytes calldata released,
        bool lattice
    ) external nonReentrant {
        (address processor, bytes32 packageHash) = _checkPackage(body, commitmentSignature);
        require(released.length == RELEASED_LENGTH, "SlashingAuthority: bad released length");

        bytes32 keysHash = keccak256(released);
        bytes32 receipt = _digest(keccak256(abi.encode(RECEIPT_TYPEHASH, packageHash, keysHash, requestHash)));
        require(ECDSA.recover(receipt, receiptSignature) == processor, "SlashingAuthority: receipt not signed by the processor");

        bool matches = lattice
            ? mlkem.isKeyPair(bytes32(released[SCALAR_LENGTH:SCALAR_LENGTH + 32]), body[OFF_EK:OFF_WRAPPED_HASH])
            : p521.isKeyPair(released[0:SCALAR_LENGTH], body[OFF_POINT:OFF_EK]);
        require(!matches, "SlashingAuthority: the released key matches the package");

        emit WrongRelease(processor, packageHash, requestHash, keysHash, lattice);
        _condemn(processor);
    }

    // ------------------------------------------------------------------ early release

    /// @notice Claim that a private key of a package is out without its conditions having held.
    ///         The claimant shows the key and posts a bond; the processor then has the response
    ///         window to replay a condition path under which the release was due.
    /// @param key      the P-521 scalar (66 bytes), or the ML-KEM seed d (32 bytes) if `lattice`
    function claimEarlyRelease(
        bytes calldata body,
        bytes calldata commitmentSignature,
        bytes calldata key,
        bool lattice
    ) external payable nonReentrant returns (uint256 caseId) {
        require(msg.value == earlyReleaseBond, "SlashingAuthority: wrong bond");
        (address processor, bytes32 packageHash) = _checkPackage(body, commitmentSignature);
        require(!conditionsShown[packageHash], "SlashingAuthority: the conditions of this package were shown to hold");

        bool matches;
        if (lattice) {
            require(key.length == 32, "SlashingAuthority: bad seed length");
            matches = mlkem.isKeyPair(bytes32(key), body[OFF_EK:OFF_WRAPPED_HASH]);
        } else {
            require(key.length == SCALAR_LENGTH, "SlashingAuthority: bad scalar length");
            matches = p521.isKeyPair(key, body[OFF_POINT:OFF_EK]);
        }
        require(matches, "SlashingAuthority: not a private key of this package");

        caseId = _openCase(CaseKind.EARLY_RELEASE, processor, processor, packageHash, body);
    }

    // ------------------------------------------------------------------ forced execution

    /// @notice Start a forced execution: the caller will replay a condition path of this package
    ///         on-chain, after which the processor must post the package's private keys.
    function openForcedExecution(bytes calldata body, bytes calldata commitmentSignature)
        external
        payable
        nonReentrant
        returns (uint256 caseId)
    {
        require(msg.value == forcedExecutionBond, "SlashingAuthority: wrong bond");
        (address processor, bytes32 packageHash) = _checkPackage(body, commitmentSignature);
        caseId = _openCase(CaseKind.FORCED_EXECUTION, processor, msg.sender, packageHash, body);
    }

    /// @notice Post the P-521 private scalar of the package of a forced execution. Anyone may.
    function postCurveKey(uint256 caseId, bytes calldata body, bytes calldata x) external nonReentrant {
        Case storage c = _keysDue(caseId, body);
        require(x.length == SCALAR_LENGTH, "SlashingAuthority: bad scalar length");
        require(p521.isKeyPair(x, body[OFF_POINT:OFF_EK]), "SlashingAuthority: not the package's P-521 key");
        c.curveKeyPosted = true;
        emit CurveKeyPosted(caseId, c.packageHash, x);
        _maybeAnswered(caseId, c);
    }

    /// @notice Post the ML-KEM seed d of the package of a forced execution. Anyone may.
    /// @dev The second seed half, z, is not posted: it only decides what decapsulation returns
    ///      for an invalid ciphertext, and a requester's ciphertext is valid.
    function postLatticeKey(uint256 caseId, bytes calldata body, bytes32 d) external nonReentrant {
        Case storage c = _keysDue(caseId, body);
        require(mlkem.isKeyPair(d, body[OFF_EK:OFF_WRAPPED_HASH]), "SlashingAuthority: not the package's ML-KEM seed");
        c.latticeKeyPosted = true;
        emit LatticeKeyPosted(caseId, c.packageHash, d);
        _maybeAnswered(caseId, c);
    }

    // ------------------------------------------------------------------ replay

    /// @notice Apply the next action of a condition path. Only the case's prover may.
    ///
    /// Actions and their arguments (as the chained proof defines them):
    ///   prepare_next_proof   publicInputs = [verifier, mustBeTrue, ...the proof's public inputs], rawBytes = the proof
    ///   static_input         publicInputs = [index, value]
    ///   pass_signal          publicInputs = [inputStart, count, outputStart, count]
    ///   chain_proof_verify   publicInputs = [mask]
    ///   validate_data_root   publicInputs = [datastream, outputIndex]
    ///
    /// The first two actions must be the opening step on this package's commitments: prepared
    /// with the pinned opening verifier, required to hold, and verified at once. In a forced
    /// execution the opening step must name the requester value for a release in the clear:
    /// only keys of such a request can be posted on-chain.
    function replay(uint256 caseId, string calldata action, bytes calldata rawBytes, bytes32[] calldata publicInputs)
        external
        nonReentrant
    {
        Case storage c = cases[caseId];
        require(c.status == CaseStatus.REPLAYING, "SlashingAuthority: no replay in progress");
        require(msg.sender == c.prover, "SlashingAuthority: not the prover of this case");
        require(block.timestamp <= c.deadline, "SlashingAuthority: past the deadline");

        bytes32 kind = keccak256(bytes(action));
        if (c.steps == 0) {
            require(kind == keccak256(bytes(ACTION_PREPARE_NEXT_PROOF)), "SlashingAuthority: the path must start with the opening step");
            require(publicInputs.length == 2 + OPENING_INPUTS, "SlashingAuthority: bad opening inputs");
            require(address(uint160(uint256(publicInputs[0]))) == openingVerifier, "SlashingAuthority: the path must start with the opening step");
            require(uint256(publicInputs[1]) == 1, "SlashingAuthority: the opening step must hold");
            require(
                publicInputs[2 + OPENING_C_RV] == c.cRv && publicInputs[2 + OPENING_C_ROOT] == c.cRoot
                    && publicInputs[2 + OPENING_C_META] == c.cMeta && publicInputs[2 + OPENING_NONCE] == c.nonce,
                "SlashingAuthority: the opening step is not on this package"
            );
            require(
                c.kind != CaseKind.FORCED_EXECUTION || publicInputs[2 + OPENING_REQUESTER] == REQUESTER_PUBLIC,
                "SlashingAuthority: a forced execution needs a path proven for a release in the clear"
            );
            c.unsealRoot = publicInputs[2 + OPENING_UNSEAL_ROOT];
        } else if (c.steps == 1) {
            // Nothing may touch the opening step's inputs between preparing and verifying it.
            require(kind == keccak256(bytes(ACTION_CHAIN_PROOF_VERIFY)), "SlashingAuthority: the opening step must be verified first");
        }

        ProvingStateV2 memory next = _apply(c.state, kind, rawBytes, publicInputs);
        c.state = next;
        c.steps += 1;
        emit ReplayProgressed(caseId, c.steps, next.current_hash);
    }

    /// @notice Start the replay of a case over. Only its prover may; the deadline does not move.
    function resetReplay(uint256 caseId) external {
        Case storage c = cases[caseId];
        require(c.status == CaseStatus.REPLAYING, "SlashingAuthority: no replay in progress");
        require(msg.sender == c.prover, "SlashingAuthority: not the prover of this case");
        delete c.state;
        c.steps = 0;
        c.unsealRoot = bytes32(0);
        emit ReplayReset(caseId);
    }

    /// @notice Finish a replay: show that the path replayed is one of the paths the package is
    ///         bound to, by a Merkle proof from the path's hash to the package's unseal root.
    /// @param pathElements  the sibling of each level, from the leaf up
    /// @param leafIndex     the position of the path in the tree; bit i is the side at level i
    function concludeReplay(uint256 caseId, bytes32[] calldata pathElements, uint256 leafIndex) external nonReentrant {
        Case storage c = cases[caseId];
        require(c.status == CaseStatus.REPLAYING, "SlashingAuthority: no replay in progress");
        require(msg.sender == c.prover, "SlashingAuthority: not the prover of this case");
        require(block.timestamp <= c.deadline, "SlashingAuthority: past the deadline");
        require(c.steps >= 2, "SlashingAuthority: the opening step has not been verified");

        bytes32 node = c.state.current_hash;
        for (uint256 i = 0; i < pathElements.length; i++) {
            node = (leafIndex >> i) & 1 == 1
                ? keccak256(abi.encodePacked(pathElements[i], node))
                : keccak256(abi.encodePacked(node, pathElements[i]));
        }
        require(node == c.unsealRoot, "SlashingAuthority: the path is not under the package's unseal root");

        conditionsShown[c.packageHash] = true;
        if (c.kind == CaseKind.EARLY_RELEASE) {
            // The release was due. The claimant pays for the processor's answer.
            _close(caseId, c, CaseStatus.DISMISSED, c.processor);
        } else {
            c.status = CaseStatus.KEYS_DUE;
            c.deadline = block.timestamp + responseWindowSeconds;
            emit KeysDue(caseId, c.deadline);
        }
    }

    // ------------------------------------------------------------------ deadlines

    /// @notice Close a case whose deadline has passed without the answer that was due.
    function closeExpired(uint256 caseId) external nonReentrant {
        Case storage c = cases[caseId];
        require(c.status == CaseStatus.REPLAYING || c.status == CaseStatus.KEYS_DUE, "SlashingAuthority: case is not open");
        require(block.timestamp > c.deadline, "SlashingAuthority: the deadline has not passed");

        if (c.kind == CaseKind.FORCED_EXECUTION && c.status == CaseStatus.REPLAYING) {
            // The claimant never showed a valid request. The processor's stake was held for it.
            _close(caseId, c, CaseStatus.DISMISSED, c.processor);
        } else {
            // Early release without a defence, or a proven request without the keys.
            address processor = c.processor;
            _close(caseId, c, CaseStatus.CONDEMNED, c.claimant);
            _condemn(processor);
        }
    }

    /// @notice Take all stake a condemned processor holds in `token`. Anyone may call, per token.
    function slash(address processor, address token) external nonReentrant {
        require(condemned[processor], "SlashingAuthority: processor is not condemned");
        processorRegistry.slash(processor, token);
    }

    /// @notice Collect bonds owed to the caller.
    function withdraw() external nonReentrant {
        uint256 amount = owed[msg.sender];
        require(amount > 0, "SlashingAuthority: nothing owed");
        owed[msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "SlashingAuthority: transfer failed");
    }

    // ------------------------------------------------------------------ views

    function getCase(uint256 caseId) external view returns (Case memory) {
        return cases[caseId];
    }

    /// @notice The EIP-712 digest a processor signs to commit to a package.
    function packageDigest(bytes32 packageHash) public view returns (bytes32) {
        return _digest(keccak256(abi.encode(PACKAGE_TYPEHASH, packageHash)));
    }

    /// @notice The EIP-712 digest of a release receipt.
    function receiptDigest(bytes32 packageHash, bytes32 keysHash, bytes32 requestHash) external view returns (bytes32) {
        return _digest(keccak256(abi.encode(RECEIPT_TYPEHASH, packageHash, keysHash, requestHash)));
    }

    // ------------------------------------------------------------------ internals

    function _digest(bytes32 structHash) private view returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid));
        return keccak256(abi.encodePacked("\x19\x01", domain, structHash));
    }

    /// @dev A package this chain's stake answers for: well formed, for this chain, and committed
    ///      to by the registered processor it names.
    function _checkPackage(bytes calldata body, bytes calldata commitmentSignature)
        private
        view
        returns (address processor, bytes32 packageHash)
    {
        require(body.length == BODY_LENGTH, "SlashingAuthority: bad package length");
        require(uint16(bytes2(body[0:OFF_CHAIN_ID])) == BODY_VERSION, "SlashingAuthority: unknown package version");
        require(uint256(bytes32(body[OFF_CHAIN_ID:OFF_PROCESSOR])) == block.chainid, "SlashingAuthority: package of another chain");
        processor = address(bytes20(body[OFF_PROCESSOR:OFF_POINT]));
        packageHash = keccak256(body);
        require(
            ECDSA.recover(packageDigest(packageHash), commitmentSignature) == processor,
            "SlashingAuthority: package not signed by the processor it names"
        );
        require(processorRegistry.isKnown(processor), "SlashingAuthority: unknown processor");
    }

    function _openCase(CaseKind kind, address processor, address prover, bytes32 packageHash, bytes calldata body)
        private
        returns (uint256 caseId)
    {
        require(openCaseOf[packageHash] == 0, "SlashingAuthority: a case on this package is open");
        caseId = ++caseCount;
        Case storage c = cases[caseId];
        c.kind = kind;
        c.status = CaseStatus.REPLAYING;
        c.processor = processor;
        c.claimant = msg.sender;
        c.prover = prover;
        c.packageHash = packageHash;
        c.cRv = bytes32(body[OFF_C_RV:OFF_C_ROOT]);
        c.cRoot = bytes32(body[OFF_C_ROOT:OFF_C_META]);
        c.cMeta = bytes32(body[OFF_C_META:OFF_NONCE]);
        c.nonce = bytes32(body[OFF_NONCE:BODY_LENGTH]);
        c.deadline = block.timestamp + responseWindowSeconds;
        c.bond = msg.value;
        openCaseOf[packageHash] = caseId;
        // The stake stays until the case is closed, however long that takes.
        openCases[processor] += 1;
        processorRegistry.setStakeLock(processor, type(uint256).max);
        emit CaseOpened(caseId, kind, processor, packageHash, msg.sender, c.deadline);
    }

    function _keysDue(uint256 caseId, bytes calldata body) private view returns (Case storage c) {
        c = cases[caseId];
        require(c.status == CaseStatus.KEYS_DUE, "SlashingAuthority: no keys are due in this case");
        require(block.timestamp <= c.deadline, "SlashingAuthority: past the deadline");
        require(keccak256(body) == c.packageHash, "SlashingAuthority: not the package of this case");
    }

    function _maybeAnswered(uint256 caseId, Case storage c) private {
        if (c.curveKeyPosted && c.latticeKeyPosted) {
            // The requester has the keys. Its bond pays for the processor's on-chain answer.
            _close(caseId, c, CaseStatus.ANSWERED, c.processor);
        }
    }

    function _close(uint256 caseId, Case storage c, CaseStatus status, address bondTo) private {
        c.status = status;
        openCaseOf[c.packageHash] = 0;
        openCases[c.processor] -= 1;
        if (openCases[c.processor] == 0 && !condemned[c.processor]) {
            processorRegistry.setStakeLock(c.processor, 0);
        }
        if (c.bond > 0) {
            owed[bondTo] += c.bond;
            c.bond = 0;
        }
        emit CaseClosed(caseId, status);
    }

    function _condemn(address processor) private {
        if (!condemned[processor]) {
            condemned[processor] = true;
            emit Condemned(processor);
        }
        // Held for good: taking the stake is a separate call per token.
        processorRegistry.setStakeLock(processor, type(uint256).max);
    }

    /// @dev One action of a condition path, through ChainedProofV2 (same semantics as a processor's replay).
    function _apply(ProvingStateV2 memory state, bytes32 kind, bytes calldata rawBytes, bytes32[] calldata publicInputs)
        private
        view
        returns (ProvingStateV2 memory)
    {
        if (kind == keccak256(bytes(ACTION_PREPARE_NEXT_PROOF))) {
            require(publicInputs.length >= 2, "SlashingAuthority: bad prepare inputs");
            address verifier = address(uint160(uint256(publicInputs[0])));
            if (address(conditionVerifierRegistry) != address(0)) {
                require(
                    conditionVerifierRegistry.isRegistered(verifier) && conditionVerifierRegistry.verifyIntegrity(verifier),
                    "SlashingAuthority: verifier not approved"
                );
            }
            return chainedProofV2._dryrun_prepare_next_proof(
                state, verifier, uint256(publicInputs[1]) != 0, publicInputs[2:], rawBytes
            );
        }
        if (kind == keccak256(bytes(ACTION_CHAIN_PROOF_VERIFY))) {
            require(publicInputs.length == 1, "SlashingAuthority: bad verify inputs");
            return chainedProofV2._dryrun_chain_proof_verify(state, uint256(publicInputs[0]), false);
        }
        if (kind == keccak256(bytes(ACTION_PASS_SIGNAL))) {
            require(publicInputs.length == 4, "SlashingAuthority: bad pass_signal inputs");
            return chainedProofV2._dryrun_chain_pass_signal(
                state,
                [uint256(publicInputs[0]), uint256(publicInputs[1])],
                [uint256(publicInputs[2]), uint256(publicInputs[3])]
            );
        }
        if (kind == keccak256(bytes(ACTION_STATIC_INPUT))) {
            require(publicInputs.length == 2, "SlashingAuthority: bad static_input inputs");
            return chainedProofV2._dryrun_chain_static_input(state, publicInputs[1], uint256(publicInputs[0]));
        }
        if (kind == keccak256(bytes(ACTION_VALIDATE_DATA_ROOT))) {
            require(publicInputs.length == 2, "SlashingAuthority: bad validate_data_root inputs");
            return chainedProofV2._dryrun_validate_data_root(
                state, address(uint160(uint256(publicInputs[0]))), uint256(publicInputs[1])
            );
        }
        revert("SlashingAuthority: unknown action");
    }
}
