// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {Test} from "forge-std/Test.sol";
import {IVerifier} from "@nihilium/core/contracts/Interfaces.sol";
import {ConditionVerifierRegistry} from "../contracts/src/ConditionVerifierRegistry.sol";
import {ConditionRole, ConditionKind} from "../contracts/src/Interfaces.sol";

contract PureVerifier is IVerifier {
    function verify(bytes calldata, bytes32[] calldata) external pure returns (bool) {
        return true;
    }
}

/// Stand-in for ZKPassportProof: verify() reads its own storage.
contract LearnedVerifier is IVerifier {
    mapping(bytes32 => bool) public known;

    function learn(bytes32 k) external {
        known[k] = true;
    }

    function verify(bytes calldata, bytes32[] calldata pi) external view returns (bool) {
        return pi.length != 0 && known[pi[0]];
    }
}

/// Stand-in for DKIMRegistry: a state dependency that is not a verifier.
contract KeyStore {
    mapping(bytes32 => bool) public valid;
}

contract ConditionVerifierRegistryTest is Test {
    ConditionVerifierRegistry internal registry;

    address internal committee = makeAddr("committee");
    address internal stranger = makeAddr("stranger");

    PureVerifier internal pureVerifier;
    LearnedVerifier internal learned;
    KeyStore internal keyStore;

    address[] internal noDeps;

    function setUp() public {
        registry = new ConditionVerifierRegistry(committee);
        pureVerifier = new PureVerifier();
        learned = new LearnedVerifier();
        keyStore = new KeyStore();
    }

    // ---------------------------------------------------------------- helpers

    function _register(
        address addr,
        ConditionRole role,
        ConditionKind kind,
        address[] memory deps,
        string memory name
    ) internal {
        vm.prank(committee);
        registry.register(addr, role, kind, deps, name, "desc");
    }

    function _deps(address a) internal pure returns (address[] memory d) {
        d = new address[](1);
        d[0] = a;
    }

    function _deps(address a, address b) internal pure returns (address[] memory d) {
        d = new address[](2);
        d[0] = a;
        d[1] = b;
    }

    function _registerKeyStore() internal {
        _register(
            address(keyStore), ConditionRole.DEPENDENCY, ConditionKind.VIEW, _deps(address(keyStore)), "keystore"
        );
    }

    // ---------------------------------------------------------------- shape

    function test_registerPureCondition() public {
        _register(address(pureVerifier), ConditionRole.CONDITION, ConditionKind.PURE, noDeps, "pure");

        assertTrue(registry.isRegistered(address(pureVerifier)));
        assertTrue(registry.isActive(address(pureVerifier)));
        assertFalse(registry.isView(address(pureVerifier)));
        assertEq(uint8(registry.getKind(address(pureVerifier))), uint8(ConditionKind.PURE));
        assertEq(registry.getStateDeps(address(pureVerifier)).length, 0);
        assertEq(registry.getCodeHash(address(pureVerifier)), address(pureVerifier).codehash);
        assertTrue(registry.verifyIntegrity(address(pureVerifier)));
        assertEq(registry.addressOf("pure"), address(pureVerifier));

        ConditionVerifierRegistry.Entry memory e = registry.getEntry(address(pureVerifier));
        assertEq(e.name, "pure");
        assertEq(e.description, "desc");
    }

    function test_registerViewConditionWithDeps() public {
        _registerKeyStore();
        _register(
            address(learned),
            ConditionRole.CONDITION,
            ConditionKind.VIEW,
            _deps(address(learned), address(keyStore)),
            "learned"
        );

        assertTrue(registry.isView(address(learned)));
        address[] memory deps = registry.getStateDeps(address(learned));
        assertEq(deps.length, 2);
        assertEq(deps[0], address(learned));
        assertEq(deps[1], address(keyStore));
        assertTrue(registry.verifyIntegrity(address(learned)));
    }

    function test_pureWithDepsReverts() public {
        vm.prank(committee);
        vm.expectRevert("ConditionVerifierRegistry: PURE has no state deps");
        registry.register(
            address(pureVerifier), ConditionRole.CONDITION, ConditionKind.PURE, _deps(address(pureVerifier)), "p", ""
        );
    }

    function test_viewWithoutDepsReverts() public {
        vm.prank(committee);
        vm.expectRevert("ConditionVerifierRegistry: VIEW needs state deps");
        registry.register(address(learned), ConditionRole.CONDITION, ConditionKind.VIEW, noDeps, "l", "");
    }

    function test_unregisteredDepReverts() public {
        vm.prank(committee);
        vm.expectRevert("ConditionVerifierRegistry: dep not registered");
        registry.register(
            address(learned), ConditionRole.CONDITION, ConditionKind.VIEW, _deps(address(keyStore)), "l", ""
        );
    }

    function test_duplicateDepReverts() public {
        vm.prank(committee);
        vm.expectRevert("ConditionVerifierRegistry: duplicate dep");
        registry.register(
            address(learned),
            ConditionRole.CONDITION,
            ConditionKind.VIEW,
            _deps(address(learned), address(learned)),
            "l",
            ""
        );
    }

    function test_noCodeReverts() public {
        vm.prank(committee);
        vm.expectRevert("ConditionVerifierRegistry: no code at address");
        registry.register(makeAddr("eoa"), ConditionRole.CONDITION, ConditionKind.PURE, noDeps, "eoa", "");
    }

    function test_emptyNameReverts() public {
        vm.prank(committee);
        vm.expectRevert("ConditionVerifierRegistry: empty name");
        registry.register(address(pureVerifier), ConditionRole.CONDITION, ConditionKind.PURE, noDeps, "", "");
    }

    function test_doubleRegisterReverts() public {
        _register(address(pureVerifier), ConditionRole.CONDITION, ConditionKind.PURE, noDeps, "pure");
        vm.prank(committee);
        vm.expectRevert("ConditionVerifierRegistry: already registered");
        registry.register(address(pureVerifier), ConditionRole.CONDITION, ConditionKind.PURE, noDeps, "pure", "");
    }

    // ---------------------------------------------------------------- roles

    function test_dependencyIsNotARegisteredCondition() public {
        _registerKeyStore();
        assertTrue(registry.isActive(address(keyStore)));
        assertFalse(registry.isRegistered(address(keyStore)));
        assertTrue(registry.verifyIntegrity(address(keyStore)));
    }

    function test_activeByRole() public {
        _registerKeyStore();
        _register(address(pureVerifier), ConditionRole.CONDITION, ConditionKind.PURE, noDeps, "pure");
        _register(
            address(learned), ConditionRole.CONDITION, ConditionKind.VIEW, _deps(address(learned)), "learned"
        );

        assertEq(registry.getActiveEntries().length, 3);
        address[] memory conditions = registry.getActiveByRole(ConditionRole.CONDITION);
        assertEq(conditions.length, 2);
        assertEq(conditions[0], address(pureVerifier));
        assertEq(conditions[1], address(learned));
        address[] memory deps = registry.getActiveByRole(ConditionRole.DEPENDENCY);
        assertEq(deps.length, 1);
        assertEq(deps[0], address(keyStore));

        vm.prank(committee);
        registry.deregister(address(pureVerifier));
        assertEq(registry.getActiveByRole(ConditionRole.CONDITION).length, 1);
        assertEq(registry.getAllEntries().length, 3);
    }

    // ---------------------------------------------------------------- integrity

    function test_integrityFailsWhenOwnCodeChanges() public {
        _register(address(pureVerifier), ConditionRole.CONDITION, ConditionKind.PURE, noDeps, "pure");
        vm.etch(address(pureVerifier), address(learned).code);
        assertFalse(registry.verifyIntegrity(address(pureVerifier)));
    }

    function test_integrityFailsWhenDepCodeChanges() public {
        _registerKeyStore();
        _register(
            address(learned),
            ConditionRole.CONDITION,
            ConditionKind.VIEW,
            _deps(address(learned), address(keyStore)),
            "learned"
        );
        vm.etch(address(keyStore), address(pureVerifier).code);
        assertFalse(registry.verifyIntegrity(address(learned)));
    }

    function test_integrityFailsWhenDepDeregistered() public {
        _registerKeyStore();
        _register(
            address(learned),
            ConditionRole.CONDITION,
            ConditionKind.VIEW,
            _deps(address(learned), address(keyStore)),
            "learned"
        );
        vm.prank(committee);
        registry.deregister(address(keyStore));
        assertTrue(registry.isRegistered(address(learned)));
        assertFalse(registry.verifyIntegrity(address(learned)));
    }

    function test_storageChangeDoesNotBreakIntegrity() public {
        _register(
            address(learned), ConditionRole.CONDITION, ConditionKind.VIEW, _deps(address(learned)), "learned"
        );
        learned.learn(bytes32(uint256(1)));
        assertTrue(registry.verifyIntegrity(address(learned)));
    }

    // ---------------------------------------------------------------- history

    function test_historySurvivesReregistration() public {
        vm.roll(100);
        _register(address(pureVerifier), ConditionRole.CONDITION, ConditionKind.PURE, noDeps, "pure");
        vm.roll(200);
        vm.prank(committee);
        registry.deregister(address(pureVerifier));
        vm.roll(300);
        _register(address(pureVerifier), ConditionRole.CONDITION, ConditionKind.PURE, noDeps, "pure");

        assertFalse(registry.wasRegisteredAt(address(pureVerifier), 99));
        assertTrue(registry.wasRegisteredAt(address(pureVerifier), 100));
        assertTrue(registry.wasRegisteredAt(address(pureVerifier), 199));
        assertFalse(registry.wasRegisteredAt(address(pureVerifier), 200));
        assertFalse(registry.wasRegisteredAt(address(pureVerifier), 299));
        assertTrue(registry.wasRegisteredAt(address(pureVerifier), 300));
        assertTrue(registry.wasRegisteredAt(address(pureVerifier), 10_000));

        ConditionVerifierRegistry.Registration[] memory h = registry.getHistory(address(pureVerifier));
        assertEq(h.length, 2);
        assertEq(h[0].fromBlock, 100);
        assertEq(h[0].toBlock, 200);
        assertEq(h[1].fromBlock, 300);
        assertEq(h[1].toBlock, 0);
        assertEq(registry.getAllEntries().length, 1);
    }

    function test_reregistrationCapturesNewMetadata() public {
        _register(
            address(learned), ConditionRole.CONDITION, ConditionKind.VIEW, _deps(address(learned)), "learned"
        );
        vm.prank(committee);
        registry.deregister(address(learned));
        _register(address(learned), ConditionRole.DEPENDENCY, ConditionKind.PURE, noDeps, "learned");
        assertFalse(registry.isView(address(learned)));
        assertFalse(registry.isRegistered(address(learned)));
        assertEq(registry.getStateDeps(address(learned)).length, 0);
    }

    function test_deregisterInactiveReverts() public {
        vm.prank(committee);
        vm.expectRevert("ConditionVerifierRegistry: not active");
        registry.deregister(address(pureVerifier));
    }

    // ---------------------------------------------------------------- names

    function test_aliasResolves() public {
        _register(
            address(learned), ConditionRole.CONDITION, ConditionKind.VIEW, _deps(address(learned)), "ZKPassportProof"
        );
        vm.prank(committee);
        registry.setAlias("ZKPassportAgeProof", address(learned));
        assertEq(registry.addressOf("ZKPassportAgeProof"), address(learned));
        assertEq(registry.addressOf("ZKPassportProof"), address(learned));
        assertEq(registry.addressOf("unknown"), address(0));
    }

    function test_aliasToInactiveReverts() public {
        vm.prank(committee);
        vm.expectRevert("ConditionVerifierRegistry: not active");
        registry.setAlias("x", address(pureVerifier));
    }

    function test_nameTakenByActiveEntryReverts() public {
        _register(address(pureVerifier), ConditionRole.CONDITION, ConditionKind.PURE, noDeps, "same");
        PureVerifier other = new PureVerifier();
        vm.prank(committee);
        vm.expectRevert("ConditionVerifierRegistry: name taken");
        registry.register(address(other), ConditionRole.CONDITION, ConditionKind.PURE, noDeps, "same", "");
    }

    function test_redeploymentTakesOverName() public {
        _register(address(pureVerifier), ConditionRole.CONDITION, ConditionKind.PURE, noDeps, "same");
        vm.prank(committee);
        registry.deregister(address(pureVerifier));
        PureVerifier other = new PureVerifier();
        _register(address(other), ConditionRole.CONDITION, ConditionKind.PURE, noDeps, "same");
        assertEq(registry.addressOf("same"), address(other));
    }

    // ---------------------------------------------------------------- access

    function test_onlyCommittee() public {
        vm.startPrank(stranger);
        vm.expectRevert("ConditionVerifierRegistry: not committee");
        registry.register(address(pureVerifier), ConditionRole.CONDITION, ConditionKind.PURE, noDeps, "p", "");
        vm.expectRevert("ConditionVerifierRegistry: not committee");
        registry.deregister(address(pureVerifier));
        vm.expectRevert("ConditionVerifierRegistry: not committee");
        registry.setAlias("p", address(pureVerifier));
        vm.expectRevert("ConditionVerifierRegistry: not committee");
        registry.transferCommittee(stranger);
        vm.stopPrank();
    }

    function test_transferCommittee() public {
        vm.prank(committee);
        registry.transferCommittee(stranger);
        assertEq(registry.committee(), stranger);
        _registerAs(stranger);
    }

    function _registerAs(address who) internal {
        vm.prank(who);
        registry.register(address(pureVerifier), ConditionRole.CONDITION, ConditionKind.PURE, noDeps, "p", "");
        assertTrue(registry.isRegistered(address(pureVerifier)));
    }
}
