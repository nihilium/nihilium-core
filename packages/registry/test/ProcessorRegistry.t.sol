// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ProcessorRegistry} from "../contracts/src/ProcessorRegistry.sol";
import {DatastreamRegistry} from "../contracts/src/DatastreamRegistry.sol";

contract MockDataStream {
    function isKnownDualRoot(bytes32) external pure returns (bool) {
        return false;
    }
}

/// @notice The registry's own rules: who a processor is, how its hybrid key ids are kept, and
///         what the slashing authority may do to its stake. SlashingAuthority.t.sol covers the
///         evidence that leads to a slash.
contract ProcessorRegistryTest is Test {
    ProcessorRegistry internal registry;
    address internal committee = makeAddr("committee");
    address internal rewards = makeAddr("rewards");
    address internal authority = makeAddr("authority");
    address internal processor = makeAddr("processor");
    address internal other = makeAddr("other");

    function setUp() public {
        registry = new ProcessorRegistry(committee, rewards, authority);
        vm.deal(processor, 100 ether);
        vm.deal(other, 100 ether);
        vm.prank(processor);
        registry.register(7 days, "p", "d", "http://p", "");
    }

    function _key(uint8 fill) internal pure returns (bytes memory k) {
        k = new bytes(2725);
        for (uint256 i = 0; i < k.length; i++) {
            k[i] = bytes1(fill);
        }
    }

    // ------------------------------------------------------------------ identity

    function test_anAddressRegistersOnce() public {
        assertTrue(registry.isActive(processor));
        assertTrue(registry.isKnown(processor));
        assertFalse(registry.isKnown(other));
        vm.prank(processor);
        vm.expectRevert("ProcessorRegistry: already registered");
        registry.register(1 days, "again", "", "", "");
    }

    // ------------------------------------------------------------------ hybrid keys

    function test_hybridKey_isStoredByItsHashAndPublishedInAnEvent() public {
        bytes memory key = _key(0x11);
        bytes32 id = keccak256(key);
        vm.expectEmit(true, true, false, true);
        emit ProcessorRegistry.KeyAdded(processor, id, ProcessorRegistry.ProcessorClass.GUARDIAN, bytes32(0), key);
        vm.prank(processor);
        assertEq(registry.setHybridKey(key, ProcessorRegistry.ProcessorClass.GUARDIAN, bytes32(0)), id);

        assertEq(registry.activeKey(processor), id);
        assertTrue(registry.isKeyActive(id));
        assertEq(registry.keyOwner(id), processor);
        ProcessorRegistry.KeyInfo memory info = registry.getKeyInfo(id);
        assertEq(uint256(info.class), uint256(ProcessorRegistry.ProcessorClass.GUARDIAN));
        assertEq(info.addedAt, block.timestamp);
        assertEq(info.deactivatedAt, 0);
    }

    function test_hybridKey_rotationRetiresTheOldKeyButKeepsItsOwner() public {
        bytes memory first = _key(0x11);
        bytes memory second = _key(0x22);
        vm.startPrank(processor);
        registry.setHybridKey(first, ProcessorRegistry.ProcessorClass.GUARDIAN, bytes32(0));
        vm.warp(block.timestamp + 100);
        registry.setHybridKey(second, ProcessorRegistry.ProcessorClass.TEE, bytes32("tdx"));
        vm.stopPrank();

        assertEq(registry.activeKey(processor), keccak256(second));
        assertFalse(registry.isKeyActive(keccak256(first)));
        // a package signed under the old key is still this processor's
        assertEq(registry.keyOwner(keccak256(first)), processor);
        assertEq(registry.getKeyInfo(keccak256(first)).deactivatedAt, block.timestamp);
        assertEq(registry.getProcessorKeys(processor).length, 2);
        assertEq(registry.getKeyInfo(keccak256(second)).platform, bytes32("tdx"));

        // a retired key does not come back, for anyone
        vm.prank(processor);
        vm.expectRevert("ProcessorRegistry: key already registered");
        registry.setHybridKey(first, ProcessorRegistry.ProcessorClass.GUARDIAN, bytes32(0));
    }

    function test_hybridKey_cannotBeTakenByAnotherProcessor() public {
        bytes memory key = _key(0x11);
        vm.prank(processor);
        registry.setHybridKey(key, ProcessorRegistry.ProcessorClass.GUARDIAN, bytes32(0));
        vm.startPrank(other);
        registry.register(1 days, "o", "", "", "");
        vm.expectRevert("ProcessorRegistry: key already registered");
        registry.setHybridKey(key, ProcessorRegistry.ProcessorClass.GUARDIAN, bytes32(0));
        vm.stopPrank();
    }

    function test_hybridKey_shapeIsChecked() public {
        vm.startPrank(processor);
        vm.expectRevert("ProcessorRegistry: bad hybrid key length");
        registry.setHybridKey(new bytes(2724), ProcessorRegistry.ProcessorClass.GUARDIAN, bytes32(0));
        vm.expectRevert("ProcessorRegistry: platform is for TEE keys");
        registry.setHybridKey(_key(0x11), ProcessorRegistry.ProcessorClass.GUARDIAN, bytes32("tdx"));
        vm.stopPrank();
        vm.prank(other);
        vm.expectRevert("ProcessorRegistry: not active");
        registry.setHybridKey(_key(0x11), ProcessorRegistry.ProcessorClass.GUARDIAN, bytes32(0));
    }

    function test_hybridKey_canBeRetiredWithoutAReplacement() public {
        bytes32 id = keccak256(_key(0x11));
        vm.startPrank(processor);
        registry.setHybridKey(_key(0x11), ProcessorRegistry.ProcessorClass.GUARDIAN, bytes32(0));
        registry.deactivateKey(id);
        vm.expectRevert("ProcessorRegistry: key already inactive");
        registry.deactivateKey(id);
        vm.stopPrank();
        assertEq(registry.activeKey(processor), bytes32(0));
        vm.prank(other);
        vm.expectRevert("ProcessorRegistry: not key owner");
        registry.deactivateKey(id);
    }

    // ------------------------------------------------------------------ stake holds and slashing

    function test_onlyTheSlashingAuthorityHoldsAndSlashes() public {
        vm.expectRevert("ProcessorRegistry: not slashing authority");
        registry.setStakeLock(processor, block.timestamp + 1 days);
        vm.expectRevert("ProcessorRegistry: not slashing authority");
        registry.slash(processor, address(0));
        vm.startPrank(authority);
        vm.expectRevert("ProcessorRegistry: unknown processor");
        registry.setStakeLock(other, block.timestamp + 1 days);
        vm.expectRevert("ProcessorRegistry: unknown processor");
        registry.slash(other, address(0));
        vm.stopPrank();
    }

    function test_aHoldDelaysWithdrawalUntilTheAuthorityLiftsIt() public {
        vm.startPrank(processor);
        registry.addStake{value: 5 ether}(address(0), 5 ether);
        registry.signalStakeRemoval(address(0), 5 ether);
        vm.stopPrank();

        uint256 start = block.timestamp;
        vm.prank(authority);
        registry.setStakeLock(processor, type(uint256).max);

        vm.warp(start + 365 days);
        vm.prank(processor);
        vm.expectRevert("ProcessorRegistry: stake is held for an open case");
        registry.finalizeStakeRemoval(address(0));

        vm.prank(authority);
        registry.setStakeLock(processor, 0);
        uint256 before = processor.balance;
        vm.prank(processor);
        registry.finalizeStakeRemoval(address(0));
        assertEq(processor.balance, before + 5 ether);
    }

    function test_slash_takesActiveAndPendingStakeAndRetiresTheProcessor() public {
        bytes32 id = keccak256(_key(0x11));
        vm.startPrank(processor);
        registry.setHybridKey(_key(0x11), ProcessorRegistry.ProcessorClass.GUARDIAN, bytes32(0));
        registry.addStake{value: 5 ether}(address(0), 5 ether);
        registry.signalStakeRemoval(address(0), 2 ether);
        vm.stopPrank();

        vm.prank(authority);
        registry.slash(processor, address(0));

        assertEq(rewards.balance, 5 ether);
        assertEq(registry.stakes(processor, address(0)), 0);
        assertFalse(registry.isActive(processor));
        assertTrue(registry.isKnown(processor));
        assertFalse(registry.isKeyActive(id));
        assertEq(registry.keyOwner(id), processor);
        assertEq(registry.getProcessorInfo(processor).slashedAt, block.timestamp);

        // nothing is left to withdraw, and the address cannot start over
        vm.startPrank(processor);
        vm.expectRevert("ProcessorRegistry: not active");
        registry.finalizeStakeRemoval(address(0));
        vm.expectRevert("ProcessorRegistry: already registered");
        registry.register(1 days, "again", "", "", "");
        vm.stopPrank();

        // slashing again finds nothing and does not revert
        vm.prank(authority);
        registry.slash(processor, address(0));
        assertEq(rewards.balance, 5 ether);
    }
}

/// @notice A datastream operator is its Ethereum address; slashing is by operator.
contract DatastreamRegistryTest is Test {
    DatastreamRegistry internal registry;
    address internal authority = makeAddr("authority");
    address internal rewards = makeAddr("rewards");
    address internal operator = makeAddr("operator");

    function setUp() public {
        registry = new DatastreamRegistry(makeAddr("committee"), rewards, authority);
        vm.deal(operator, 10 ether);
    }

    function test_slash_byOperator_takesStakeAndEndsTheRegistration() public {
        MockDataStream stream = new MockDataStream();
        vm.startPrank(operator);
        registry.register(address(stream), 100, "ds", "datastream", "http://localhost", "");
        registry.addStake{value: 3 ether}(address(0), 3 ether);
        registry.signalStakeRemoval(address(0), 1 ether);
        vm.stopPrank();
        assertTrue(registry.isActiveOperator(operator));

        vm.expectRevert("DatastreamRegistry: not slashing authority");
        registry.slash(operator, address(0));
        vm.startPrank(authority);
        vm.expectRevert("DatastreamRegistry: unknown operator");
        registry.slash(makeAddr("stranger"), address(0));
        registry.slash(operator, address(0));
        vm.stopPrank();

        assertEq(rewards.balance, 3 ether);
        assertFalse(registry.isActiveOperator(operator));
        // the contract stays on record, so no one else can register it
        assertTrue(registry.contractRegistered(address(stream)));
        MockDataStream second = new MockDataStream();
        vm.prank(operator);
        vm.expectRevert("DatastreamRegistry: already registered");
        registry.register(address(second), 100, "ds", "again", "", "");
    }
}
