// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ImageRegistry} from "../src/ImageRegistry.sol";

contract ImageRegistryTest is Test {
    ImageRegistry reg;
    address gov = address(0x6001);
    address guard = address(0x6002);
    address rando = address(0x6003);
    uint64 constant DELAY = 7 days;
    bytes32 constant ID = keccak256("image-1");

    function setUp() public {
        vm.warp(1_000_000);
        reg = new ImageRegistry(gov, guard, DELAY);
    }

    function img(bytes32 id) internal pure returns (ImageRegistry.Image memory i) {
        i.imageId = id;
        i.sourceCommit = bytes20(keccak256("commit"));
        i.buildManifestHash = keccak256("manifest");
        i.policyHash = keccak256("policy");
        // Caller-supplied timing fields must be ignored.
        i.proposedAt = 1;
        i.activeFrom = 1;
        i.revokedAt = 0;
    }

    function test_proposeIsTimelocked() public {
        vm.prank(gov);
        reg.propose(img(ID));
        assertFalse(reg.isAcceptable(ID));
        ImageRegistry.Image memory s = reg.status(ID);
        assertEq(s.proposedAt, 1_000_000);
        assertEq(s.activeFrom, 1_000_000 + DELAY);
        assertEq(s.policyHash, keccak256("policy"));

        vm.warp(1_000_000 + DELAY - 1);
        assertFalse(reg.isAcceptable(ID));
        vm.warp(1_000_000 + DELAY);
        assertTrue(reg.isAcceptable(ID));
    }

    function test_onlyGovernanceProposes() public {
        vm.prank(guard);
        vm.expectRevert(ImageRegistry.NotGovernance.selector);
        reg.propose(img(ID));
        vm.prank(rando);
        vm.expectRevert(ImageRegistry.NotGovernance.selector);
        reg.propose(img(ID));
    }

    function test_cannotProposeTwiceOrZero() public {
        vm.startPrank(gov);
        reg.propose(img(ID));
        vm.expectRevert(abi.encodeWithSelector(ImageRegistry.AlreadyProposed.selector, ID));
        reg.propose(img(ID));
        vm.expectRevert(ImageRegistry.ZeroImageId.selector);
        reg.propose(img(bytes32(0)));
        vm.stopPrank();
    }

    function test_revokeIsImmediateAndPermanent() public {
        vm.prank(gov);
        reg.propose(img(ID));
        vm.warp(block.timestamp + DELAY);
        assertTrue(reg.isAcceptable(ID));

        vm.prank(guard);
        reg.revoke(ID, "tcb");
        assertFalse(reg.isAcceptable(ID));
        assertEq(reg.status(ID).revokedAt, block.timestamp);

        // No way back.
        vm.prank(gov);
        vm.expectRevert(abi.encodeWithSelector(ImageRegistry.AlreadyProposed.selector, ID));
        reg.propose(img(ID));
        vm.prank(gov);
        vm.expectRevert(abi.encodeWithSelector(ImageRegistry.AlreadyRevoked.selector, ID));
        reg.revoke(ID, "again");
        vm.warp(block.timestamp + 365 days);
        assertFalse(reg.isAcceptable(ID));
    }

    function test_revokeBeforeActivation() public {
        vm.prank(gov);
        reg.propose(img(ID));
        vm.prank(gov);
        reg.revoke(ID, "bad build");
        vm.warp(block.timestamp + DELAY);
        assertFalse(reg.isAcceptable(ID));
    }

    function test_revokeRoles() public {
        vm.prank(gov);
        reg.propose(img(ID));
        vm.prank(rando);
        vm.expectRevert(ImageRegistry.NotGovernanceOrGuardian.selector);
        reg.revoke(ID, "x");
        vm.prank(guard);
        vm.expectRevert(abi.encodeWithSelector(ImageRegistry.UnknownImage.selector, keccak256("nope")));
        reg.revoke(keccak256("nope"), "x");
    }

    function test_unknownImageNotAcceptable() public view {
        assertFalse(reg.isAcceptable(ID));
        assertEq(reg.status(ID).proposedAt, 0);
    }

    function test_governanceTransferIsTimelocked() public {
        vm.prank(gov);
        reg.proposeGovernance(rando);
        vm.prank(rando);
        vm.expectRevert(abi.encodeWithSelector(ImageRegistry.TooEarly.selector, uint64(block.timestamp) + DELAY));
        reg.acceptGovernance();
        vm.prank(guard);
        vm.expectRevert(ImageRegistry.NotPending.selector);
        reg.acceptGovernance();

        vm.warp(block.timestamp + DELAY);
        vm.prank(rando);
        reg.acceptGovernance();
        assertEq(reg.governance(), rando);

        vm.prank(gov);
        vm.expectRevert(ImageRegistry.NotGovernance.selector);
        reg.propose(img(ID));
    }

    function test_guardianTransferIsTimelockedAndCancellable() public {
        vm.prank(guard);
        vm.expectRevert(ImageRegistry.NotGovernance.selector);
        reg.proposeGuardian(rando);

        vm.prank(gov);
        reg.proposeGuardian(rando);
        vm.prank(gov);
        reg.cancelPending();
        vm.warp(block.timestamp + DELAY);
        vm.prank(rando);
        vm.expectRevert(ImageRegistry.NotPending.selector);
        reg.acceptGuardian();

        vm.prank(gov);
        reg.proposeGuardian(rando);
        vm.warp(block.timestamp + DELAY);
        vm.prank(rando);
        reg.acceptGuardian();
        assertEq(reg.guardian(), rando);
    }

    function test_constructorChecks() public {
        vm.expectRevert(ImageRegistry.ZeroAddress.selector);
        new ImageRegistry(address(0), guard, DELAY);
        vm.expectRevert(ImageRegistry.ZeroDelay.selector);
        new ImageRegistry(gov, guard, 0);
    }

    function test_enumeration() public {
        vm.startPrank(gov);
        reg.propose(img(ID));
        reg.propose(img(keccak256("image-2")));
        vm.stopPrank();
        assertEq(reg.imageCount(), 2);
        assertEq(reg.imageIdAt(1), keccak256("image-2"));
    }
}
