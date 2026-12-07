// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console} from "forge-std/Test.sol";
import {ProcessorRegistry} from "../contracts/src/ProcessorRegistry.sol";
import {DatastreamRegistry} from "../contracts/src/DatastreamRegistry.sol";
import {Bandersnatch} from "../contracts/src/lib/Bandersnatch.sol";

/// @notice Registry proofs of possession end to end: the Rust reference (crypto-rs `pok`, through
///         `nihilium-cli registry-pok`) builds the proof, the registries verify it.
/// @dev Needs `forge test --ffi` and `cargo build --release -p nihilium-crypto --bin nihilium-cli`.
contract MockDataStream {
    function isKnownDualRoot(bytes32) external pure returns (bool) {
        return false;
    }
}

contract ProcessorRegistryPoKTest is Test {
    ProcessorRegistry internal registry;
    DatastreamRegistry internal dsRegistry;
    address internal processor;

    uint256 internal constant CHAIN_ID = 31_337;
    uint256 internal constant HE = 0;
    uint256 internal constant SIGNING = 1;
    // secret scalars (decimal, < r)
    string internal constant SK_A = "8102010537490134909725465709045916084156293975856861089376784589763568355248";
    string internal constant SK_B = "1234567890123456789012345678901234567890123456789012345678901234567";

    struct Args {
        uint256 keyX;
        uint256 keyY;
        uint256 keyType;
        uint256 rx;
        uint256 ry;
        uint256 s;
        uint256 qx;
        uint256 qy;
    }

    function setUp() public {
        vm.chainId(CHAIN_ID);
        processor = makeAddr("processor");
        registry = new ProcessorRegistry(makeAddr("committee"), makeAddr("rewards"), makeAddr("slash"));
        dsRegistry = new DatastreamRegistry(makeAddr("committee"), makeAddr("rewards"), makeAddr("slash"));
        vm.prank(processor);
        registry.register(100, "test", "proc", "http://localhost", "");
    }

    // ------------------------------------------------------------------------------------------- helpers

    function _cli() internal view returns (string memory) {
        return string.concat(vm.projectRoot(), "/../../target/release/nihilium-cli");
    }

    function _prove(
        string memory sk,
        uint256 keyType,
        address sender,
        address reg,
        uint256 chainId,
        string memory mutate
    ) internal returns (Args memory a) {
        string[] memory cmd = new string[](14);
        cmd[0] = _cli();
        cmd[1] = "registry-pok";
        cmd[2] = "--sk";
        cmd[3] = sk;
        cmd[4] = "--chain-id";
        cmd[5] = vm.toString(chainId);
        cmd[6] = "--registry";
        cmd[7] = vm.toString(reg);
        cmd[8] = "--sender";
        cmd[9] = vm.toString(sender);
        cmd[10] = "--key-type";
        cmd[11] = vm.toString(keyType);
        cmd[12] = "--mutate";
        cmd[13] = mutate;
        bytes memory out = vm.ffi(cmd);
        (a.keyX, a.keyY, a.keyType, a.rx, a.ry, a.s, a.qx, a.qy) =
            abi.decode(out, (uint256, uint256, uint256, uint256, uint256, uint256, uint256, uint256));
    }

    function _prove(string memory sk, uint256 keyType) internal returns (Args memory) {
        return _prove(sk, keyType, processor, address(registry), CHAIN_ID, "none");
    }

    function _add(Args memory a) internal {
        vm.prank(processor);
        registry.addKey(a.keyX, a.keyY, ProcessorRegistry.KeyType(a.keyType), a.rx, a.ry, a.s, a.qx, a.qy);
    }

    function _expectRejected(Args memory a) internal {
        vm.expectRevert("ProcessorRegistry: invalid key PoK");
        _add(a);
    }

    // ------------------------------------------------------------------------------------------- happy paths

    function test_he_and_signing_keys_register() public {
        Args memory he = _prove(SK_A, HE);
        Args memory sig = _prove(SK_B, SIGNING);
        uint256 g = gasleft();
        _add(he);
        console.log("addKey gas (HE):", g - gasleft());
        _add(sig);
        bytes32 heId = keccak256(abi.encodePacked(he.keyX, he.keyY));
        assertTrue(registry.isKeyActive(heId));
        assertEq(uint256(registry.getKeyInfo(heId).keyType), HE);
        assertEq(registry.getKeyInfo(heId).owner, processor);
        assertEq(registry.getProcessorKeys(processor).length, 2);
    }

    function test_same_key_cannot_register_twice() public {
        _add(_prove(SK_A, HE));
        Args memory again = _prove(SK_A, SIGNING); // fresh proof, same key
        vm.expectRevert("ProcessorRegistry: key already registered");
        _add(again);
    }

    // ------------------------------------------------------------------------------------------- replay

    function test_proof_for_another_sender_is_rejected() public {
        _expectRejected(_prove(SK_A, HE, makeAddr("someoneElse"), address(registry), CHAIN_ID, "none"));
    }

    function test_proof_for_another_registry_is_rejected() public {
        _expectRejected(_prove(SK_A, HE, processor, makeAddr("otherRegistry"), CHAIN_ID, "none"));
    }

    function test_proof_for_another_chain_is_rejected() public {
        _expectRejected(_prove(SK_A, HE, processor, address(registry), 1, "none"));
    }

    function test_proof_for_another_key_type_is_rejected() public {
        Args memory a = _prove(SK_A, HE);
        a.keyType = SIGNING;
        _expectRejected(a);
    }

    // ------------------------------------------------------------------------------------------- forgeries

    function test_changed_R_is_rejected() public {
        _expectRejected(_prove(SK_A, HE, processor, address(registry), CHAIN_ID, "r"));
    }

    function test_changed_s_is_rejected() public {
        _expectRejected(_prove(SK_A, HE, processor, address(registry), CHAIN_ID, "s"));
    }

    function test_s_plus_r_is_rejected() public {
        Args memory a = _prove(SK_A, HE);
        a.s += Bandersnatch.R; // same s mod r, non-canonical
        _expectRejected(a);
    }

    function test_wrong_quarter_is_rejected() public {
        _expectRejected(_prove(SK_A, HE, processor, address(registry), CHAIN_ID, "q"));
    }

    function test_key_outside_subgroup_is_rejected() public {
        // key + T (T = (0, -1)) is on the curve but has no Q with 4Q = key + T
        _expectRejected(_prove(SK_A, HE, processor, address(registry), CHAIN_ID, "pt"));
    }

    function test_identity_key_is_rejected() public {
        _expectRejected(_prove(SK_A, HE, processor, address(registry), CHAIN_ID, "identity"));
    }

    function test_non_canonical_coordinates_are_rejected() public {
        Args memory a = _prove(SK_A, HE);
        a.keyX += Bandersnatch.P;
        _expectRejected(a);
        Args memory b = _prove(SK_A, HE);
        b.qy += Bandersnatch.P;
        _expectRejected(b);
    }

    function test_unregistered_processor_cannot_add_keys() public {
        Args memory a = _prove(SK_A, HE, makeAddr("stranger"), address(registry), CHAIN_ID, "none");
        vm.prank(makeAddr("stranger"));
        vm.expectRevert("ProcessorRegistry: not active");
        registry.addKey(a.keyX, a.keyY, ProcessorRegistry.KeyType.HE, a.rx, a.ry, a.s, a.qx, a.qy);
    }

    // ------------------------------------------------------------------------------------------- datastream registry

    function test_datastream_signing_key_registers_and_is_bound_to_its_registry() public {
        address operator = makeAddr("operator");
        MockDataStream stream = new MockDataStream();
        vm.prank(operator);
        dsRegistry.register(address(stream), 100, "ds", "datastream", "http://localhost", "");

        Args memory a = _prove(SK_A, SIGNING, operator, address(dsRegistry), CHAIN_ID, "none");
        vm.prank(operator);
        dsRegistry.addKey(a.keyX, a.keyY, a.rx, a.ry, a.s, a.qx, a.qy);
        assertTrue(dsRegistry.isKeyActive(keccak256(abi.encodePacked(a.keyX, a.keyY))));

        // a proof made for the processor registry does not register in the datastream registry
        Args memory b = _prove(SK_B, SIGNING, operator, address(registry), CHAIN_ID, "none");
        vm.prank(operator);
        vm.expectRevert("DatastreamRegistry: invalid key PoK");
        dsRegistry.addKey(b.keyX, b.keyY, b.rx, b.ry, b.s, b.qx, b.qy);
    }
}
