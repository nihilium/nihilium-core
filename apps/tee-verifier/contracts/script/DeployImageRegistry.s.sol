// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console} from "forge-std/Script.sol";
import {ImageRegistry} from "../src/ImageRegistry.sol";

/// Deploy:
///   GOVERNANCE=0x… GUARDIAN=0x… DELAY_SECONDS=604800 \
///   forge script script/DeployImageRegistry.s.sol --rpc-url $RPC --broadcast --ledger
///
/// The script refuses the known-compromised keys as deployer (msg.sender is the broadcasting
/// account) and as either role. On Sepolia, broadcast with an explicit --gas-limit taken from
/// the node's estimate (+20%): forge's local estimate undercounts the code deposit.
/// After deploying, pin the address and `cast codehash` in crates/policy.
contract DeployImageRegistry is Script {
    /// Keys exposed in git history. Never deploy from them or hand them a role.
    address internal constant LEAKED_1 = 0x91B24a8c70dc2Cfc5FA26288F127b8bbDC09F224;
    address internal constant LEAKED_2 = 0x39a096E190d9e7A6fFE9f886CCf889E0284096BE;

    function run() external returns (ImageRegistry reg) {
        address governance = vm.envAddress("GOVERNANCE");
        address guardian = vm.envAddress("GUARDIAN");
        uint64 delay = uint64(vm.envUint("DELAY_SECONDS"));
        _notLeaked(msg.sender, "deployer key is compromised");
        _notLeaked(governance, "governance key is compromised");
        _notLeaked(guardian, "guardian key is compromised");
        vm.startBroadcast();
        reg = new ImageRegistry(governance, guardian, delay);
        vm.stopBroadcast();
        console.log("ImageRegistry", address(reg));
        console.log("codehash");
        console.logBytes32(address(reg).codehash);
    }

    function _notLeaked(address a, string memory why) internal pure {
        require(a != LEAKED_1 && a != LEAKED_2, why);
    }
}
