// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.27;

import {Script, console} from "forge-std/Script.sol";
import {ConditionVerifierRegistry} from "../contracts/src/ConditionVerifierRegistry.sol";

/// Deploys the ConditionVerifierRegistry on its own; ProcessorRegistry is already live and is not
/// touched. Fill it afterwards with packages/core/scripts/condition_registry.ts (sync --apply),
/// signed by the committee.
///
///   PRIVATE_KEY        deployer
///   COMMITTEE_ADDRESS  committee (default: the deployer)
contract DeployConditionRegistryScript is Script {
    /// Keys exposed in git history. Never deploy from them or hand them a role.
    address internal constant LEAKED_1 = 0x91B24a8c70dc2Cfc5FA26288F127b8bbDC09F224;
    address internal constant LEAKED_2 = 0x39a096E190d9e7A6fFE9f886CCf889E0284096BE;

    function run() public {
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerPrivateKey);
        address committee = vm.envOr("COMMITTEE_ADDRESS", deployer);

        require(deployer != LEAKED_1 && deployer != LEAKED_2, "deployer key is compromised");
        require(committee != LEAKED_1 && committee != LEAKED_2, "committee key is compromised");

        vm.startBroadcast(deployerPrivateKey);
        ConditionVerifierRegistry registry = new ConditionVerifierRegistry(committee);
        vm.stopBroadcast();

        console.log("ConditionVerifierRegistry deployed at:", address(registry));
        console.log("committee:", committee);
    }
}
