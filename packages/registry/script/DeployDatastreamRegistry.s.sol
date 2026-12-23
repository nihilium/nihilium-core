// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.27;

import {Script, console} from "forge-std/Script.sol";
import {DatastreamRegistry} from "../contracts/src/DatastreamRegistry.sol";

/// Deploys the DatastreamRegistry on its own; the other registries are already live and are not
/// touched. Register datastreams afterwards with the registry-manager CLI
/// (`datastream register`), signed by each datastream's operator.
///
///   PRIVATE_KEY                 deployer (gets no role)
///   COMMITTEE_ADDRESS           committee (required)
///   REWARD_RECIPIENT_ADDRESS    reward recipient (default: the committee)
///   SLASHING_AUTHORITY_ADDRESS  slashing authority (default: the committee)
///
/// On Sepolia, forge's local gas estimate is far too low for the code deposit: broadcast with an
/// explicit --gas-limit taken from the node's estimate (+20%), as for the other registries.
contract DeployDatastreamRegistryScript is Script {
    /// Keys exposed in git history. Never deploy from them or hand them a role.
    address internal constant LEAKED_1 = 0x91B24a8c70dc2Cfc5FA26288F127b8bbDC09F224;
    address internal constant LEAKED_2 = 0x39a096E190d9e7A6fFE9f886CCf889E0284096BE;

    function run() public {
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerPrivateKey);
        address committee = vm.envAddress("COMMITTEE_ADDRESS");
        address rewardRecipient = vm.envOr("REWARD_RECIPIENT_ADDRESS", committee);
        address slashingAuthority = vm.envOr("SLASHING_AUTHORITY_ADDRESS", committee);

        _notLeaked(deployer, "deployer key is compromised");
        _notLeaked(committee, "committee key is compromised");
        _notLeaked(rewardRecipient, "reward recipient key is compromised");
        _notLeaked(slashingAuthority, "slashing authority key is compromised");

        vm.startBroadcast(deployerPrivateKey);
        DatastreamRegistry registry = new DatastreamRegistry(committee, rewardRecipient, slashingAuthority);
        vm.stopBroadcast();

        console.log("DatastreamRegistry deployed at:", address(registry));
        console.log("committee:", committee);
        console.log("rewardRecipient:", rewardRecipient);
        console.log("slashingAuthority:", slashingAuthority);
    }

    function _notLeaked(address a, string memory why) internal pure {
        require(a != LEAKED_1 && a != LEAKED_2, why);
    }
}
