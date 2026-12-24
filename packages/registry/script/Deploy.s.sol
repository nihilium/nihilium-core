// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.27;

import {Script, console} from "forge-std/Script.sol";
import {ProcessorRegistry} from "../contracts/src/ProcessorRegistry.sol";
import {SlashingAuthority} from "../contracts/src/SlashingAuthority.sol";

/// Deploys the processor registry with its slashing authority and the two key checks the
/// authority calls.
///
/// Environment:
///   PRIVATE_KEY                  deployer; becomes committee and reward recipient unless set below
///   COMMITTEE, REWARD_RECIPIENT  optional addresses
///   CHAINED_PROOF_V2             deployed ChainedProofV2 of the core package
///   OPENING_VERIFIER             deployed OpeningVerifier of the core package
///   CONDITION_VERIFIER_REGISTRY  optional; unset means a replay may use any verifier
///   RESPONSE_WINDOW_SECONDS      time a party has for each on-chain answer
///   EARLY_RELEASE_BOND, FORCED_EXECUTION_BOND   in wei; size them near the gas an answer costs
contract DeployScript is Script {
    function run() public {
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerPrivateKey);
        address committee = vm.envOr("COMMITTEE", deployer);
        address rewardRecipient = vm.envOr("REWARD_RECIPIENT", committee);

        // The key checks are built with their own compiler profile (see foundry.toml), so they
        // are deployed from their artifacts.
        bytes memory p521Code = vm.getCode("P521.sol:P521KeyCheck");
        bytes memory mlkemCode = vm.getCode("MLKEM1024.sol:MLKEM1024KeyCheck");

        vm.startBroadcast(deployerPrivateKey);

        address p521 = _create(p521Code);
        address mlkem = _create(mlkemCode);
        // The registry needs an authority at construction and the authority needs the registry:
        // the deployer stands in, and hands over below.
        ProcessorRegistry registry = new ProcessorRegistry(deployer, rewardRecipient, deployer);
        SlashingAuthority authority = new SlashingAuthority(
            vm.envAddress("CHAINED_PROOF_V2"),
            vm.envAddress("OPENING_VERIFIER"),
            vm.envOr("CONDITION_VERIFIER_REGISTRY", address(0)),
            address(registry),
            p521,
            mlkem,
            vm.envUint("RESPONSE_WINDOW_SECONDS"),
            vm.envUint("EARLY_RELEASE_BOND"),
            vm.envUint("FORCED_EXECUTION_BOND")
        );
        registry.setSlashingAuthority(address(authority));
        if (committee != deployer) {
            registry.transferCommittee(committee);
        }

        vm.stopBroadcast();

        console.log("P521KeyCheck:", p521);
        console.log("MLKEM1024KeyCheck:", mlkem);
        console.log("ProcessorRegistry:", address(registry));
        console.log("SlashingAuthority:", address(authority));
    }

    function _create(bytes memory code) private returns (address deployed) {
        assembly {
            deployed := create(0, add(code, 0x20), mload(code))
        }
        require(deployed != address(0), "deployment failed");
    }
}
