// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {VantageThreatRegistry} from "../src/VantageThreatRegistry.sol";
import {DeployVantageThreatRegistry} from "../script/DeployVantageThreatRegistry.s.sol";

interface VmDeployTest {
    function setEnv(string calldata name, string calldata value) external;
    function addr(uint256 privateKey) external pure returns (address);
    function toString(address value) external pure returns (string memory);
    function toString(uint256 value) external pure returns (string memory);
}

contract DeployVantageThreatRegistryTest {
    VmDeployTest internal constant vm =
        VmDeployTest(address(uint160(uint256(keccak256("hevm cheat code")))));

    // Throwaway key used only inside this test process; it never holds funds.
    uint256 private constant TEST_DEPLOYER_KEY = 0xD3910;

    function _clearEnv() private {
        vm.setEnv("DEPLOYER_PRIVATE_KEY", "0");
        vm.setEnv("VANTAGE_VALIDATORS", "");
        vm.setEnv("VANTAGE_GUARDIAN", "0x0000000000000000000000000000000000000000");
        vm.setEnv("VANTAGE_NEW_OWNER", "0x0000000000000000000000000000000000000000");
        vm.setEnv("VANTAGE_GENESIS_EPOCH", "0");
        vm.setEnv("VANTAGE_QUORUM_THRESHOLD", "0");
    }

    function testDeployScriptConfiguresValidatorsGuardianAndOwnerNomination() public {
        _clearEnv();
        address deployer = vm.addr(TEST_DEPLOYER_KEY);
        address v1 = address(0x1111);
        address v2 = address(0x2222);
        address guardian = address(0x6A2D);
        address multisig = address(0x5AFE);

        vm.setEnv("DEPLOYER_PRIVATE_KEY", vm.toString(TEST_DEPLOYER_KEY));
        vm.setEnv("VANTAGE_VALIDATORS", string.concat(vm.toString(v1), ",", vm.toString(v2)));
        vm.setEnv("VANTAGE_GUARDIAN", vm.toString(guardian));
        vm.setEnv("VANTAGE_NEW_OWNER", vm.toString(multisig));

        VantageThreatRegistry registry = new DeployVantageThreatRegistry().run();

        require(registry.owner() == deployer, "owner is deployer");
        require(registry.pendingOwner() == multisig, "multisig nominated");
        require(registry.isValidator(v1) && registry.isValidator(v2), "validators set");
        require(registry.attesterCount() == 2, "attester count");
        require(registry.guardian() == guardian, "guardian set");
        require(registry.quorumThreshold() == 1, "default threshold");
        require(!registry.paused(), "not paused");
        require(registry.latestEpoch() == 0, "no roots yet");

        // Minimal env: no key, validators, guardian or nomination. Kept in the same test because
        // process env is shared across parallel test threads.
        _clearEnv();
        VantageThreatRegistry minimal = new DeployVantageThreatRegistry().run();
        require(address(minimal).code.length > 0, "deployed");
        require(minimal.owner() != address(0), "owner set");
        require(minimal.attesterCount() == 0, "no validators");
        require(minimal.guardian() == address(0), "no guardian");
        require(minimal.pendingOwner() == address(0), "no nomination");
        require(minimal.quorumThreshold() == 1 && !minimal.epochsStarted(), "defaults kept");

        // Hardened deploy: genesis epoch plus quorum governance from the first block.
        _clearEnv();
        vm.setEnv("VANTAGE_VALIDATORS", string.concat(vm.toString(v1), ",", vm.toString(v2)));
        vm.setEnv("VANTAGE_GENESIS_EPOCH", "19000");
        vm.setEnv("VANTAGE_QUORUM_THRESHOLD", "2");
        VantageThreatRegistry hardened = new DeployVantageThreatRegistry().run();
        require(hardened.latestEpoch() == 19_000 && hardened.epochsStarted(), "genesis set");
        require(hardened.quorumThreshold() == 2, "quorum threshold");
        require(hardened.strictQuorumOnly() && hardened.quorumRevokeOnly(), "quorum governance on");
    }
}
