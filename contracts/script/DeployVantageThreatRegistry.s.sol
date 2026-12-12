// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {VantageThreatRegistry} from "../src/VantageThreatRegistry.sol";

/// @dev Minimal Foundry cheatcode surface used by this script (the repo has no forge-std).
interface VmScript {
    function envOr(string calldata name, uint256 defaultValue) external view returns (uint256);
    function envOr(string calldata name, address defaultValue) external view returns (address);
    function envOr(string calldata name, string calldata delim, address[] calldata defaultValue)
        external
        view
        returns (address[] memory);
    function startBroadcast() external;
    function startBroadcast(uint256 privateKey) external;
    function stopBroadcast() external;
}

/// @title DeployVantageThreatRegistry
/// @notice Deploys {VantageThreatRegistry} to an EVM testnet (Sepolia, Base Sepolia, anvil).
/// @dev Every input comes from environment variables; nothing secret lives in this file.
///
///      DEPLOYER_PRIVATE_KEY      optional. When unset, the sender comes from the forge CLI
///                                (--account, --ledger, --private-key) or the default sender.
///      VANTAGE_VALIDATORS        optional comma-separated validator addresses to authorize.
///      VANTAGE_GUARDIAN          optional emergency guardian allowed to pause publication.
///      VANTAGE_NEW_OWNER         optional. Starts a two-step ownership transfer to this address
///                                (for example a multisig); it must call acceptOwnership().
///      VANTAGE_GENESIS_EPOCH     optional. Last epoch before the first root (for example the
///                                current Subtensor epoch); the first root must be within
///                                MAX_EPOCH_GAP of it.
///      VANTAGE_QUORUM_THRESHOLD  optional, >= 2. Calls enableQuorumGovernance so the registry
///                                does not start in single-key mode. Needs at least that many
///                                validators.
///
///      Dry-run (no transaction is sent without --broadcast):
///        forge script script/DeployVantageThreatRegistry.s.sol --rpc-url $RPC_URL
contract DeployVantageThreatRegistry {
    VmScript internal constant vm =
        VmScript(address(uint160(uint256(keccak256("hevm cheat code")))));

    function run() external returns (VantageThreatRegistry registry) {
        uint256 deployerKey = vm.envOr("DEPLOYER_PRIVATE_KEY", uint256(0));
        address[] memory validators = vm.envOr("VANTAGE_VALIDATORS", ",", new address[](0));
        address guardian = vm.envOr("VANTAGE_GUARDIAN", address(0));
        address newOwner = vm.envOr("VANTAGE_NEW_OWNER", address(0));
        uint256 genesisEpoch = vm.envOr("VANTAGE_GENESIS_EPOCH", uint256(0));
        uint256 threshold = vm.envOr("VANTAGE_QUORUM_THRESHOLD", uint256(0));
        require(genesisEpoch <= type(uint64).max, "VANTAGE_GENESIS_EPOCH too large");
        require(threshold == 0 || threshold >= 2, "VANTAGE_QUORUM_THRESHOLD must be 0 or >= 2");
        require(threshold <= type(uint16).max, "VANTAGE_QUORUM_THRESHOLD too large");

        if (deployerKey != 0) {
            vm.startBroadcast(deployerKey);
        } else {
            vm.startBroadcast();
        }

        registry = new VantageThreatRegistry();
        uint256 len = validators.length;
        for (uint256 i = 0; i < len; ++i) {
            registry.setAttester(validators[i], true);
        }
        if (guardian != address(0)) {
            registry.setGuardian(guardian);
        }
        if (genesisEpoch != 0) {
            // forge-lint: disable-next-line(unsafe-typecast)
            registry.setGenesisEpoch(uint64(genesisEpoch));
        }
        if (threshold != 0) {
            // forge-lint: disable-next-line(unsafe-typecast)
            registry.enableQuorumGovernance(uint16(threshold));
        }
        if (newOwner != address(0)) {
            registry.transferOwnership(newOwner);
        }

        vm.stopBroadcast();
    }
}
