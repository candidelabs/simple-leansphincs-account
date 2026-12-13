// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {AccountTest} from "../utils/AccountTest.sol";

/// Deploys what the tests against a local bundler need (see run.sh), and writes the addresses to
/// build/bundler/deployment.json.
contract Deploy is AccountTest {
    /// Nothing to set up: a script works with what is on the chain.
    function setUp() public override {}

    function run() external {
        vm.startBroadcast();
        _deployAll();
        vm.stopBroadcast();

        string memory json = "deployment";
        vm.serializeAddress(json, "entryPoint", address(entryPoint));
        vm.serializeAddress(json, "verifier", address(verifier));
        json = vm.serializeAddress(json, "factory", address(factory));
        vm.writeJson(json, "build/bundler/deployment.json");
    }

    /// The EntryPoint v0.9 at its address, which run.sh deploys (with CREATE2, by the deterministic deployment proxy).
    function _deployEntryPoint() internal view override returns (address) {
        require(ENTRY_POINT.code.length > 0, "the EntryPoint is not deployed");
        return ENTRY_POINT;
    }
}
