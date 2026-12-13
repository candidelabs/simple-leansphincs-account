// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {console} from "forge-std/console.sol";

import {AccountTest} from "./utils/AccountTest.sol";

/// What a user operation of the account costs: `forge test --match-contract GasBenchmarking -vv`.
contract GasBenchmarkingTest is AccountTest {
    function test_Gas() public {
        Key memory key = _key("key");
        address sender = factory.getAddress(key.publicSeed, key.root, 0);
        vm.deal(sender, 10 ether);

        PackedUserOperation memory userOp = _signedUserOp(key, sender, _initCode(key, 0), _execute(recipient, 1 ether, ""));
        console.log("handleOps, the user operation that creates the account:", _measure(userOp));

        userOp = _signedUserOp(key, sender, "", _execute(recipient, 1 ether, ""));
        bytes memory validate = abi.encodeCall(BaseAccount.validateUserOp, (userOp, entryPoint.getUserOpHash(userOp), 0));
        vm.prank(address(entryPoint));
        uint256 gasBefore = gasleft();
        (bool success, bytes memory result) = sender.call(validate);
        uint256 gasUsed = gasBefore - gasleft();
        assertTrue(success && abi.decode(result, (uint256)) == 0);
        console.log("validateUserOp:", gasUsed);

        console.log("handleOps, a user operation of the account:", _measure(userOp));
        console.log("calldata of that handleOps, in bytes:", abi.encodeCall(entryPoint.handleOps, (_ops(userOp), bundler)).length);
    }

    function _ops(PackedUserOperation memory userOp) internal pure returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](1);
        ops[0] = userOp;
    }

    /// @dev The gas of the call, without the 21,000 of a transaction and without what its calldata costs.
    function _measure(PackedUserOperation memory userOp) internal returns (uint256) {
        bytes memory handleOps = abi.encodeCall(entryPoint.handleOps, (_ops(userOp), bundler));
        vm.prank(bundler, bundler);
        uint256 gasBefore = gasleft();
        (bool success,) = address(entryPoint).call(handleOps);
        uint256 gasUsed = gasBefore - gasleft();
        assertTrue(success);
        return gasUsed;
    }
}
