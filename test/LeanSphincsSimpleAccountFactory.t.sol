// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {LeanSphincsSimpleAccount} from "../contracts/LeanSphincsSimpleAccount.sol";
import {LeanSphincsSimpleAccountFactory} from "../contracts/LeanSphincsSimpleAccountFactory.sol";
import {ILeanSphincsVerifier} from "../contracts/interfaces/ILeanSphincsVerifier.sol";
import {AccountTest} from "./utils/AccountTest.sol";

contract LeanSphincsSimpleAccountFactoryTest is AccountTest {
    bytes18 internal constant PUBLIC_SEED = 0x4571be3d2b62fbf6735d12ec6e947c108459;
    bytes18 internal constant ROOT = 0xa47b5e4af9fd322b944e6f1b9be80c262747;

    function test_ImplementationNamesTheEntryPointAndTheVerifier() public view {
        LeanSphincsSimpleAccount implementation = factory.ACCOUNT_IMPLEMENTATION();
        assertEq(address(implementation.entryPoint()), address(entryPoint));
        assertEq(address(implementation.VERIFIER()), address(verifier));
        assertEq(address(factory.SENDER_CREATOR()), address(entryPoint.senderCreator()));
    }

    function test_CreatesTheAccountAtItsAddress() public {
        address predicted = factory.getAddress(PUBLIC_SEED, ROOT, 7);
        assertEq(predicted.code.length, 0);

        vm.expectEmit(predicted);
        emit LeanSphincsSimpleAccount.PublicKeyChanged(PUBLIC_SEED, ROOT);
        vm.expectEmit(predicted);
        emit LeanSphincsSimpleAccount.LeanSphincsSimpleAccountInitialized(entryPoint, PUBLIC_SEED, ROOT);
        vm.prank(address(entryPoint.senderCreator()));
        LeanSphincsSimpleAccount account = factory.createAccount(PUBLIC_SEED, ROOT, 7);

        assertEq(address(account), predicted);
        assertEq(account.publicSeed(), PUBLIC_SEED);
        assertEq(account.root(), ROOT);
        assertEq(address(account.entryPoint()), address(entryPoint));
        assertEq(address(account.VERIFIER()), address(verifier));
    }

    function test_ReturnsAnAccountThatExists() public {
        vm.startPrank(address(entryPoint.senderCreator()));
        LeanSphincsSimpleAccount account = factory.createAccount(PUBLIC_SEED, ROOT, 0);
        assertEq(address(factory.createAccount(PUBLIC_SEED, ROOT, 0)), address(account));
    }

    function test_OnlyTheSenderCreatorCreatesAccounts() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                LeanSphincsSimpleAccountFactory.NotSenderCreator.selector,
                address(this),
                address(factory),
                address(entryPoint.senderCreator())
            )
        );
        factory.createAccount(PUBLIC_SEED, ROOT, 0);
    }

    function testFuzz_AddressDependsOnTheKeyAndTheSalt(bytes18 publicSeed, bytes18 root, uint256 salt) public view {
        vm.assume(publicSeed != PUBLIC_SEED || root != ROOT || salt != 0);
        assertNotEq(factory.getAddress(publicSeed, root, salt), factory.getAddress(PUBLIC_SEED, ROOT, 0));
    }

    function test_RevertsForTheZeroKey() public {
        vm.prank(address(entryPoint.senderCreator()));
        vm.expectRevert();
        factory.createAccount(bytes18(0), bytes18(0), 0);
    }

    function test_ImplementationRejectsZeroAddresses() public {
        vm.expectRevert(LeanSphincsSimpleAccount.ZeroAddress.selector);
        new LeanSphincsSimpleAccount(entryPoint, ILeanSphincsVerifier(address(0)));
    }
}
