// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

import {LeanSphincsSimpleAccount} from "../contracts/LeanSphincsSimpleAccount.sol";
import {ILeanSphincsVerifier} from "../contracts/interfaces/ILeanSphincsVerifier.sol";
import {AccountTest} from "./utils/AccountTest.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";

/// A verifier that answers what it is told to.
contract MockVerifier {
    bytes internal _answer;
    bool internal _reverts;

    constructor(bytes memory answer, bool reverts) {
        _answer = answer;
        _reverts = reverts;
    }

    fallback() external {
        bytes memory answer = _answer;
        bool reverts = _reverts;
        assembly {
            if reverts { revert(add(answer, 0x20), mload(answer)) }
            return(add(answer, 0x20), mload(answer))
        }
    }
}

contract LeanSphincsSimpleAccountTest is AccountTest {
    Key internal key;
    LeanSphincsSimpleAccount internal account;

    function setUp() public override {
        super.setUp();
        key = _key("key");
        account = _createAccount(key);
    }

    // ---- user operations ----

    function test_CreatesTheAccountWithItsFirstUserOperation() public {
        Key memory other = _key("another key");
        address sender = factory.getAddress(other.publicSeed, other.root, 1);
        vm.deal(sender, 1 ether);

        _handleOp(_signedUserOp(other, sender, _initCode(other, 1), _execute(recipient, 0.1 ether, "")));

        assertGt(sender.code.length, 0);
        assertEq(LeanSphincsSimpleAccount(payable(sender)).publicSeed(), other.publicSeed);
        assertEq(LeanSphincsSimpleAccount(payable(sender)).root(), other.root);
        assertEq(recipient.balance, 0.1 ether);
    }

    function test_ExecutesAUserOperation() public {
        PackedUserOperation memory userOp = _signedUserOp(key, address(account), "", _execute(recipient, 1 ether, ""));
        vm.expectEmit(true, true, true, false, address(entryPoint));
        emit IEntryPoint.UserOperationEvent(entryPoint.getUserOpHash(userOp), address(account), address(0), 0, true, 0, 0);
        _handleOp(userOp);
        assertEq(recipient.balance, 1 ether);
        assertEq(account.getNonce(), 1);
    }

    function test_ExecutesABatch() public {
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](2);
        calls[0] = BaseAccount.Call(recipient, 1 ether, "");
        calls[1] = BaseAccount.Call(address(0xbeef), 2 ether, "");
        _handleOp(_signedUserOp(key, address(account), "", abi.encodeCall(BaseAccount.executeBatch, (calls))));
        assertEq(recipient.balance, 1 ether);
        assertEq(address(0xbeef).balance, 2 ether);
    }

    function test_RefusesAUserOperationTwice() public {
        PackedUserOperation memory userOp = _signedUserOp(key, address(account), "", _execute(recipient, 1 ether, ""));
        _handleOp(userOp);
        _expectFailedOp("AA25 invalid account nonce");
        _handleOp(userOp);
    }

    function test_RefusesTheSignatureOfAnotherKey() public {
        PackedUserOperation memory userOp = _userOp(address(account), "", _execute(recipient, 1 ether, ""));
        userOp.signature = _sign(_key("another key"), userOp);
        _expectFailedOp("AA24 signature error");
        _handleOp(userOp);
    }

    function test_RefusesAUserOperationChangedAfterItIsSigned() public {
        PackedUserOperation memory userOp = _signedUserOp(key, address(account), "", _execute(recipient, 1 ether, ""));
        userOp.callData = _execute(recipient, 2 ether, "");
        _expectFailedOp("AA24 signature error");
        _handleOp(userOp);
    }

    function test_RefusesASignatureWithAnotherDomain() public {
        PackedUserOperation memory userOp = _userOp(address(account), "", _execute(recipient, 1 ether, ""));
        bytes32 hash = entryPoint.getUserOpHash(userOp);
        // the tag of the Safe leanSPHINCS signer
        userOp.signature = LeanSphincsSigner.sign(key.seed, hash, 0x2ee407d5);
        assertTrue(verifier.verify(bytes32(key.publicSeed), bytes32(key.root), hash, bytes32(bytes4(0x2ee407d5)), userOp.signature));
        _expectFailedOp("AA24 signature error");
        _handleOp(userOp);
    }

    function test_RefusesSignaturesOfAnotherLength() public {
        PackedUserOperation memory userOp = _signedUserOp(key, address(account), "", _execute(recipient, 1 ether, ""));
        bytes memory signature = userOp.signature;

        userOp.signature = "";
        _expectFailedOp("AA24 signature error");
        _handleOp(userOp);

        userOp.signature = bytes.concat(signature, hex"00");
        _expectFailedOp("AA24 signature error");
        _handleOp(userOp);

        assembly {
            mstore(signature, sub(mload(signature), 1))
        }
        userOp.signature = signature;
        _expectFailedOp("AA24 signature error");
        _handleOp(userOp);
    }

    function test_RefusesASignatureWithAChangedByte() public {
        PackedUserOperation memory userOp = _signedUserOp(key, address(account), "", _execute(recipient, 1 ether, ""));
        for (uint256 i = 0; i < SIGNATURE_LENGTH; i += 941) {
            userOp.signature[i] ^= 0x01;
            _expectFailedOp("AA24 signature error");
            _handleOp(userOp);
            userOp.signature[i] ^= 0x01;
        }
        _handleOp(userOp);
    }

    function testFuzz_ValidationFailsWithoutARevertForAnySignature(bytes32 seed, bytes32 userOpHash) public {
        PackedUserOperation memory userOp = _userOp(address(account), "", "");
        bytes memory signature = new bytes(SIGNATURE_LENGTH);
        for (uint256 i = 0; i < SIGNATURE_LENGTH; i += 32) {
            bytes32 word = keccak256(abi.encode(seed, i));
            assembly {
                mstore(add(add(signature, 0x20), i), word)
            }
        }
        userOp.signature = signature;
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(userOp, userOpHash, 0), 1);
    }

    // ---- the reference signer ----

    function test_AcceptsASignatureOfTheReferenceSigner() public {
        // script/sign.py --seed 0x000102...1f --hash <message>
        string memory json = vm.readFile("test/fixtures/signature.json");
        vm.prank(address(entryPoint.senderCreator()));
        LeanSphincsSimpleAccount referenceAccount =
            factory.createAccount(bytes18(vm.parseJsonBytes(json, ".publicSeed")), bytes18(vm.parseJsonBytes(json, ".root")), 0);
        PackedUserOperation memory userOp = _userOp(address(referenceAccount), "", "");
        userOp.signature = vm.parseJsonBytes(json, ".signature");
        assertEq(userOp.signature.length, SIGNATURE_LENGTH);
        bytes32 hash = vm.parseJsonBytes32(json, ".message");

        vm.startPrank(address(entryPoint));
        assertEq(referenceAccount.validateUserOp(userOp, hash, 0), 0);
        assertEq(referenceAccount.validateUserOp(userOp, bytes32(uint256(hash) ^ 1), 0), 1);
        // and not the account of another key
        assertEq(account.validateUserOp(userOp, hash, 0), 1);
    }

    // ---- the verifier ----

    function test_AVerifierThatMisbehavesDoesNotAccept() public {
        PackedUserOperation memory userOp = _userOp(address(account), "", "");
        userOp.signature = new bytes(SIGNATURE_LENGTH);

        assertEq(_validateWith(address(new MockVerifier(abi.encode(1), false)), userOp), 0, "true");
        assertEq(_validateWith(address(new MockVerifier(abi.encode(0), false)), userOp), 1, "false");
        assertEq(_validateWith(address(new MockVerifier(abi.encode(2), false)), userOp), 1, "2");
        assertEq(_validateWith(address(new MockVerifier(abi.encode(1, 1), false)), userOp), 1, "two words");
        assertEq(_validateWith(address(new MockVerifier(hex"01", false)), userOp), 1, "a byte");
        assertEq(_validateWith(address(new MockVerifier("", false)), userOp), 1, "nothing");
        assertEq(_validateWith(address(new MockVerifier(abi.encode(1), true)), userOp), 1, "a revert");
        assertEq(_validateWith(makeAddr("no code"), userOp), 1, "no code");
    }

    function _validateWith(address aVerifier, PackedUserOperation memory userOp) internal returns (uint256 validationData) {
        LeanSphincsSimpleAccount implementation = new LeanSphincsSimpleAccount(entryPoint, ILeanSphincsVerifier(aVerifier));
        vm.prank(address(account));
        account.upgradeToAndCall(address(implementation), "");
        vm.prank(address(entryPoint));
        validationData = account.validateUserOp(userOp, keccak256("hash"), 0);
    }

    // ---- what only the EntryPoint and the account itself do ----

    function test_OnlyTheEntryPointValidatesAndExecutes() public {
        PackedUserOperation memory userOp = _userOp(address(account), "", "");
        vm.expectRevert();
        account.validateUserOp(userOp, bytes32(0), 0);

        vm.expectRevert();
        account.execute(recipient, 1 ether, "");

        vm.expectRevert();
        account.executeBatch(new BaseAccount.Call[](0));

        // there is no owner account: not even the account calls its `execute`
        vm.prank(address(account));
        vm.expectRevert();
        account.execute(recipient, 1 ether, "");
    }

    function test_ReplacesTheKeyWithAUserOperation() public {
        Key memory newKey = _key("new key");
        bytes memory setPublicKey = abi.encodeCall(LeanSphincsSimpleAccount.setPublicKey, (newKey.publicSeed, newKey.root));

        vm.expectEmit(address(account));
        emit LeanSphincsSimpleAccount.PublicKeyChanged(newKey.publicSeed, newKey.root);
        _handleOp(_signedUserOp(key, address(account), "", _execute(address(account), 0, setPublicKey)));
        assertEq(account.publicSeed(), newKey.publicSeed);
        assertEq(account.root(), newKey.root);

        // the key before signs no more, the new one does
        PackedUserOperation memory userOp = _userOp(address(account), "", _execute(recipient, 1 ether, ""));
        userOp.signature = _sign(key, userOp);
        _expectFailedOp("AA24 signature error");
        _handleOp(userOp);
        userOp.signature = _sign(newKey, userOp);
        _handleOp(userOp);
        assertEq(recipient.balance, 1 ether);
    }

    function test_OnlyTheAccountReplacesItsKey() public {
        vm.expectRevert(abi.encodeWithSelector(LeanSphincsSimpleAccount.NotSelf.selector, address(this), address(account)));
        account.setPublicKey(bytes18(uint144(1)), bytes18(uint144(2)));

        vm.prank(address(entryPoint));
        vm.expectRevert(abi.encodeWithSelector(LeanSphincsSimpleAccount.NotSelf.selector, address(entryPoint), address(account)));
        account.setPublicKey(bytes18(uint144(1)), bytes18(uint144(2)));

        vm.prank(address(account));
        vm.expectRevert(LeanSphincsSimpleAccount.InvalidPublicKey.selector);
        account.setPublicKey(bytes18(0), bytes18(0));
    }

    function test_DepositsAndWithdraws() public {
        account.addDeposit{value: 2 ether}();
        assertEq(account.getDeposit(), 2 ether);

        vm.expectRevert(abi.encodeWithSelector(LeanSphincsSimpleAccount.NotSelf.selector, address(this), address(account)));
        account.withdrawDepositTo(payable(recipient), 1 ether);

        bytes memory withdraw = abi.encodeCall(LeanSphincsSimpleAccount.withdrawDepositTo, (payable(recipient), 1 ether));
        _handleOp(_signedUserOp(key, address(account), "", _execute(address(account), 0, withdraw)));
        assertEq(recipient.balance, 1 ether);
        // the deposit also paid for the user operation
        assertLt(account.getDeposit(), 1 ether);
    }

    function test_UpgradesWithAUserOperation() public {
        address newVerifier = address(new MockVerifier(abi.encode(1), false));
        LeanSphincsSimpleAccount implementation = new LeanSphincsSimpleAccount(entryPoint, ILeanSphincsVerifier(newVerifier));

        vm.expectRevert(abi.encodeWithSelector(LeanSphincsSimpleAccount.NotSelf.selector, address(this), address(account)));
        account.upgradeToAndCall(address(implementation), "");

        bytes memory upgrade = abi.encodeCall(account.upgradeToAndCall, (address(implementation), ""));
        _handleOp(_signedUserOp(key, address(account), "", _execute(address(account), 0, upgrade)));
        assertEq(address(account.VERIFIER()), newVerifier);
        // the key is the account's, not the implementation's
        assertEq(account.publicSeed(), key.publicSeed);
        assertEq(account.root(), key.root);
    }

    function test_IsInitializedOnce() public {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        account.initialize(bytes18(uint144(1)), bytes18(uint144(2)));

        LeanSphincsSimpleAccount implementation = factory.ACCOUNT_IMPLEMENTATION();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        implementation.initialize(bytes18(uint144(1)), bytes18(uint144(2)));
    }

    function test_ReceivesEtherAndTokens() public {
        (bool success,) = address(account).call{value: 1 ether}("");
        assertTrue(success);
        assertEq(account.onERC721Received(address(0), address(0), 0, ""), account.onERC721Received.selector);
        assertTrue(account.supportsInterface(0x01ffc9a7));
    }
}
