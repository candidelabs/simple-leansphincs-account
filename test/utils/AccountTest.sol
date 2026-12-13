// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Test} from "forge-std/Test.sol";

import {LeanSphincsSimpleAccount} from "../../contracts/LeanSphincsSimpleAccount.sol";
import {LeanSphincsSimpleAccountFactory} from "../../contracts/LeanSphincsSimpleAccountFactory.sol";
import {ILeanSphincsVerifier} from "../../contracts/interfaces/ILeanSphincsVerifier.sol";
import {LeanSphincs} from "../../contracts/verifiers/LeanSphincs.sol";
import {LeanSphincsSigner} from "./LeanSphincsSigner.sol";

/**
 * @dev What the tests share: the EntryPoint v0.9 (the creation code of the one on Ethereum mainnet, at the same
 * address, see test/fixtures), the verifier, the factory, and leanSPHINCS keys that sign in the tests
 * (test/utils/LeanSphincsSigner.sol).
 *
 * Note what these tests do not check: the validation rules of ERC-4337 (ERC-7562), which test/bundler/run.sh
 * checks with a bundler.
 */
abstract contract AccountTest is Test {
    /// A leanSPHINCS key: the secret seed, and the public key.
    struct Key {
        bytes32 seed;
        bytes18 publicSeed;
        bytes18 root;
    }

    bytes4 internal constant MESSAGE_DOMAIN = 0x30f30e1b;
    uint256 internal constant SIGNATURE_LENGTH = 5646;

    IEntryPoint internal entryPoint;
    LeanSphincs internal verifier;
    LeanSphincsSimpleAccountFactory internal factory;
    address payable internal bundler = payable(makeAddr("bundler"));
    address internal recipient = makeAddr("recipient");

    /// The deterministic deployment proxy (Arachnid's), and its code.
    address internal constant DETERMINISTIC_FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes internal constant DETERMINISTIC_FACTORY_CODE =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";
    address internal constant ENTRY_POINT = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;

    function setUp() public virtual {
        _deployAll();
    }

    function _deployAll() internal {
        entryPoint = IEntryPoint(_deployEntryPoint());
        verifier = new LeanSphincs();
        factory = new LeanSphincsSimpleAccountFactory(entryPoint, ILeanSphincsVerifier(address(verifier)));
    }

    /// @dev The EntryPoint v0.9 at its address, created as it was on every chain: by the deterministic deployment
    /// proxy, with its salt.
    function _deployEntryPoint() internal virtual returns (address) {
        string memory json = vm.readFile("test/fixtures/entrypoint-v0.9.json");
        vm.etch(DETERMINISTIC_FACTORY, DETERMINISTIC_FACTORY_CODE);
        (bool success,) =
            DETERMINISTIC_FACTORY.call(bytes.concat(vm.parseJsonBytes32(json, ".salt"), vm.parseJsonBytes(json, ".creationCode")));
        require(success && ENTRY_POINT.code.length > 0, "the EntryPoint is not at its address");
        return ENTRY_POINT;
    }

    function _key(string memory name) internal pure returns (Key memory key) {
        key.seed = keccak256(bytes(name));
        (key.publicSeed, key.root) = LeanSphincsSigner.publicKey(key.seed);
    }

    /// @dev The account of a key, created by the factory as the EntryPoint would, with 10 ether.
    function _createAccount(Key memory key) internal returns (LeanSphincsSimpleAccount account) {
        vm.prank(address(entryPoint.senderCreator()));
        account = factory.createAccount(key.publicSeed, key.root, 0);
        vm.deal(address(account), 10 ether);
    }

    function _initCode(Key memory key, uint256 salt) internal view returns (bytes memory) {
        return abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (key.publicSeed, key.root, salt)));
    }

    /// @dev An unsigned user operation of an account, with its next nonce.
    function _userOp(address sender, bytes memory initCode, bytes memory callData) internal view returns (PackedUserOperation memory) {
        return PackedUserOperation({
            sender: sender,
            nonce: entryPoint.getNonce(sender, 0),
            initCode: initCode,
            callData: callData,
            // verificationGasLimit | callGasLimit
            accountGasLimits: bytes32((uint256(1_000_000) << 128) | 500_000),
            preVerificationGas: 0,
            // maxPriorityFeePerGas | maxFeePerGas
            gasFees: bytes32((uint256(1 gwei) << 128) | 2 gwei),
            paymasterAndData: "",
            signature: ""
        });
    }

    function _sign(Key memory key, PackedUserOperation memory userOp) internal view returns (bytes memory) {
        return LeanSphincsSigner.sign(key.seed, entryPoint.getUserOpHash(userOp), MESSAGE_DOMAIN);
    }

    function _signedUserOp(Key memory key, address sender, bytes memory initCode, bytes memory callData)
        internal
        view
        returns (PackedUserOperation memory userOp)
    {
        userOp = _userOp(sender, initCode, callData);
        userOp.signature = _sign(key, userOp);
    }

    function _execute(address target, uint256 value, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodeCall(BaseAccount.execute, (target, value, data));
    }

    /// @dev Sends a user operation as a bundler does: `handleOps` takes calls of externally owned accounts only.
    function _handleOp(PackedUserOperation memory userOp) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, bundler);
    }

    function _expectFailedOp(string memory reason) internal {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, reason));
    }
}
