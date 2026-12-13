// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

import {ILeanSphincsVerifier} from "./interfaces/ILeanSphincsVerifier.sol";

/**
 * @title leanSPHINCS Simple Account
 * @notice The `SimpleAccount` of the ERC-4337 reference (eth-infinitism/account-abstraction v0.9), with a
 * leanSPHINCS public key in place of its ECDSA owner: a post-quantum, hash-based signature verifies every user
 * operation.
 * @dev EXPERIMENTAL, NOT AUDITED: DO NOT USE IN PRODUCTION.
 *
 * The differences from `SimpleAccount`:
 *  - the owner is a leanSPHINCS public key (`publicSeed`, `root`), which signs user operations and nothing else.
 *    There is no account that could call `execute` directly: everything goes through the EntryPoint;
 *  - what the owner alone could do (to withdraw the deposit, to upgrade the implementation) and to replace the key
 *    are calls of the account to itself, that is, the `execute` of a signed user operation;
 *  - the key can be replaced (`setPublicKey`), because a leanSPHINCS key is good for a limited number of signatures.
 *
 * A leanSPHINCS message is 36 bytes: the user operation hash and the 4 bytes of `MESSAGE_DOMAIN`.
 */
contract LeanSphincsSimpleAccount is BaseAccount, TokenCallbackHandler, UUPSUpgradeable, Initializable {
    /**
     * @notice The length in bytes of a leanSPHINCS signature.
     */
    uint256 public constant SIGNATURE_LENGTH = 5646;

    /**
     * @notice The domain tag that completes a user operation hash to the 36-byte message that leanSPHINCS signs:
     * `signedMessage = abi.encodePacked(userOpHash, MESSAGE_DOMAIN)`.
     * @dev A signature of a key for this account is thus never a valid signature of the same key over a 36-byte
     * message of another protocol. Value is derived from `bytes4(keccak256("LeanSphincsSimpleAccount"))`.
     */
    bytes4 public constant MESSAGE_DOMAIN = 0x30f30e1b;

    /**
     * @notice The public seed `P`, the first half of the public key that owns this account.
     */
    bytes18 public publicSeed;

    /**
     * @notice The hypertree root, the second half of the public key that owns this account.
     */
    bytes18 public root;

    IEntryPoint private immutable _ENTRY_POINT;

    /**
     * @notice The leanSPHINCS verifier contract.
     * @dev It is part of the implementation: an account moves to another verifier (a precompile, once there is one)
     * by upgrading to an implementation that names it.
     */
    ILeanSphincsVerifier public immutable VERIFIER;

    /**
     * @notice Emitted when the account is created.
     */
    event LeanSphincsSimpleAccountInitialized(IEntryPoint indexed entryPoint, bytes18 publicSeed, bytes18 root);

    /**
     * @notice Emitted when the public key of the account is set, at its creation and when it is replaced.
     */
    event PublicKeyChanged(bytes18 publicSeed, bytes18 root);

    /**
     * @notice The caller is not the account itself.
     */
    error NotSelf(address msgSender, address entity);

    /**
     * @notice The zero public key does not own an account.
     */
    error InvalidPublicKey();

    /**
     * @notice A constructor argument is the zero address.
     */
    error ZeroAddress();

    modifier onlySelf() {
        _onlySelf();
        _;
    }

    // solhint-disable-next-line no-empty-blocks
    receive() external payable {}

    constructor(IEntryPoint anEntryPoint, ILeanSphincsVerifier aVerifier) {
        require(address(anEntryPoint) != address(0) && address(aVerifier) != address(0), ZeroAddress());
        _ENTRY_POINT = anEntryPoint;
        VERIFIER = aVerifier;
        _disableInitializers();
    }

    /// @inheritdoc BaseAccount
    function entryPoint() public view virtual override returns (IEntryPoint) {
        return _ENTRY_POINT;
    }

    /**
     * @notice Sets the public key of a new account.
     * @param aPublicSeed The public seed `P`, the first half of the public key.
     * @param aRoot The hypertree root, the second half of the public key.
     */
    function initialize(bytes18 aPublicSeed, bytes18 aRoot) public virtual initializer {
        _setPublicKey(aPublicSeed, aRoot);
        emit LeanSphincsSimpleAccountInitialized(entryPoint(), aPublicSeed, aRoot);
    }

    /**
     * @notice Replaces the public key that owns the account: signatures of the key before are no longer valid.
     * @dev A leanSPHINCS key signs a limited number of messages (340,000 with the standard profile of the
     * reference signer): the account has to move to a new key before its key is used up.
     * @param newPublicSeed The public seed `P`, the first half of the new public key.
     * @param newRoot The hypertree root, the second half of the new public key.
     */
    function setPublicKey(bytes18 newPublicSeed, bytes18 newRoot) external onlySelf {
        _setPublicKey(newPublicSeed, newRoot);
    }

    /**
     * @notice The deposit of the account in the EntryPoint.
     */
    function getDeposit() public view virtual returns (uint256) {
        return entryPoint().balanceOf(address(this));
    }

    /**
     * @notice Adds to the deposit of the account in the EntryPoint.
     */
    function addDeposit() public payable {
        entryPoint().depositTo{value: msg.value}(address(this));
    }

    /**
     * @notice Withdraws from the deposit of the account.
     * @param withdrawAddress The address to send to.
     * @param amount The amount to withdraw.
     */
    function withdrawDepositTo(address payable withdrawAddress, uint256 amount) public virtual onlySelf {
        entryPoint().withdrawTo(withdrawAddress, amount);
    }

    /// @dev The signature of a user operation is the 5646 bytes of a leanSPHINCS signature over
    /// `userOpHash || MESSAGE_DOMAIN`. Anything else fails the validation, without a revert.
    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        view
        virtual
        override
        returns (uint256 validationData)
    {
        bytes calldata signature = userOp.signature;
        // The verifier would reject it anyway, but there is no need to pay for copying it.
        if (signature.length != SIGNATURE_LENGTH) {
            return SIG_VALIDATION_FAILED;
        }
        bytes memory input = abi.encodeCall(
            ILeanSphincsVerifier.verify, (bytes32(publicSeed), bytes32(root), userOpHash, bytes32(MESSAGE_DOMAIN), signature)
        );
        address verifier = address(VERIFIER);
        bool success;
        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            // A verifier that reverts, has no code, or returns anything but the 32-byte word `1` (an ABI-encoded
            // `true`) does not accept. Yul evaluates the arguments of a call right to left, hence the separate
            // statements.
            if staticcall(gas(), verifier, add(input, 0x20), mload(input), 0, 32) {
                success := and(eq(returndatasize(), 32), eq(mload(0), 1))
            }
        }
        return success ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
    }

    function _setPublicKey(bytes18 aPublicSeed, bytes18 aRoot) internal {
        require(aPublicSeed != bytes18(0) || aRoot != bytes18(0), InvalidPublicKey());
        publicSeed = aPublicSeed;
        root = aRoot;
        emit PublicKeyChanged(aPublicSeed, aRoot);
    }

    function _onlySelf() internal view {
        // through the account itself: the `execute` of a user operation that calls the account
        require(msg.sender == address(this), NotSelf(msg.sender, address(this)));
    }

    function _authorizeUpgrade(address newImplementation) internal view override {
        (newImplementation);
        _onlySelf();
    }
}
