// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {ISenderCreator} from "account-abstraction/interfaces/ISenderCreator.sol";

import {LeanSphincsSimpleAccount} from "./LeanSphincsSimpleAccount.sol";
import {ILeanSphincsVerifier} from "./interfaces/ILeanSphincsVerifier.sol";

/**
 * @title leanSPHINCS Simple Account Factory
 * @notice The `SimpleAccountFactory` of the ERC-4337 reference (v0.9) for {LeanSphincsSimpleAccount}: the `initCode`
 * of the first user operation of an account names this factory and a call to `createAccount`.
 * @dev EXPERIMENTAL, NOT AUDITED: DO NOT USE IN PRODUCTION.
 */
contract LeanSphincsSimpleAccountFactory {
    LeanSphincsSimpleAccount public immutable ACCOUNT_IMPLEMENTATION;
    ISenderCreator public immutable SENDER_CREATOR;

    error NotSenderCreator(address msgSender, address entity, address senderCreator);

    constructor(IEntryPoint entryPoint, ILeanSphincsVerifier verifier) {
        ACCOUNT_IMPLEMENTATION = new LeanSphincsSimpleAccount(entryPoint, verifier);
        SENDER_CREATOR = entryPoint.senderCreator();
    }

    /**
     * @notice Creates the account of a public key, and returns its address.
     * @dev Only the EntryPoint (its sender creator) creates accounts, with the `initCode` of a user operation. The
     * address is returned even if the account exists already, so that `entryPoint.getSenderAddress()` works after
     * the creation as before it.
     * @param publicSeed The public seed `P`, the first half of the public key.
     * @param root The hypertree root, the second half of the public key.
     * @param salt The salt of the account: a public key has an account for each.
     */
    function createAccount(bytes18 publicSeed, bytes18 root, uint256 salt) public returns (LeanSphincsSimpleAccount account) {
        require(msg.sender == address(SENDER_CREATOR), NotSenderCreator(msg.sender, address(this), address(SENDER_CREATOR)));
        address addr = getAddress(publicSeed, root, salt);
        if (addr.code.length > 0) {
            return LeanSphincsSimpleAccount(payable(addr));
        }
        account = LeanSphincsSimpleAccount(
            payable(new ERC1967Proxy{salt: bytes32(salt)}(
                    address(ACCOUNT_IMPLEMENTATION), abi.encodeCall(LeanSphincsSimpleAccount.initialize, (publicSeed, root))
                ))
        );
    }

    /**
     * @notice The address of the account of a public key, created or not.
     * @param publicSeed The public seed `P`, the first half of the public key.
     * @param root The hypertree root, the second half of the public key.
     * @param salt The salt of the account.
     */
    function getAddress(bytes18 publicSeed, bytes18 root, uint256 salt) public view virtual returns (address) {
        return Create2.computeAddress(
            bytes32(salt),
            keccak256(
                bytes.concat(
                    type(ERC1967Proxy).creationCode,
                    abi.encode(address(ACCOUNT_IMPLEMENTATION), abi.encodeCall(LeanSphincsSimpleAccount.initialize, (publicSeed, root)))
                )
            )
        );
    }
}
