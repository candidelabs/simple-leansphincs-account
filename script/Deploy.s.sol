// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {Script, console} from "forge-std/Script.sol";

import {LeanSphincsSimpleAccountFactory} from "../contracts/LeanSphincsSimpleAccountFactory.sol";
import {ILeanSphincsVerifier} from "../contracts/interfaces/ILeanSphincsVerifier.sol";
import {LeanSphincs} from "../contracts/verifiers/LeanSphincs.sol";

/**
 * @title Deployment of the leanSPHINCS Verifier and the Account Factory
 * @dev Each contract is deployed with CREATE2 through the deterministic deployment proxy, so that its address is
 * the same on every chain (for the same salt, the same build, and for the factory the same EntryPoint and verifier).
 * A contract that is already at its address on the chain is skipped: the script can be run again.
 *
 * The values it takes are in `.env.example`:
 *
 *     source .env
 *     forge script script/Deploy.s.sol --rpc-url $RPC_URL                                         # a dry run
 *     forge script script/Deploy.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast  # the deployment
 */
contract Deploy is Script {
    /// @dev The deterministic deployment proxy (Arachnid's), which Foundry deploys a `new Contract{salt: ...}` with.
    address internal constant DETERMINISTIC_FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    /// @dev The EntryPoint v0.9.
    address internal constant ENTRY_POINT = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;

    function run() external returns (ILeanSphincsVerifier verifier, LeanSphincsSimpleAccountFactory factory) {
        bytes32 salt = vm.envOr("SALT", bytes32(0));
        IEntryPoint entryPoint = IEntryPoint(vm.envOr("ENTRY_POINT", ENTRY_POINT));
        require(DETERMINISTIC_FACTORY.code.length > 0, "the deterministic deployment proxy is not deployed on this chain");
        require(address(entryPoint).code.length > 0, "the EntryPoint is not deployed on this chain");
        console.log("Chain:", block.chainid);
        console.log("Salt:", vm.toString(salt));
        console.log("EntryPoint:", address(entryPoint));

        // a verifier that is deployed already (the one of another project, for example), or the one of this build
        verifier = ILeanSphincsVerifier(vm.envOr("VERIFIER", address(0)));
        if (address(verifier) != address(0)) {
            require(address(verifier).code.length > 0, "the verifier is not deployed on this chain");
            console.log("LeanSphincs:", address(verifier), "(given)");
        } else {
            verifier = ILeanSphincsVerifier(_predict("LeanSphincs", type(LeanSphincs).creationCode, salt));
            if (address(verifier).code.length == 0) {
                vm.broadcast();
                _deployed(address(new LeanSphincs{salt: salt}()), address(verifier));
            }
        }

        bytes memory creationCode = bytes.concat(type(LeanSphincsSimpleAccountFactory).creationCode, abi.encode(entryPoint, verifier));
        factory = LeanSphincsSimpleAccountFactory(_predict("LeanSphincsSimpleAccountFactory", creationCode, salt));
        if (address(factory).code.length == 0) {
            vm.broadcast();
            _deployed(address(new LeanSphincsSimpleAccountFactory{salt: salt}(entryPoint, verifier)), address(factory));
        }
        // the factory creates the implementation of the accounts, at an address that follows from its own
        console.log("LeanSphincsSimpleAccount (implementation):", address(factory.ACCOUNT_IMPLEMENTATION()));
    }

    /// @dev The address of a contract, deployed or not, and whether it is deployed already.
    function _predict(string memory name, bytes memory creationCode, bytes32 salt) internal view returns (address predicted) {
        predicted = vm.computeCreate2Address(salt, keccak256(creationCode), DETERMINISTIC_FACTORY);
        console.log(string.concat(name, ":"), predicted, predicted.code.length > 0 ? "(already deployed, skipped)" : "(to deploy)");
    }

    function _deployed(address created, address predicted) internal pure {
        require(created == predicted, "the deployment is not at the predicted address");
    }
}
