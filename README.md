# leanSPHINCS Simple Account

An ERC-4337 account whose owner is a post-quantum key. It is the `SimpleAccount` of the ERC-4337 reference
([eth-infinitism/account-abstraction](https://github.com/eth-infinitism/account-abstraction) v0.9) with a
[leanSPHINCS](https://github.com/ethereum/lean-sphincs) public key in place of its ECDSA owner, for the
EntryPoint v0.9 (`0x433709009B8330FDa32311DF1C2AFA402eD8D009`).

> **Experimental. Not audited. Do not use in production.** leanSPHINCS itself is a draft of the Ethereum Foundation,
> and its parameters may change.

leanSPHINCS is a stateless hash-based signature scheme over Keccak-256: a 36-byte public key (`publicSeed` and
`root`, 18 bytes each), a 5,646-byte signature, and a verification of some 83,000 gas in the EVM.

## Contracts

| Contract | |
| --- | --- |
| `contracts/LeanSphincsSimpleAccount.sol` | The account: validates a user operation with a leanSPHINCS signature |
| `contracts/LeanSphincsSimpleAccountFactory.sol` | Creates accounts (ERC-1967 proxies, with CREATE2) from the `initCode` of a user operation |
| `contracts/verifiers/LeanSphincs.sol` | The reference verifier, unchanged from `ethereum/lean-sphincs` (`evm/src/LeanSphincs.sol`, commit `514b9d7`) |

What differs from `SimpleAccount`:

- **The owner is a public key, not an address.** It signs user operations and nothing else, so everything goes
  through the EntryPoint: no account can call `execute` directly.
- **Administration is a call of the account to itself**, that is, the `execute` of a signed user operation:
  `setPublicKey`, `withdrawDepositTo` and `upgradeToAndCall`.
- **The key can be replaced** (`setPublicKey`). A leanSPHINCS key is good for a limited number of signatures
  (340,000 with the standard profile of the reference signer), so an account must be able to move to a new one.
- **The verifier is part of the implementation** (an immutable). An account moves to another verifier, such as a
  precompile once one exists, by upgrading its implementation.

### What is signed

A leanSPHINCS message is 36 bytes. The account verifies a signature over

    userOpHash (32 bytes) || MESSAGE_DOMAIN (4 bytes)

where `userOpHash` is the hash of the EntryPoint (it covers the chain and the EntryPoint), and `MESSAGE_DOMAIN` is
`bytes4(keccak256("LeanSphincsSimpleAccount"))`, `0x30f30e1b`. The signature of the user operation is the 5,646
bytes of the leanSPHINCS signature and nothing else. An invalid signature fails the validation without a revert
(`SIG_VALIDATION_FAILED`), which is what bundlers estimate gas with.

### Gas

Measured by `forge test --match-contract GasBenchmarking -vv` (the call to the EntryPoint, without the 21,000 of
the transaction and without its calldata):

| | Gas |
| --- | --- |
| `validateUserOp` | 86,234 |
| `handleOps`, a user operation of an account | 147,288 |
| `handleOps`, the user operation that creates the account | 412,359 |

The calldata is the larger cost: a `handleOps` with one such operation is 6,372 bytes, and a bundler asks for a
`preVerificationGas` of some 210,000 for it (it prices calldata at the floor of EIP-7623).

## Limits

- The account has no ERC-1271 (`isValidSignature`), as `SimpleAccount` has none.
- A user operation hash is 32 bytes, so collisions are bound by 128 bits whatever the signature scheme
  ([lean-sphincs#63](https://github.com/ethereum/lean-sphincs/issues/63)).
- A key signs a limited number of messages, and the account does not count them: the signer has to.
- Losing the key loses the account: there is no recovery.

## Build and test

    git submodule update --init --recursive
    forge build
    forge test

The tests run against the EntryPoint v0.9 of Ethereum mainnet (its creation code, at its address:
`test/fixtures/entrypoint-v0.9.json`), and sign with a leanSPHINCS signer written in Solidity
(`test/utils/LeanSphincsSigner.sol`). One test verifies a signature of the reference signer.

### Against a bundler

    test/bundler/run.sh      # needs Docker, Foundry, curl and python3

sends user operations to the [Voltaire](https://github.com/candidelabs/voltaire) bundler v3.1.3 on a local geth
chain. The bundler is not in its `--unsafe` mode: it checks the validation rules of ERC-7562 on every operation.
It includes the operation that creates an account and the ones that follow, and refuses the signature of a key
that is not, or is no longer, the account's.

Voltaire v3.1.3 fails on every user operation of the EntryPoint v0.9 that creates its account (it compares the
address of the sender creator in mixed case with lowercase addresses). `run.sh` corrects that line in the
container before the tests.

## Signing

`script/sign.py` signs a user operation hash with the reference signer (`script/sphincs.py`, unchanged from
`ethereum/lean-sphincs`). It is for tests: it takes the secret seed on the command line.

    pip install pycryptodome                                    # optional, makes it take seconds, not minutes
    python3 script/sign.py --seed 0x<32 bytes>                  # the public key
    python3 script/sign.py --seed 0x<32 bytes> --hash 0x<userOpHash>

## Deployment

The contracts are deployed through the deterministic deployment proxy, at the same addresses on every chain, and
those that are deployed already are skipped. Copy `.env.example` to `.env`, fill it in, and:

    source .env
    forge script script/Deploy.s.sol --rpc-url $RPC_URL                                         # a dry run
    forge script script/Deploy.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast  # the deployment

`VERIFIER` names a verifier that is deployed already, in place of deploying the one of this build.

## Acknowledgements

- **[lean-sphincs](https://github.com/ethereum/lean-sphincs)**, of the Ethereum Foundation: the leanSPHINCS scheme and its Solidity verifier.
- **[account-abstraction](https://github.com/eth-infinitism/account-abstraction)**, of eth-infinitism: `SimpleAccount` and its factory, which these contracts follow.

## License

The account and the factory follow `SimpleAccount` and are under the MIT license, as is the verifier (MIT or
Apache-2.0). The test signer is under LGPL-3.0.
