#!/usr/bin/env python3
"""Signs a user operation hash for a leanSPHINCS simple account, with the leanSPHINCS reference signer (sphincs.py,
copied unchanged from ethereum/lean-sphincs).

    python3 script/sign.py --seed 0x<32 bytes> --hash 0x<32 bytes> [--profile standard|automated] [--out file.json]
    python3 script/sign.py --seed 0x<32 bytes>                      # the public key only

The account verifies a signature over the 36-byte message `userOpHash || MESSAGE_DOMAIN` (see
contracts/LeanSphincsSimpleAccount.sol), which is what this signs. The output is JSON: the public key halves
(`publicSeed`, `root`), and with --hash the `message` hash and the 5646-byte `signature`.

Key generation and signing take minutes with sphincs.py's pure-Python Keccak; with pycryptodome installed
(`pip install pycryptodome`) they take seconds.

THIS IS A REFERENCE SIGNER FOR TESTS: it is not constant time and takes the secret seed on the command line.
"""

import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sphincs

try:    # sphincs.py's two sponges, fast: its functions look these names up at every call
    from Crypto.Hash import keccak

    sphincs.keccak256 = lambda data: keccak.new(digest_bits=256, data=data).digest()
    sphincs.shake256 = lambda data, length: hashlib.shake_256(data).digest(length)
except ImportError:
    print("pycryptodome is not installed: using the pure-Python Keccak, this takes minutes", file=sys.stderr)

# bytes4(keccak256("LeanSphincsSimpleAccount")): LeanSphincsSimpleAccount.MESSAGE_DOMAIN
MESSAGE_DOMAIN = sphincs.keccak256(b"LeanSphincsSimpleAccount")[:4]
assert MESSAGE_DOMAIN.hex() == "30f30e1b"

PROFILES = {"standard": sphincs.STANDARD, "automated": sphincs.AUTOMATED}


def word(text):
    value = bytes.fromhex(text.removeprefix("0x"))
    if len(value) != 32:
        raise argparse.ArgumentTypeError("expected 32 bytes of hex")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--seed", type=word, required=True, help="the 32-byte secret seed")
    parser.add_argument("--hash", type=word, help="the 32-byte hash to sign (the user operation hash of the EntryPoint)")
    parser.add_argument("--profile", choices=PROFILES, default="standard",
                        help="the pruning profile of the key; it changes the public key (default: standard)")
    parser.add_argument("--out", help="write the JSON here instead of the standard output")
    args = parser.parse_args()

    pk, sk = sphincs.keygen(args.seed, PROFILES[args.profile])
    out = {"publicSeed": "0x" + pk[:sphincs.N].hex(), "root": "0x" + pk[sphincs.N:].hex()}
    if args.hash is not None:
        m = args.hash + MESSAGE_DOMAIN
        sig = sphincs.sign(sk, m)
        assert len(sig) == sphincs.SIG and sphincs.verify(pk, m, sig)
        out["message"] = "0x" + args.hash.hex()
        out["signature"] = "0x" + sig.hex()

    text = json.dumps(out, indent=2) + "\n"
    if args.out:
        with open(args.out, "w") as f:
            f.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
