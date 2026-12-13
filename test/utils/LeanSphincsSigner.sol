// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.39;

/**
 * @title leanSPHINCS Test Signer
 * @dev A leanSPHINCS signer in Solidity, for the tests to sign whatever hash they come to (the role of the WebAuthn
 * shim in the tests of the Safe passkey module, which this is taken from). FOR TESTS ONLY: the secret seed is a plain argument.
 *
 * Its signatures are leanSPHINCS signatures, which the reference verifier accepts, of keys that are not the reference
 * signer's (`script/sphincs.py`) for the same seed. The two differ where a verifier cannot tell:
 *  - the secrets come from Keccak-256, not from SHAKE256, which the EVM does not have;
 *  - the key keeps the first 2^5 leaves of the top tree, not 2^10 or 2^18, so that making a key costs what
 *    rebuilding a lower tree does. This is still more than a test ever signs.
 *
 * It follows `script/sphincs.py`, which names the scheme's functions: hash values of 18 bytes, FORS of 16 trees of
 * height 10, layers of heights 5, 5 and 18 (bottom first), WOTS+C of 36 chains of 16 positions whose digits sum to 340.
 * A hash value is kept as a word: its 18 bytes at the start, the 14 that follow zero.
 */
library LeanSphincsSigner {
    uint256 internal constant SIGNATURE_LENGTH = 5646;

    uint256 private constant N = 18;
    uint256 private constant FORS_TREES = 16;
    uint256 private constant FORS_HEIGHT = 10;
    uint256 private constant CHAINS = 36;
    uint256 private constant CHAIN_LENGTH = 16;
    uint256 private constant TARGET_SUM = 340;
    uint256 private constant TOP_HEIGHT = 18;
    /// The height of a lower tree, and of the subtree of the top tree that a key of this signer keeps.
    uint256 private constant TREE_HEIGHT = 5;
    /// The leaves of such a tree, and of a FORS tree: a tree is kept as a heap, the root at 1 and the leaves from here.
    uint256 private constant TREE_LEAVES = 32;
    uint256 private constant FORS_LEAVES = 1024;

    /// The 18 bytes of a hash value in a word.
    uint256 private constant VALUE = 0xffffffffffffffffffffffffffffffffffff0000000000000000000000000000;

    // The address types: an address is the 22 bytes `layer (1) | tree (8) | type (1) | key pair (4) | word (4) | word (4)`.
    uint256 private constant WOTS_PK = 1 << 96;
    uint256 private constant TREE = 2 << 96;
    uint256 private constant FORS_TREE = 3 << 96;
    uint256 private constant FORS_ROOTS = 4 << 96;
    uint256 private constant WOTS_PRF = 5 << 96;
    uint256 private constant FORS_PRF = 6 << 96;
    uint256 private constant ENCODING = 7 << 96;
    uint256 private constant SURROGATE = 8 << 96;
    uint256 private constant TOP_LAYER = 2 << 168;

    /**
     * @notice The public key of a seed.
     * @param seed The secret seed.
     * @return publicSeed The public seed `P`, the first half of the public key.
     * @return root The hypertree root, the second half of the public key.
     */
    function publicKey(bytes32 seed) internal pure returns (bytes18 publicSeed, bytes18 root) {
        uint256 b = _buffer(seed);
        uint256[36] memory ends;
        (, uint256 r) = _topTree(b, seed, ends);
        publicSeed = _publicSeed(seed);
        root = bytes18(bytes32(r));
    }

    /**
     * @notice Signs a 32-byte hash: the 36-byte message is `hash || domain`.
     * @param seed The secret seed.
     * @param hash The hash to sign.
     * @param domain The 4 bytes that complete the message (`LeanSphincsSimpleAccount.MESSAGE_DOMAIN`).
     * @return signature The 5646-byte signature.
     */
    function sign(bytes32 seed, bytes32 hash, bytes4 domain) internal pure returns (bytes memory signature) {
        unchecked {
            uint256 b = _buffer(seed);
            uint256[36] memory ends;
            (uint256[64] memory top, uint256 root) = _topTree(b, seed, ends);

            // 14 more bytes than the signature: a value is written as a word
            signature = new bytes(SIGNATURE_LENGTH + 32);
            uint256 cursor;
            assembly ("memory-safe") {
                mstore(signature, SIGNATURE_LENGTH)
                cursor := add(signature, 0x20)
            }

            // The randomizer: the first of R0, R0 + 1, ... whose digest lands in the leaves of the top tree that the
            // key keeps. The digest picks the leaf of the hypertree (its index: 28 bits) and the 16 FORS secrets.
            (uint256 digest, uint256 randomizer) = _digest(seed, hash, domain, root);
            // byte 23 of the digest gives the 5 low bits, the bytes 20 to 22 the 23 bits above them
            uint256 index = (((digest >> 72) & 0x7fffff) << 5) | ((digest >> 64) & 31);
            cursor = _put(cursor, randomizer);

            // FORS, under the leaf of the bottom layer
            uint256 message;
            (cursor, message) = _forsSign(b, seed, index, digest, cursor);

            // The three layers, bottom first: each one-time key signs the root of the tree below
            for (uint256 layer = 0; layer < 3; layer++) {
                uint256 leaf = index & 31;
                index >>= TREE_HEIGHT;
                uint256 layerTree = (layer << 168) | (index << 104);
                cursor = _wotsSign(b, seed, layerTree, leaf, message, cursor);

                uint256[64] memory tree = layer == 2 ? top : _tree(b, seed, layerTree, ends);
                for (uint256 z = 0; z < TREE_HEIGHT; z++) {
                    cursor = _put(cursor, tree[(TREE_LEAVES >> z) + ((leaf >> z) ^ 1)]);
                }
                message = tree[1];
            }
            // the rest of the path of the top tree: the surrogates
            for (uint256 z = TREE_HEIGHT + 1; z <= TOP_HEIGHT; z++) {
                cursor = _put(cursor, _secret(seed, TOP_LAYER | SURROGATE | (z << 32)));
            }
        }
    }

    // ---------------------------------------------------------------- hashes

    function _publicSeed(bytes32 seed) private pure returns (bytes18) {
        return bytes18(bytes32(_secret(seed, type(uint256).max)));
    }

    /// The buffer every tweakable hash is computed in: `P (18) | address (22) | input`, with room for the 36 values
    /// that a one-time public key hashes. P is written here, once.
    function _buffer(bytes32 seed) private pure returns (uint256 b) {
        bytes memory buffer = new bytes(40 + CHAINS * N + 32);
        bytes18 publicSeed = _publicSeed(seed);
        assembly ("memory-safe") {
            b := add(buffer, 0x20)
            mstore(b, publicSeed)
        }
    }

    /// A secret of the seed: a hash value.
    function _secret(bytes32 seed, uint256 which) private pure returns (uint256 value) {
        assembly ("memory-safe") {
            mstore(0x00, seed)
            mstore(0x20, which)
            value := and(keccak256(0x00, 0x40), VALUE)
        }
    }

    /// The tweakable hash of one value.
    function _hash(uint256 b, uint256 adrs, uint256 x) private pure returns (uint256 value) {
        assembly ("memory-safe") {
            mstore(add(b, 18), shl(80, adrs))
            mstore(add(b, 40), x)
            value := and(keccak256(b, 58), VALUE)
        }
    }

    /// The tweakable hash of two values: a node of a tree from its children.
    function _hash(uint256 b, uint256 adrs, uint256 x, uint256 y) private pure returns (uint256 value) {
        assembly ("memory-safe") {
            mstore(add(b, 18), shl(80, adrs))
            mstore(add(b, 40), x)
            mstore(add(b, 58), y)
            value := and(keccak256(b, 76), VALUE)
        }
    }

    /// Writes a value of a signature, and returns where the next one goes.
    function _put(uint256 cursor, uint256 value) private pure returns (uint256) {
        assembly ("memory-safe") {
            mstore(cursor, value)
        }
        unchecked {
            return cursor + N;
        }
    }

    /// The digest of the message `hash || domain` under the first randomizer that lands in the kept leaves: the
    /// Keccak-256 of `R | P | root | 0x00 | 40 | context | message`.
    function _digest(bytes32 seed, bytes32 hash, bytes4 domain, uint256 root) private pure returns (uint256 digest, uint256 r) {
        bytes18 publicSeed = _publicSeed(seed);
        r = _secret(seed, uint256(keccak256(abi.encode(hash, domain))));
        bytes memory buffer = new bytes(32 + 132 + 32);
        assembly ("memory-safe") {
            let q := add(buffer, 0x40)
            mstore(add(q, 18), publicSeed)
            mstore(add(q, 36), root)
            // 0x00, 0x28 and the context "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340", as the verifier writes them
            mstore(add(q, 54), 0x286c65616e535048494e43533a6e31383a68352e352e31383a6b3136613130)
            mstore(add(q, 64), 0x4e43533a6e31383a68352e352e31383a6b313661313077313676333654333430)
            mstore(add(q, 96), hash)
            mstore(add(q, 128), domain)
            for {} 1 {} {
                // R, written as the end of a word so as to leave P as it is
                mstore(sub(q, 14), shr(112, r))
                digest := keccak256(q, 132)
                // the leaf of the top tree is the 18 high bits of the 28-bit index: one of the first 2^5
                if lt(and(shr(77, digest), 0x3ffff), 32) { break }
                r := and(add(r, shl(112, 1)), VALUE)
            }
        }
    }

    // ---------------------------------------------------------------- WOTS+C

    /// The one-time public key at `leaf` of the tree `layerTree`.
    function _wotsPublicKey(uint256 b, bytes32 seed, uint256 layerTree, uint256 leaf, uint256[36] memory ends)
        private
        pure
        returns (uint256 value)
    {
        unchecked {
            uint256 key = layerTree | (leaf << 64);
            for (uint256 i = 0; i < CHAINS; i++) {
                uint256 v = _secret(seed, key | WOTS_PRF | (i << 32));
                for (uint256 j = 0; j < CHAIN_LENGTH - 1; j++) {
                    v = _hash(b, key | (i << 32) | j, v);
                }
                ends[i] = v;
            }
            assembly ("memory-safe") {
                mstore(add(b, 18), shl(80, or(key, WOTS_PK)))
                for { let i := 0 } lt(i, CHAINS) { i := add(i, 1) } {
                    mstore(add(add(b, 40), mul(i, N)), mload(add(ends, mul(i, 0x20))))
                }
                value := and(keccak256(b, add(40, mul(CHAINS, N))), VALUE)
            }
        }
    }

    /// The signature of `message` by the one-time key at `leaf`: the counter that makes the digits sum to the target,
    /// then each chain at its digit.
    function _wotsSign(uint256 b, bytes32 seed, uint256 layerTree, uint256 leaf, uint256 message, uint256 cursor)
        private
        pure
        returns (uint256)
    {
        unchecked {
            uint256 key = layerTree | (leaf << 64);
            uint256 digits;
            uint256 counter;
            for (;; counter++) {
                assembly ("memory-safe") {
                    mstore(add(b, 18), shl(80, or(key, ENCODING)))
                    mstore(add(b, 40), message)
                    mstore(add(b, 58), shl(224, counter))
                    digits := keccak256(b, 62)
                }
                uint256 sum;
                for (uint256 i = 0; i < CHAINS; i++) {
                    sum += (digits >> (252 - 4 * i)) & 15;
                }
                if (sum == TARGET_SUM) break;
            }
            assembly ("memory-safe") {
                mstore(cursor, shl(224, counter))
            }
            cursor += 4;
            for (uint256 i = 0; i < CHAINS; i++) {
                uint256 v = _secret(seed, key | WOTS_PRF | (i << 32));
                uint256 digit = (digits >> (252 - 4 * i)) & 15;
                for (uint256 j = 0; j < digit; j++) {
                    v = _hash(b, key | (i << 32) | j, v);
                }
                cursor = _put(cursor, v);
            }
            return cursor;
        }
    }

    /// The tree of the 32 one-time keys `layerTree`: its nodes as a heap, the root at 1 and the leaves from 32.
    function _tree(uint256 b, bytes32 seed, uint256 layerTree, uint256[36] memory ends) private pure returns (uint256[64] memory tree) {
        unchecked {
            for (uint256 leaf = 0; leaf < 32; leaf++) {
                tree[32 + leaf] = _wotsPublicKey(b, seed, layerTree, leaf, ends);
            }
            for (uint256 z = 1; z <= TREE_HEIGHT; z++) {
                uint256 low = TREE_LEAVES >> (z - 1);
                for (uint256 i = 0; i < (TREE_LEAVES >> z); i++) {
                    tree[(TREE_LEAVES >> z) + i] = _hash(b, layerTree | TREE | (z << 32) | i, tree[low + 2 * i], tree[low + 2 * i + 1]);
                }
            }
        }
    }

    /// The kept subtree of the top tree, and the root of the top tree: the nodes above the subtree are surrogates.
    function _topTree(uint256 b, bytes32 seed, uint256[36] memory ends) private pure returns (uint256[64] memory top, uint256 root) {
        unchecked {
            top = _tree(b, seed, TOP_LAYER, ends);
            root = top[1];
            for (uint256 z = TREE_HEIGHT + 1; z <= TOP_HEIGHT; z++) {
                root = _hash(b, TOP_LAYER | TREE | (z << 32), root, _secret(seed, TOP_LAYER | SURROGATE | (z << 32)));
            }
        }
    }

    // ---------------------------------------------------------------- FORS

    /// The FORS signature under the leaf `index` of the hypertree, and what it signs for the bottom one-time key: each
    /// of the 16 trees opens the secret that the digest picks, with its path.
    function _forsSign(uint256 b, bytes32 seed, uint256 index, uint256 digest, uint256 cursor) private pure returns (uint256, uint256) {
        unchecked {
            uint256 key = ((index >> 5) << 104) | ((index & 31) << 64);
            uint256[] memory tree = new uint256[](2048);
            uint256[] memory roots = new uint256[](FORS_TREES);
            for (uint256 c = 0; c < FORS_TREES; c++) {
                uint256 first = c << FORS_HEIGHT;
                for (uint256 j = 0; j < 1024; j++) {
                    tree[1024 + j] = _hash(b, key | FORS_TREE | (first + j), _secret(seed, key | FORS_PRF | (first + j)));
                }
                for (uint256 z = 1; z <= FORS_HEIGHT; z++) {
                    uint256 low = FORS_LEAVES >> (z - 1);
                    for (uint256 i = 0; i < (FORS_LEAVES >> z); i++) {
                        tree[(FORS_LEAVES >> z) + i] = _hash(
                            b, key | FORS_TREE | (z << 32) | ((c << (FORS_HEIGHT - z)) + i), tree[low + 2 * i], tree[low + 2 * i + 1]
                        );
                    }
                }
                roots[c] = tree[1];

                uint256 opened = (digest >> (246 - 10 * c)) & 1023;
                cursor = _put(cursor, _secret(seed, key | FORS_PRF | (first + opened)));
                for (uint256 z = 0; z < FORS_HEIGHT; z++) {
                    cursor = _put(cursor, tree[(FORS_LEAVES >> z) + ((opened >> z) ^ 1)]);
                }
            }
            uint256 message;
            assembly ("memory-safe") {
                mstore(add(b, 18), shl(80, or(key, FORS_ROOTS)))
                for { let c := 0 } lt(c, FORS_TREES) { c := add(c, 1) } {
                    mstore(add(add(b, 40), mul(c, N)), mload(add(add(roots, 0x20), mul(c, 0x20))))
                }
                message := and(keccak256(b, add(40, mul(FORS_TREES, N))), VALUE)
            }
            return (cursor, message);
        }
    }
}
