// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title PayntumMerkle - leaf and proof rules for PAYNTUM pay runs
/// @notice A pay run is a list of (recipient, amount) rows. Each row becomes a leaf
///         keccak256(abi.encode(runId, recipient, token, amount)) - 128 bytes of preimage, so a
///         leaf can never be mistaken for an inner node (64 bytes). Inner nodes hash the sorted
///         pair, so a proof is a plain list of sibling hashes. The browser builds the same tree
///         (src/lib/payroll/merkle.ts); a parity test pins both sides to one fixture root.
library PayntumMerkle {
    function leaf(uint256 runId, address recipient, address token, uint256 amount) internal pure returns (bytes32) {
        return keccak256(abi.encode(runId, recipient, token, amount));
    }

    function hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32 h) {
        (bytes32 lo, bytes32 hi) = a < b ? (a, b) : (b, a);
        assembly ("memory-safe") {
            mstore(0x00, lo)
            mstore(0x20, hi)
            h := keccak256(0x00, 0x40)
        }
    }

    function rootOf(bytes32 node, bytes32[] calldata proof) internal pure returns (bytes32) {
        for (uint256 i; i < proof.length; ++i) {
            node = hashPair(node, proof[i]);
        }
        return node;
    }
}
