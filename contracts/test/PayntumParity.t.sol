// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MLDSAKeyFactory} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {PayntumPayroll} from "../src/PayntumPayroll.sol";
import {PayntumMerkle} from "../src/PayntumMerkle.sol";
import {PayntumBase} from "./PayntumBase.sol";

/// Writes test/fixtures/parity.json with values computed BY THE CONTRACT (Merkle root of fixed rows, every signed digest at a
/// fixed payroll address, chain 4663, nonce 5, runCount 2). The site's unit tests (src/lib/payroll/parity.test.ts) rebuild
/// each value in TypeScript and must match byte for byte.
contract PayntumParityTest is PayntumBase {
    address constant AT = address(uint160(0xFA17));
    address constant EMPLOYER = 0x1111111111111111111111111111111111111111;
    address constant TOKEN = 0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168;

    function test_write_parity_fixture() public {
        vm.chainId(4663);
        PayntumPayroll src = new PayntumPayroll(EMPLOYER, TOKEN, MLDSAKeyFactory(address(0x4242)), keccak256("pk"));
        vm.etch(AT, address(src).code);
        vm.store(AT, bytes32(uint256(1)), bytes32(uint256(5))); // nonce
        vm.store(AT, bytes32(uint256(2)), bytes32(uint256(2))); // runCount -> next run is 3
        PayntumPayroll p = PayntumPayroll(AT);

        bytes32[] memory leaves = new bytes32[](5);
        for (uint256 i; i < 5; ++i) {
            leaves[i] = PayntumMerkle.leaf(3, address(uint160(0xA11CE0 + i)), TOKEN, (i + 1) * 1_250_000);
        }
        bytes32 root = rootOf(leaves);
        bytes32[] memory proof3 = proofOf(leaves, 3);
        bytes32 node = leaves[3];
        for (uint256 i; i < proof3.length; ++i) node = PayntumMerkle.hashPair(node, proof3[i]);
        assertEq(node, root);

        string memory o = "parity";
        vm.serializeAddress(o, "payroll", AT);
        vm.serializeAddress(o, "employer", EMPLOYER);
        vm.serializeAddress(o, "token", TOKEN);
        vm.serializeBytes32(o, "leaf0", leaves[0]);
        vm.serializeBytes32(o, "root", root);
        vm.serializeBytes32(o, "proof3_0", proof3[0]);
        vm.serializeBytes32(o, "approveDigest", p.approveDigest(root, 18_750_000, 1_800_000_000));
        vm.serializeBytes32(o, "cancelRunDigest", p.cancelRunDigest(2, 1_800_000_000));
        vm.serializeBytes32(o, "withdrawDigest", p.withdrawDigest(999, 1_800_000_000));
        vm.serializeBytes32(o, "rotateDigest", p.rotateDigest(keccak256("next"), 1_800_000_000));
        vm.serializeBytes32(o, "cancelRotationDigest", p.cancelRotationDigest(keccak256("next"), 1_800_000_000));
        string memory json = vm.serializeBytes32(o, "cancelEmergencyDigest", p.cancelEmergencyDigest(4, 1_800_000_000));
        vm.writeJson(json, "./test/fixtures/parity.json");
    }
}
