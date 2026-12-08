// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {ML_DSA_65} from "mldsa-solidity/IMLDSAVerifier.sol";
import {MLDSAKeyFactory} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {PayntumFactory} from "../src/PayntumFactory.sol";
import {PayntumPayroll} from "../src/PayntumPayroll.sol";
import {PayntumMerkle} from "../src/PayntumMerkle.sol";

interface IERC20Like {
    function balanceOf(address) external view returns (uint256);
    function approve(address, uint256) external returns (bool);
    function decimals() external view returns (uint8);
    function symbol() external view returns (string memory);
}

/// Runs against a fork of Robinhood Chain mainnet (chain 4663) with the real USDG:
///   forge test --match-contract Fork --fork-url http://127.0.0.1:4945 --evm-version cancun -vv
/// (4945 = ../referensi/tools/rpc-relay.mjs, the official RPC through a DNS-over-HTTPS address.)
/// Skips itself when not forked. Gas numbers printed here are what each step costs in the EVM; a
/// real transaction adds the 21,000 base cost and calldata.
contract PayntumForkTest is Test {
    address constant USDG = 0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168;
    uint256 constant TX_CAP = 16_777_216; // EIP-7825 per-transaction gas cap

    function _ffi(string memory mode, string memory label, bytes32 digest) internal returns (bytes memory) {
        string[] memory cmd = new string[](digest == bytes32(0) ? 4 : 5);
        cmd[0] = "node";
        cmd[1] = "../scripts/mldsa-sign.mjs";
        cmd[2] = mode;
        cmd[3] = label;
        if (digest != bytes32(0)) cmd[4] = vm.toString(digest);
        return vm.ffi(cmd);
    }

    function test_fork_full_flow_with_real_usdg() public {
        if (block.chainid != 4663) {
            console2.log("not forked on Robinhood Chain: skipped");
            return;
        }
        assertEq(IERC20Like(USDG).symbol(), "USDG");
        assertEq(IERC20Like(USDG).decimals(), 6);
        address employer = makeAddr("fork-employer");
        address alice = makeAddr("fork-alice");
        address bob = makeAddr("fork-bob");

        uint256 g = gasleft();
        MLDSAKeyFactory mldsa = new MLDSAKeyFactory();
        console2.log("deploy MLDSAKeyFactory", g - gasleft());
        g = gasleft();
        PayntumFactory factory = new PayntumFactory(mldsa, USDG);
        console2.log("deploy PayntumFactory", g - gasleft());

        bytes memory pk = _ffi("pk", "employer main key", bytes32(0));
        g = gasleft();
        mldsa.registerA(ML_DSA_65, pk);
        uint256 gA = g - gasleft();
        g = gasleft();
        mldsa.registerT(ML_DSA_65, pk);
        uint256 gT = g - gasleft();
        console2.log("registerA (ML-DSA-65)", gA);
        console2.log("registerT (ML-DSA-65)", gT);
        assertLt(gA, TX_CAP);
        assertLt(gT, TX_CAP);

        vm.prank(employer);
        g = gasleft();
        PayntumPayroll p = PayntumPayroll(factory.createPayroll(USDG, pk));
        console2.log("createPayroll", g - gasleft());

        deal(USDG, employer, 6_000e6);
        vm.startPrank(employer);
        IERC20Like(USDG).approve(address(p), 6_000e6);
        g = gasleft();
        p.fund(6_000e6);
        console2.log("fund (USDG)", g - gasleft());
        vm.stopPrank();
        assertEq(p.balance(), 6_000e6);

        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = PayntumMerkle.leaf(1, alice, USDG, 2_500e6);
        leaves[1] = PayntumMerkle.leaf(1, bob, USDG, 3_500e6);
        bytes32 root = PayntumMerkle.hashPair(leaves[0], leaves[1]);
        uint64 until = uint64(vm.getBlockTimestamp() + 1 days);
        bytes memory sig = _ffi("sig", "employer main key", p.approveDigest(root, 6_000e6, until));

        // A wallet without the ML-DSA key: refused.
        bytes memory forged = _ffi("sig", "stranger key", p.approveDigest(root, 6_000e6, until));
        vm.prank(employer);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, uint256(1 << 1)));
        p.approveRun(root, 6_000e6, until, forged);

        vm.prank(employer);
        g = gasleft();
        p.approveRun(root, 6_000e6, until, sig);
        uint256 gRun = g - gasleft();
        console2.log("approveRun (one ML-DSA-65 verify)", gRun);
        assertLt(gRun, TX_CAP);

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = leaves[1];
        vm.prank(alice);
        g = gasleft();
        p.claim(1, 2_500e6, proof);
        console2.log("claim (USDG, 1-level proof)", g - gasleft());
        assertEq(IERC20Like(USDG).balanceOf(alice), 2_500e6);

        vm.prank(employer);
        g = gasleft();
        p.startEmergencyWithdraw();
        console2.log("startEmergencyWithdraw", g - gasleft());
        uint64 u2 = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes memory c = _ffi("sig", "employer main key", p.cancelEmergencyDigest(1, u2));
        g = gasleft();
        p.cancelEmergencyWithdraw(u2, c);
        console2.log("cancelEmergencyWithdraw (ML-DSA)", g - gasleft());
        assertEq(p.emergencyReadyAt(), 0);
    }
}
