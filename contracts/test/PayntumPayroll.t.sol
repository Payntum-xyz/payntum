// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PayntumBase, TestStable} from "./PayntumBase.sol";
import {PayntumFactory} from "../src/PayntumFactory.sol";
import {PayntumPayroll} from "../src/PayntumPayroll.sol";

contract NoReturnStable {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 a) external {
        balanceOf[to] += a;
    }

    function transfer(address to, uint256 a) external {
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
    }

    function transferFrom(address f, address to, uint256 a) external {
        balanceOf[f] -= a;
        balanceOf[to] += a;
    }
}

contract FeeStable {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 a) external {
        balanceOf[to] += a;
    }

    function transfer(address to, uint256 a) external returns (bool) {
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
        return true;
    }

    // Takes 1% on the way in.
    function transferFrom(address f, address to, uint256 a) external returns (bool) {
        balanceOf[f] -= a;
        balanceOf[to] += a - a / 100;
        return true;
    }
}

contract Reenterer {
    PayntumPayroll public p;
    uint256 runId;
    uint256 amount;
    bytes32[] proof;
    bool public tried;

    function arm(PayntumPayroll p_, uint256 runId_, uint256 amount_, bytes32[] memory proof_) external {
        p = p_;
        runId = runId_;
        amount = amount_;
        proof = proof_;
    }

    function go() external {
        p.claim(runId, amount, proof);
    }

    receive() external payable {
        if (!tried) {
            tried = true;
            p.claim(runId, amount, proof);
        }
    }
}

contract PayntumPayrollTest is PayntumBase {
    PayntumPayroll p;

    // Copies of the contract's reason bits (checked against it in test_reason_bits_match).
    uint256 constant R_NOT_EMPLOYER = 1 << 0;
    uint256 constant R_BAD_SIGNATURE = 1 << 1;
    uint256 constant R_EXPIRED = 1 << 2;
    uint256 constant R_ZERO_ROOT = 1 << 3;
    uint256 constant R_ZERO_AMOUNT = 1 << 4;
    uint256 constant R_OVER_UNLOCKED = 1 << 5;
    uint256 constant R_KEY_NOT_REGISTERED = 1 << 6;
    uint256 constant R_UNKNOWN_RUN = 1 << 7;
    uint256 constant R_RUN_CANCELLED = 1 << 8;
    uint256 constant R_ALREADY_CLAIMED = 1 << 9;
    uint256 constant R_BAD_PROOF = 1 << 10;
    uint256 constant R_NO_EMERGENCY = 1 << 11;
    uint256 constant R_EMERGENCY_ACTIVE = 1 << 12;
    uint256 constant R_TOO_EARLY = 1 << 13;
    uint256 constant R_NO_ROTATION = 1 << 14;
    uint256 constant R_ROTATION_ACTIVE = 1 << 15;
    uint256 constant R_SAME_KEY = 1 << 16;

    function setUp() public {
        _setUpBase();
        p = newPayroll(address(usd), pkMain);
        fundUsd(p, 6_000e6);
    }

    function test_reason_bits_match() public view {
        assertEq(p.R_NOT_EMPLOYER(), R_NOT_EMPLOYER);
        assertEq(p.R_BAD_SIGNATURE(), R_BAD_SIGNATURE);
        assertEq(p.R_EXPIRED(), R_EXPIRED);
        assertEq(p.R_ZERO_ROOT(), R_ZERO_ROOT);
        assertEq(p.R_ZERO_AMOUNT(), R_ZERO_AMOUNT);
        assertEq(p.R_OVER_UNLOCKED(), R_OVER_UNLOCKED);
        assertEq(p.R_KEY_NOT_REGISTERED(), R_KEY_NOT_REGISTERED);
        assertEq(p.R_UNKNOWN_RUN(), R_UNKNOWN_RUN);
        assertEq(p.R_RUN_CANCELLED(), R_RUN_CANCELLED);
        assertEq(p.R_ALREADY_CLAIMED(), R_ALREADY_CLAIMED);
        assertEq(p.R_BAD_PROOF(), R_BAD_PROOF);
        assertEq(p.R_NO_EMERGENCY(), R_NO_EMERGENCY);
        assertEq(p.R_EMERGENCY_ACTIVE(), R_EMERGENCY_ACTIVE);
        assertEq(p.R_TOO_EARLY(), R_TOO_EARLY);
        assertEq(p.R_NO_ROTATION(), R_NO_ROTATION);
        assertEq(p.R_ROTATION_ACTIVE(), R_ROTATION_ACTIVE);
        assertEq(p.R_SAME_KEY(), R_SAME_KEY);
    }

    // ------------------------------------------------------------ factory
    function test_factory_records_payroll() public view {
        assertEq(factory.payrollCount(), 1);
        assertEq(factory.payrollsOf(employer)[0], address(p));
        assertTrue(factory.isPayroll(address(p)));
        assertEq(p.employer(), employer);
        assertEq(p.token(), address(usd));
        assertEq(p.keyHash(), keccak256(pkMain));
        assertEq(factory.latest(0, 5).length, 1);
        assertEq(factory.latest(1, 5).length, 0);
    }

    function test_factory_rejects_other_tokens() public {
        vm.expectRevert(PayntumFactory.TokenNotSupported.selector);
        factory.createPayroll(address(0xBEEF), pkMain);
    }

    function test_factory_rejects_unregistered_key() public {
        bytes memory pk = pkOf("never registered");
        vm.expectRevert(PayntumFactory.KeyNotRegistered.selector);
        factory.createPayroll(address(usd), pk);
    }

    // ------------------------------------------------------------ happy path
    function test_run_approve_and_every_row_claims() public {
        Rows memory r = rows3(p, 1);
        uint256 g = gasleft();
        uint256 runId = approve(p, r, "employer main key");
        emit log_named_uint("approveRun gas (incl. test overhead)", g - gasleft());
        assertEq(runId, 1);
        assertEq(p.locked(), r.total);
        assertEq(p.unlocked(), 6_000e6 - r.total);
        for (uint256 i; i < 3; ++i) {
            bytes32[] memory proof = proofOf(r.leaves, i);
            vm.prank(r.who[i]);
            p.claim(1, r.amount[i], proof);
            assertEq(usd.balanceOf(r.who[i]), r.amount[i]);
        }
        assertEq(p.locked(), 0);
        assertEq(p.totalClaimed(), r.total);
        assertEq(p.runs(1).claimed, r.total);
    }

    function test_eth_payroll() public {
        PayntumPayroll e = newPayroll(address(0), pkMain);
        vm.deal(employer, 10 ether);
        vm.prank(employer);
        e.fund{value: 3 ether}(3 ether);
        address a = makeAddr("eth-alice");
        bytes32[] memory leaves = new bytes32[](1);
        leaves[0] = leafOf(1, a, address(0), 1 ether);
        uint64 until = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes memory sig = sign("employer main key", e.approveDigest(leaves[0], 1 ether, until));
        vm.prank(employer);
        e.approveRun(leaves[0], 1 ether, until, sig);
        vm.prank(a);
        e.claim(1, 1 ether, new bytes32[](0));
        assertEq(a.balance, 1 ether);
        assertEq(e.unlocked(), 2 ether);
    }

    function test_fund_rejects_wrong_value() public {
        vm.expectRevert(PayntumPayroll.WrongValue.selector);
        p.fund{value: 1}(1);
        vm.expectRevert(PayntumPayroll.WrongValue.selector);
        p.fund(0);
    }

    // ------------------------------------------------------------ the two-key rule
    function test_stolen_wallet_cannot_approve_with_forged_signature() public {
        Rows memory r = rows3(p, 1);
        uint64 until = uint64(vm.getBlockTimestamp() + 1 days);
        // The thief controls the employer wallet but only has some other ML-DSA key.
        bytes memory sig = sign("stranger key", p.approveDigest(r.root, r.total, until));
        vm.prank(employer);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_BAD_SIGNATURE));
        p.approveRun(r.root, r.total, until, sig);
        // And with no signature at all.
        vm.prank(employer);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_BAD_SIGNATURE));
        p.approveRun(r.root, r.total, until, "");
    }

    function test_ml_dsa_key_alone_cannot_approve() public {
        Rows memory r = rows3(p, 1);
        uint64 until = uint64(vm.getBlockTimestamp() + 1 days);
        bytes memory sig = sign("employer main key", p.approveDigest(r.root, r.total, until));
        vm.prank(thief);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_NOT_EMPLOYER));
        p.approveRun(r.root, r.total, until, sig);
    }

    function test_tampered_signature_and_changed_fields_fail() public {
        Rows memory r = rows3(p, 1);
        uint64 until = uint64(vm.getBlockTimestamp() + 1 days);
        bytes memory sig = sign("employer main key", p.approveDigest(r.root, r.total, until));
        bytes memory bad = bytes.concat(sig);
        bad[100] = bytes1(uint8(bad[100]) ^ 0x01);
        assertEq(p.checkApproveRun(employer, r.root, r.total, until, bad), R_BAD_SIGNATURE);
        // Same signature, larger total.
        assertEq(p.checkApproveRun(employer, r.root, r.total + 1, until, sig), R_BAD_SIGNATURE);
        // Same signature, other root.
        assertEq(p.checkApproveRun(employer, keccak256("x"), r.total, until, sig), R_BAD_SIGNATURE);
        assertEq(p.checkApproveRun(employer, r.root, r.total, until, sig), 0);
    }

    function test_signature_cannot_be_replayed() public {
        Rows memory r = rows3(p, 1);
        uint64 until = uint64(vm.getBlockTimestamp() + 1 days);
        bytes memory sig = sign("employer main key", p.approveDigest(r.root, r.total, until));
        vm.prank(employer);
        p.approveRun(r.root, r.total, until, sig);
        vm.prank(employer);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_BAD_SIGNATURE));
        p.approveRun(r.root, r.total, until, sig);
    }

    function test_signature_bound_to_payroll() public {
        PayntumPayroll other = newPayroll(address(usd), pkMain);
        fundUsd(other, 6_000e6);
        Rows memory r = rows3(p, 1);
        uint64 until = uint64(vm.getBlockTimestamp() + 1 days);
        bytes memory sig = sign("employer main key", p.approveDigest(r.root, r.total, until));
        assertEq(other.checkApproveRun(employer, r.root, r.total, until, sig), R_BAD_SIGNATURE);
    }

    function test_expired_and_over_unlocked() public {
        Rows memory r = rows3(p, 1);
        uint64 until = uint64(vm.getBlockTimestamp() + 10);
        bytes memory sig = sign("employer main key", p.approveDigest(r.root, r.total, until));
        vm.warp(vm.getBlockTimestamp() + 11);
        assertEq(p.checkApproveRun(employer, r.root, r.total, until, sig), R_EXPIRED);
        uint64 later = uint64(vm.getBlockTimestamp() + 1 days);
        bytes memory big = sign("employer main key", p.approveDigest(r.root, 6_001e6, later));
        assertEq(p.checkApproveRun(employer, r.root, 6_001e6, later, big), R_OVER_UNLOCKED);
        assertEq(
            p.checkApproveRun(thief, bytes32(0), 0, 0, ""),
            R_NOT_EMPLOYER | R_ZERO_ROOT | R_ZERO_AMOUNT | R_EXPIRED | R_BAD_SIGNATURE
        );
    }

    function test_two_runs_cannot_lock_more_than_funded() public {
        Rows memory r = rows3(p, 1);
        approve(p, r, "employer main key"); // 1,500
        Rows memory r2 = rows3(p, 2);
        approve(p, r2, "employer main key"); // 3,000
        Rows memory r3 = rows3(p, 3);
        approve(p, r3, "employer main key"); // 4,500
        Rows memory r4 = rows3(p, 4);
        approve(p, r4, "employer main key"); // 6,000
        Rows memory r5 = rows3(p, 5);
        uint64 until = uint64(vm.getBlockTimestamp() + 1 days);
        bytes memory sig = sign("employer main key", p.approveDigest(r5.root, r5.total, until));
        assertEq(p.checkApproveRun(employer, r5.root, r5.total, until, sig), R_OVER_UNLOCKED);
        assertEq(p.unlocked(), 0);
    }

    // ------------------------------------------------------------ claims
    function test_claim_hostile_cases() public {
        Rows memory r = rows3(p, 1);
        approve(p, r, "employer main key");
        bytes32[] memory proof = proofOf(r.leaves, 0);
        // Wrong amount, wrong sender, wrong run.
        vm.prank(r.who[0]);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_BAD_PROOF));
        p.claim(1, r.amount[0] + 1, proof);
        vm.prank(thief);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_BAD_PROOF));
        p.claim(1, r.amount[0], proof);
        vm.prank(r.who[0]);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_UNKNOWN_RUN));
        p.claim(2, r.amount[0], proof);
        // Claim once, then the second claim fails.
        vm.prank(r.who[0]);
        p.claim(1, r.amount[0], proof);
        vm.prank(r.who[0]);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_ALREADY_CLAIMED));
        p.claim(1, r.amount[0], proof);
    }

    function test_leaf_of_one_run_does_not_open_another() public {
        Rows memory r = rows3(p, 1);
        approve(p, r, "employer main key");
        Rows memory r2 = rows3(p, 2);
        approve(p, r2, "employer main key");
        // A proof built for run 1 does not pay in run 2 (runId is inside the leaf).
        assertEq(p.checkClaim(2, r.who[0], r.amount[0], proofOf(r.leaves, 0)), R_BAD_PROOF);
    }

    function test_reentrant_eth_claim_is_stopped() public {
        PayntumPayroll e = newPayroll(address(0), pkMain);
        vm.deal(employer, 5 ether);
        vm.prank(employer);
        e.fund{value: 5 ether}(5 ether);
        Reenterer bad = new Reenterer();
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = leafOf(1, address(bad), address(0), 1 ether);
        leaves[1] = leafOf(1, makeAddr("x"), address(0), 1 ether);
        bytes32 root = rootOf(leaves);
        uint64 until = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes memory sig = sign("employer main key", e.approveDigest(root, 2 ether, until));
        vm.prank(employer);
        e.approveRun(root, 2 ether, until, sig);
        bad.arm(e, 1, 1 ether, proofOf(leaves, 0));
        vm.expectRevert(PayntumPayroll.TransferFailed.selector);
        bad.go();
        assertEq(address(bad).balance, 0);
        assertEq(e.locked(), 2 ether);
    }

    // ------------------------------------------------------------ cancel run
    function test_cancel_run_releases_only_unclaimed() public {
        Rows memory r = rows3(p, 1);
        approve(p, r, "employer main key");
        vm.prank(r.who[0]);
        p.claim(1, r.amount[0], proofOf(r.leaves, 0));
        uint64 until = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes memory sig = sign("employer main key", p.cancelRunDigest(1, until));
        vm.prank(relayer); // anyone may submit the signature
        p.cancelRun(1, until, sig);
        assertEq(p.locked(), 0);
        assertEq(p.unlocked(), 6_000e6 - r.amount[0]);
        vm.prank(r.who[1]);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_RUN_CANCELLED));
        p.claim(1, r.amount[1], proofOf(r.leaves, 1));
        // Replay of the cancel signature fails.
        assertTrue(p.checkCancelRun(1, until, sig) & R_RUN_CANCELLED != 0);
    }

    function test_cancel_run_needs_ml_dsa() public {
        Rows memory r = rows3(p, 1);
        approve(p, r, "employer main key");
        uint64 until = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes memory sig = sign("stranger key", p.cancelRunDigest(1, until));
        vm.prank(employer);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_BAD_SIGNATURE));
        p.cancelRun(1, until, sig);
    }

    // ------------------------------------------------------------ signed withdrawal
    function test_withdraw_goes_to_employer_and_only_unlocked() public {
        Rows memory r = rows3(p, 1);
        approve(p, r, "employer main key");
        uint64 until = uint64(vm.getBlockTimestamp() + 1 hours);
        uint256 free = p.unlocked();
        bytes memory tooMuch = sign("employer main key", p.withdrawDigest(free + 1, until));
        assertEq(p.checkWithdraw(free + 1, until, tooMuch), R_OVER_UNLOCKED);
        bytes memory sig = sign("employer main key", p.withdrawDigest(free, until));
        vm.prank(thief); // the submitter does not matter: the money goes to the employer
        p.withdraw(free, until, sig);
        assertEq(usd.balanceOf(employer), free);
        assertEq(usd.balanceOf(thief), 0);
        assertEq(p.locked(), r.total);
        vm.prank(r.who[2]);
        p.claim(1, r.amount[2], proofOf(r.leaves, 2));
    }

    // ------------------------------------------------------------ emergency withdrawal
    function test_emergency_full_cycle() public {
        Rows memory r = rows3(p, 1);
        approve(p, r, "employer main key"); // 1,500 locked, 4,500 unlocked

        vm.prank(thief);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_NOT_EMPLOYER));
        p.startEmergencyWithdraw();

        vm.prank(employer); // e.g. a thief who holds the employer wallet key
        p.startEmergencyWithdraw();
        assertEq(p.emergencyReadyAt(), vm.getBlockTimestamp() + 30 days);
        vm.prank(employer);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_EMERGENCY_ACTIVE));
        p.startEmergencyWithdraw();

        vm.warp(vm.getBlockTimestamp() + 30 days - 1);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_TOO_EARLY));
        p.executeEmergencyWithdraw();

        // The ML-DSA key cancels it; a relayer submits because the employer wallet may be compromised.
        uint64 until = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes memory sig = sign("employer main key", p.cancelEmergencyDigest(1, until));
        vm.prank(relayer);
        p.cancelEmergencyWithdraw(until, sig);
        assertEq(p.emergencyReadyAt(), 0);
        vm.warp(vm.getBlockTimestamp() + 2);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_NO_EMERGENCY));
        p.executeEmergencyWithdraw();

        // A cancel signature for emergency #1 does not cancel emergency #2.
        vm.prank(employer);
        p.startEmergencyWithdraw();
        assertTrue(p.checkCancelEmergency(until, sig) & R_BAD_SIGNATURE != 0);

        // Nobody cancels: after 30 days it pays only the unlocked part, only to the employer.
        vm.warp(vm.getBlockTimestamp() + 30 days);
        vm.prank(thief);
        p.executeEmergencyWithdraw();
        assertEq(usd.balanceOf(employer), 4_500e6);
        assertEq(usd.balanceOf(thief), 0);
        assertEq(p.locked(), r.total);
        // The approved run is still claimable after the emergency withdrawal.
        for (uint256 i; i < 3; ++i) {
            vm.prank(r.who[i]);
            p.claim(1, r.amount[i], proofOf(r.leaves, i));
        }
        assertEq(usd.balanceOf(address(p)), 0);
    }

    function test_emergency_cannot_take_run_approved_during_countdown() public {
        vm.prank(employer);
        p.startEmergencyWithdraw();
        Rows memory r = rows3(p, 1);
        approve(p, r, "employer main key");
        vm.warp(vm.getBlockTimestamp() + 30 days);
        p.executeEmergencyWithdraw();
        assertEq(usd.balanceOf(employer), 6_000e6 - r.total);
        assertEq(usd.balanceOf(address(p)), r.total);
    }

    function test_emergency_cancel_needs_current_key() public {
        vm.prank(employer);
        p.startEmergencyWithdraw();
        uint64 until = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes memory sig = sign("stranger key", p.cancelEmergencyDigest(1, until));
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_BAD_SIGNATURE));
        p.cancelEmergencyWithdraw(until, sig);
    }

    // ------------------------------------------------------------ key rotation + veto
    function test_rotation_timelock_and_new_key() public {
        uint64 until = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes memory sig = sign("employer main key", p.rotateDigest(keccak256(pkNext), until));
        vm.prank(relayer);
        p.rotateKey(pkNext, until, sig);
        (bytes32 h, uint64 readyAt) = p.pendingRotation();
        assertEq(h, keccak256(pkNext));
        assertEq(readyAt, vm.getBlockTimestamp() + 48 hours);

        vm.warp(vm.getBlockTimestamp() + 48 hours - 1);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_TOO_EARLY));
        p.executeRotation();
        vm.warp(vm.getBlockTimestamp() + 1);
        p.executeRotation();
        assertEq(p.keyHash(), keccak256(pkNext));

        // Old key no longer approves; new key does.
        Rows memory r = rows3(p, 1);
        uint64 u2 = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes memory old = sign("employer main key", p.approveDigest(r.root, r.total, u2));
        assertEq(p.checkApproveRun(employer, r.root, r.total, u2, old), R_BAD_SIGNATURE);
        approve(p, r, "employer next key");
    }

    function test_rotation_veto_by_employer_wallet() public {
        uint64 until = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes memory sig = sign("employer main key", p.rotateDigest(keccak256(pkStranger), until));
        p.rotateKey(pkStranger, until, sig); // e.g. someone who stole the ML-DSA key
        vm.prank(thief);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_NOT_EMPLOYER));
        p.vetoRotation();
        vm.prank(employer);
        p.vetoRotation();
        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.expectRevert(abi.encodeWithSelector(PayntumPayroll.Rejected.selector, R_NO_ROTATION));
        p.executeRotation();
        assertEq(p.keyHash(), keccak256(pkMain));
    }

    function test_rotation_cancel_by_ml_dsa() public {
        uint64 until = uint64(vm.getBlockTimestamp() + 1 hours);
        p.rotateKey(pkNext, until, sign("employer main key", p.rotateDigest(keccak256(pkNext), until)));
        bytes memory c = sign("employer main key", p.cancelRotationDigest(keccak256(pkNext), until));
        p.cancelRotation(until, c);
        (, uint64 readyAt) = p.pendingRotation();
        assertEq(readyAt, 0);
    }

    function test_rotation_rejects_bad_inputs() public {
        uint64 until = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes memory unreg = pkOf("never registered");
        bytes memory sig = sign("employer main key", p.rotateDigest(keccak256(unreg), until));
        assertEq(p.checkRotateKey(keccak256(unreg), until, sig), R_KEY_NOT_REGISTERED);
        bytes memory same = sign("employer main key", p.rotateDigest(keccak256(pkMain), until));
        assertEq(p.checkRotateKey(keccak256(pkMain), until, same), R_SAME_KEY);
        bytes memory wrong = sign("stranger key", p.rotateDigest(keccak256(pkNext), until));
        assertEq(p.checkRotateKey(keccak256(pkNext), until, wrong), R_BAD_SIGNATURE);
    }

    // ------------------------------------------------------------ token behaviour
    function test_no_return_token_and_fee_token() public {
        NoReturnStable nr = new NoReturnStable();
        PayntumFactory f2 = new PayntumFactory(mldsa, address(nr));
        vm.prank(employer);
        PayntumPayroll q = PayntumPayroll(f2.createPayroll(address(nr), pkMain));
        nr.mint(employer, 100);
        vm.prank(employer);
        q.fund(100);
        assertEq(q.balance(), 100);

        FeeStable fs = new FeeStable();
        PayntumFactory f3 = new PayntumFactory(mldsa, address(fs));
        vm.prank(employer);
        PayntumPayroll fq = PayntumPayroll(f3.createPayroll(address(fs), pkMain));
        fs.mint(employer, 10_000);
        vm.prank(employer);
        fq.fund(10_000);
        assertEq(fq.totalFunded(), 9_900); // measured, not declared
    }

    // ------------------------------------------------------------ fuzz
    /// forge-config: default.fuzz.runs = 48
    function testFuzz_random_proof_never_claims(address who, uint256 amount, bytes32 s1, bytes32 s2) public {
        Rows memory r = rows3(p, 1);
        approve(p, r, "employer main key");
        bytes32[] memory proof = new bytes32[](2);
        proof[0] = s1;
        proof[1] = s2;
        assertTrue(p.checkClaim(1, who, amount, proof) != 0);
    }

    /// forge-config: default.fuzz.runs = 48
    function testFuzz_rows_claim_exactly(uint8 n, uint256 seed) public {
        n = uint8(bound(n, 1, 24));
        address[] memory who = new address[](n);
        uint256[] memory amt = new uint256[](n);
        bytes32[] memory leaves = new bytes32[](n);
        uint256 total;
        for (uint256 i; i < n; ++i) {
            who[i] = address(uint160(uint256(keccak256(abi.encode(seed, i))) | 1));
            amt[i] = bound(uint256(keccak256(abi.encode(seed, i, "a"))), 1, 200e6);
            leaves[i] = leafOf(1, who[i], address(usd), amt[i]);
            total += amt[i];
        }
        vm.assume(total <= 6_000e6);
        bytes32 root = rootOf(leaves);
        // Signing every fuzz case through ffi is slow, so the approval itself is checked in the unit tests;
        // here the stored run is written through the real approveRun once per case.
        uint64 until = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes memory sig = sign("employer main key", p.approveDigest(root, total, until));
        vm.prank(employer);
        p.approveRun(root, total, until, sig);
        for (uint256 i; i < n; ++i) {
            if (who[i].code.length != 0) continue;
            vm.prank(who[i]);
            p.claim(1, amt[i], proofOf(leaves, i));
        }
        assertEq(p.locked() + p.totalClaimed(), total);
        assertEq(usd.balanceOf(address(p)), 6_000e6 - p.totalClaimed());
    }
}
