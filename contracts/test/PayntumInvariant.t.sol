// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MLDSAKeyFactory} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {ParamSet} from "mldsa-solidity/IMLDSAVerifier.sol";
import {PayntumPayroll} from "../src/PayntumPayroll.sol";
import {PayntumMerkle} from "../src/PayntumMerkle.sol";
import {TestStable} from "./PayntumBase.sol";

/// Stand-in for the ML-DSA factory used ONLY by this invariant suite, so thousands of random calls do
/// not each need a real lattice signature: a "signature" is keccak256(keyHash, digest). The real verifier
/// is exercised in PayntumPayroll.t.sol, CrossImpl.t.sol and the fork test.
contract MockKeys {
    function isRegistered(ParamSet, bytes32) external pure returns (bool) {
        return true;
    }

    function verify(ParamSet, bytes32 keyHash, bytes calldata message, bytes calldata signature)
        external
        pure
        returns (bool)
    {
        return keccak256(signature) == keccak256(abi.encodePacked(keccak256(abi.encode(keyHash, message))));
    }
}

contract Handler is Test {
    PayntumPayroll public p;
    TestStable public usd;
    address public employer;
    address[4] public people;
    uint256 public paidToPeople;
    uint256 public paidToEmployer;

    struct RunRows {
        uint256 runId;
        bytes32[2] leaves;
        uint256[2] amounts;
        address[2] who;
    }

    RunRows[] internal live;

    constructor(PayntumPayroll p_, TestStable usd_, address employer_) {
        p = p_;
        usd = usd_;
        employer = employer_;
        for (uint256 i; i < 4; ++i) {
            people[i] = address(uint160(0xA000 + i));
        }
    }

    function _sig(bytes32 digest) internal view returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encode(p.keyHash(), abi.encodePacked(digest))));
    }

    function fund(uint256 amount) external {
        amount = bound(amount, 1, 1_000_000e6);
        usd.mint(address(this), amount);
        usd.approve(address(p), amount);
        p.fund(amount);
    }

    function approveRun(uint256 a, uint256 b, uint8 i, uint8 j) external {
        a = bound(a, 1, 50_000e6);
        b = bound(b, 1, 50_000e6);
        address wa = people[i % 4];
        address wb = people[j % 4];
        if (wa == wb) wb = people[(j + 1) % 4];
        uint256 runId = p.runCount() + 1;
        bytes32 la = PayntumMerkle.leaf(runId, wa, address(usd), a);
        bytes32 lb = PayntumMerkle.leaf(runId, wb, address(usd), b);
        bytes32 root = PayntumMerkle.hashPair(la, lb);
        uint64 until = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes memory sig = _sig(p.approveDigest(root, a + b, until));
        if (p.checkApproveRun(employer, root, a + b, until, sig) != 0) return;
        vm.prank(employer);
        p.approveRun(root, a + b, until, sig);
        live.push(RunRows(runId, [la, lb], [a, b], [wa, wb]));
    }

    function claim(uint256 k, bool second) external {
        if (live.length == 0) return;
        RunRows memory r = live[k % live.length];
        uint256 x = second ? 1 : 0;
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = r.leaves[1 - x];
        if (p.checkClaim(r.runId, r.who[x], r.amounts[x], proof) != 0) return;
        vm.prank(r.who[x]);
        p.claim(r.runId, r.amounts[x], proof);
        paidToPeople += r.amounts[x];
    }

    function cancel(uint256 k) external {
        if (live.length == 0) return;
        RunRows memory r = live[k % live.length];
        uint64 until = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes memory sig = _sig(p.cancelRunDigest(r.runId, until));
        if (p.checkCancelRun(r.runId, until, sig) != 0) return;
        p.cancelRun(r.runId, until, sig);
    }

    function withdraw(uint256 amount) external {
        uint256 free = p.unlocked();
        if (free == 0) return;
        amount = bound(amount, 1, free);
        uint64 until = uint64(vm.getBlockTimestamp() + 1 hours);
        p.withdraw(amount, until, _sig(p.withdrawDigest(amount, until)));
        paidToEmployer += amount;
    }

    function startEmergency() external {
        if (p.checkStartEmergency(employer) != 0) return;
        vm.prank(employer);
        p.startEmergencyWithdraw();
    }

    function cancelEmergency() external {
        uint64 until = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes memory sig = _sig(p.cancelEmergencyDigest(p.emergencyCount(), until));
        if (p.checkCancelEmergency(until, sig) != 0) return;
        p.cancelEmergencyWithdraw(until, sig);
    }

    function executeEmergency() external {
        if (p.checkExecuteEmergency() != 0) return;
        uint256 before = usd.balanceOf(employer);
        p.executeEmergencyWithdraw();
        paidToEmployer += usd.balanceOf(employer) - before;
    }

    function warp(uint256 secs) external {
        vm.warp(vm.getBlockTimestamp() + bound(secs, 1, 20 days));
    }

    function runIds() external view returns (uint256) {
        return live.length;
    }
}

contract PayntumInvariantTest is Test {
    Handler h;
    PayntumPayroll p;
    TestStable usd;
    address employer = address(0xE11);

    function setUp() public {
        usd = new TestStable();
        MockKeys keys = new MockKeys();
        p = new PayntumPayroll(employer, address(usd), MLDSAKeyFactory(address(keys)), keccak256("key"));
        h = new Handler(p, usd, employer);
        targetContract(address(h));
    }

    /// The contract always holds at least what approved runs still owe.
    function invariant_balance_covers_locked() public view {
        assertGe(usd.balanceOf(address(p)), p.locked());
    }

    /// locked equals the sum over live runs of (total - claimed).
    function invariant_locked_matches_runs() public view {
        uint256 sum;
        for (uint256 id = 1; id <= p.runCount(); ++id) {
            PayntumPayroll.Run memory r = p.runs(id);
            assertLe(r.claimed, r.total);
            if (!r.cancelled) sum += r.total - r.claimed;
        }
        assertEq(sum, p.locked());
    }

    /// Every unit that left went to a listed recipient or to the employer, nowhere else.
    function invariant_conservation() public view {
        assertEq(p.totalFunded(), usd.balanceOf(address(p)) + p.totalClaimed() + p.totalWithdrawn());
        assertEq(p.totalClaimed(), h.paidToPeople());
        assertEq(p.totalWithdrawn(), h.paidToEmployer());
        assertEq(usd.balanceOf(employer), h.paidToEmployer());
    }
}
