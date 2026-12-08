// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ML_DSA_65} from "mldsa-solidity/IMLDSAVerifier.sol";
import {MLDSAKeyFactory} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {PayntumFactory} from "../src/PayntumFactory.sol";
import {PayntumPayroll} from "../src/PayntumPayroll.sol";
import {PayntumMerkle} from "../src/PayntumMerkle.sol";

contract TestStable {
    string public name = "Test Dollar";
    string public symbol = "TUSD";
    uint8 public decimals = 6;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;
    }

    function approve(address s, uint256 a) external returns (bool) {
        allowance[msg.sender][s] = a;
        return true;
    }

    function transfer(address to, uint256 a) external returns (bool) {
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
        return true;
    }

    function transferFrom(address f, address to, uint256 a) external returns (bool) {
        allowance[f][msg.sender] -= a;
        balanceOf[f] -= a;
        balanceOf[to] += a;
        return true;
    }
}

/// Shared helpers: ML-DSA-65 keys and signatures come from the noble library through vm.ffi
/// (scripts/mldsa-sign.mjs, public test seeds), Merkle trees are built here the same way the browser does.
abstract contract PayntumBase is Test {
    MLDSAKeyFactory mldsa;
    PayntumFactory factory;
    TestStable usd;

    address employer = makeAddr("employer");
    address thief = makeAddr("thief");
    address relayer = makeAddr("relayer");

    bytes pkMain;
    bytes pkNext;
    bytes pkStranger;

    function _ffi(string memory mode, string memory label, bytes32 digest) internal returns (bytes memory) {
        string[] memory cmd = new string[](digest == bytes32(0) ? 4 : 5);
        cmd[0] = "node";
        cmd[1] = "../scripts/mldsa-sign.mjs";
        cmd[2] = mode;
        cmd[3] = label;
        if (digest != bytes32(0)) cmd[4] = vm.toString(digest);
        return vm.ffi(cmd);
    }

    function pkOf(string memory label) internal returns (bytes memory) {
        return _ffi("pk", label, bytes32(0));
    }

    function sign(string memory label, bytes32 digest) internal returns (bytes memory) {
        return _ffi("sig", label, digest);
    }

    function _setUpBase() internal {
        mldsa = new MLDSAKeyFactory();
        usd = new TestStable();
        factory = new PayntumFactory(mldsa, address(usd));
        pkMain = pkOf("employer main key");
        pkNext = pkOf("employer next key");
        pkStranger = pkOf("stranger key");
        mldsa.registerA(ML_DSA_65, pkMain);
        mldsa.registerT(ML_DSA_65, pkMain);
        mldsa.registerA(ML_DSA_65, pkNext);
        mldsa.registerT(ML_DSA_65, pkNext);
        mldsa.registerA(ML_DSA_65, pkStranger);
        mldsa.registerT(ML_DSA_65, pkStranger);
    }

    // ------------------------------------------------------------ merkle (same construction as the site)
    function leafOf(uint256 runId, address r, address token, uint256 amount) internal pure returns (bytes32) {
        return PayntumMerkle.leaf(runId, r, token, amount);
    }

    function _layerUp(bytes32[] memory layer) private pure returns (bytes32[] memory up) {
        up = new bytes32[]((layer.length + 1) / 2);
        for (uint256 i; i < up.length; ++i) {
            uint256 a = 2 * i;
            up[i] = a + 1 < layer.length ? PayntumMerkle.hashPair(layer[a], layer[a + 1]) : layer[a];
        }
    }

    function rootOf(bytes32[] memory leaves) internal pure returns (bytes32) {
        bytes32[] memory layer = leaves;
        while (layer.length > 1) layer = _layerUp(layer);
        return layer[0];
    }

    function proofOf(bytes32[] memory leaves, uint256 index) internal pure returns (bytes32[] memory proof) {
        bytes32[] memory tmp = new bytes32[](64);
        uint256 n;
        bytes32[] memory layer = leaves;
        uint256 idx = index;
        while (layer.length > 1) {
            uint256 sib = idx ^ 1;
            if (sib < layer.length) tmp[n++] = layer[sib];
            layer = _layerUp(layer);
            idx /= 2;
        }
        proof = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            proof[i] = tmp[i];
        }
    }

    function newPayroll(address token, bytes memory pk) internal returns (PayntumPayroll p) {
        vm.prank(employer);
        p = PayntumPayroll(factory.createPayroll(token, pk));
    }

    function fundUsd(PayntumPayroll p, uint256 amount) internal {
        usd.mint(employer, amount);
        vm.startPrank(employer);
        usd.approve(address(p), amount);
        p.fund(amount);
        vm.stopPrank();
    }

    struct Rows {
        address[] who;
        uint256[] amount;
        bytes32[] leaves;
        bytes32 root;
        uint256 total;
    }

    function rows3(PayntumPayroll p, uint256 runId) internal returns (Rows memory r) {
        r.who = new address[](3);
        r.amount = new uint256[](3);
        r.who[0] = makeAddr("alice");
        r.who[1] = makeAddr("bob");
        r.who[2] = makeAddr("carol");
        r.amount[0] = 500e6;
        r.amount[1] = 700e6;
        r.amount[2] = 300e6;
        r.leaves = new bytes32[](3);
        for (uint256 i; i < 3; ++i) {
            r.leaves[i] = leafOf(runId, r.who[i], p.token(), r.amount[i]);
            r.total += r.amount[i];
        }
        r.root = rootOf(r.leaves);
    }

    function approve(PayntumPayroll p, Rows memory r, string memory keyLabel) internal returns (uint256) {
        uint64 until = uint64(vm.getBlockTimestamp() + 1 days);
        bytes memory sig = sign(keyLabel, p.approveDigest(r.root, r.total, until));
        vm.prank(employer);
        return p.approveRun(r.root, r.total, until, sig);
    }
}
