// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ML_DSA_65} from "mldsa-solidity/IMLDSAVerifier.sol";
import {MLDSAKeyFactory} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {PayntumPayroll} from "./PayntumPayroll.sol";

/// @title PayntumFactory - creates one PayntumPayroll per employer and token
/// @notice No owner, no fee, no upgrade. The two payable assets are fixed at deployment: native ETH
///         (address(0)) and one stablecoin (USDG on Robinhood Chain). The employer's ML-DSA-65 public key
///         must already be precomputed in the ML-DSA key factory (registerA + registerT), so every pay run
///         takes the fast verification path. The full public key is published in an event so anyone can
///         re-check signatures in a browser.
contract PayntumFactory {
    MLDSAKeyFactory public immutable mldsa;
    address public immutable stablecoin;

    address[] internal _payrolls;
    mapping(address => address[]) internal _byEmployer;
    mapping(address => bool) public isPayroll;

    event PayrollCreated(
        address indexed employer, address indexed payroll, address indexed token, bytes32 keyHash, bytes publicKey
    );

    error TokenNotSupported();
    error KeyNotRegistered();

    constructor(MLDSAKeyFactory mldsa_, address stablecoin_) {
        mldsa = mldsa_;
        stablecoin = stablecoin_;
    }

    function createPayroll(address token, bytes calldata publicKey) external returns (address payroll) {
        if (token != address(0) && token != stablecoin) revert TokenNotSupported();
        bytes32 keyHash = keccak256(publicKey);
        if (!mldsa.isRegistered(ML_DSA_65, keyHash)) revert KeyNotRegistered();
        payroll = address(new PayntumPayroll(msg.sender, token, mldsa, keyHash));
        _payrolls.push(payroll);
        _byEmployer[msg.sender].push(payroll);
        isPayroll[payroll] = true;
        emit PayrollCreated(msg.sender, payroll, token, keyHash, publicKey);
    }

    function payrollCount() external view returns (uint256) {
        return _payrolls.length;
    }

    function payrollAt(uint256 i) external view returns (address) {
        return _payrolls[i];
    }

    function payrollsOf(address employer) external view returns (address[] memory) {
        return _byEmployer[employer];
    }

    /// @notice Newest first, at most `limit` entries starting `offset` from the newest.
    function latest(uint256 offset, uint256 limit) external view returns (address[] memory out) {
        uint256 n = _payrolls.length;
        if (offset >= n) return out;
        uint256 count = n - offset < limit ? n - offset : limit;
        out = new address[](count);
        for (uint256 i; i < count; ++i) {
            out[i] = _payrolls[n - 1 - offset - i];
        }
    }
}
