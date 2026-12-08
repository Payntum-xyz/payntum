// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ML_DSA_65} from "mldsa-solidity/IMLDSAVerifier.sol";
import {MLDSAKeyFactory} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {PayntumMerkle} from "./PayntumMerkle.sol";

/// @title PayntumPayroll - one employer, one token, pay runs approved by an ML-DSA-65 signature
/// @notice Roles and powers, all of them:
///   - employer (the wallet that created this payroll, fixed forever):
///       * sends approveRun - but the run only passes with a valid ML-DSA-65 signature of the current key;
///       * starts an emergency withdrawal: after a public 30-day countdown it returns only the UNLOCKED
///         balance (not owed to any approved run) to the employer address, never anywhere else;
///       * vetoes a pending ML-DSA key rotation during its 48-hour timelock.
///   - the ML-DSA-65 key (its signature, submitted by anyone):
///       * approves a run (together with the employer wallet), cancels an unclaimed run, withdraws unlocked
///         funds to the employer address, cancels an emergency withdrawal, starts and cancels a key rotation.
///   - a recipient: claims its own row of an approved run with a Merkle proof, once.
///   - anyone: funds the payroll, executes a matured rotation or a matured emergency withdrawal (the payout
///     still goes to the employer address only).
///   No owner, no admin, no upgrade, no pause, no fee. A wallet key alone cannot pay anyone.
/// @dev ML-DSA verification is done by the pinned MLDSAKeyFactory (skalenetwork/mldsa-solidity, MIT) on a
///      key that was precomputed there (registerA + registerT). Every signed digest binds the chain id,
///      this contract, a one-time nonce and an expiry.
contract PayntumPayroll {
    // ---------------------------------------------------------------- constants
    uint256 public constant EMERGENCY_DELAY = 30 days;
    uint256 public constant ROTATION_DELAY = 48 hours;

    bytes32 public constant TAG_APPROVE_RUN = keccak256("PAYNTUM_APPROVE_RUN_V1");
    bytes32 public constant TAG_CANCEL_RUN = keccak256("PAYNTUM_CANCEL_RUN_V1");
    bytes32 public constant TAG_WITHDRAW = keccak256("PAYNTUM_WITHDRAW_V1");
    bytes32 public constant TAG_ROTATE_KEY = keccak256("PAYNTUM_ROTATE_KEY_V1");
    bytes32 public constant TAG_CANCEL_ROTATION = keccak256("PAYNTUM_CANCEL_ROTATION_V1");
    bytes32 public constant TAG_CANCEL_EMERGENCY = keccak256("PAYNTUM_CANCEL_EMERGENCY_V1");

    // Reason bits returned by the check views (mirrored in src/lib/payroll/reasons.ts).
    uint256 public constant R_NOT_EMPLOYER = 1 << 0;
    uint256 public constant R_BAD_SIGNATURE = 1 << 1;
    uint256 public constant R_EXPIRED = 1 << 2;
    uint256 public constant R_ZERO_ROOT = 1 << 3;
    uint256 public constant R_ZERO_AMOUNT = 1 << 4;
    uint256 public constant R_OVER_UNLOCKED = 1 << 5;
    uint256 public constant R_KEY_NOT_REGISTERED = 1 << 6;
    uint256 public constant R_UNKNOWN_RUN = 1 << 7;
    uint256 public constant R_RUN_CANCELLED = 1 << 8;
    uint256 public constant R_ALREADY_CLAIMED = 1 << 9;
    uint256 public constant R_BAD_PROOF = 1 << 10;
    uint256 public constant R_NO_EMERGENCY = 1 << 11;
    uint256 public constant R_EMERGENCY_ACTIVE = 1 << 12;
    uint256 public constant R_TOO_EARLY = 1 << 13;
    uint256 public constant R_NO_ROTATION = 1 << 14;
    uint256 public constant R_ROTATION_ACTIVE = 1 << 15;
    uint256 public constant R_SAME_KEY = 1 << 16;

    // ---------------------------------------------------------------- immutables
    address public immutable employer;
    /// @notice address(0) = native ETH, otherwise the ERC-20 this payroll pays in.
    address public immutable token;
    MLDSAKeyFactory public immutable mldsa;
    address public immutable factory;

    // ---------------------------------------------------------------- state
    struct Run {
        bytes32 root;
        uint256 total;
        uint256 claimed;
        uint64 validUntil;
        uint64 approvedAt;
        bool cancelled;
    }

    struct Rotation {
        bytes32 newKeyHash;
        uint64 readyAt;
    }

    /// @notice keccak256 of the current ML-DSA-65 public key.
    bytes32 public keyHash;
    /// @notice Every ML-DSA-signed action consumes this nonce (it is inside the digest).
    uint256 public nonce;
    /// @notice Runs are numbered from 1.
    uint256 public runCount;
    /// @notice Sum over live runs of (total - claimed): what the contract owes recipients.
    uint256 public locked;
    /// @notice Sum of everything ever received through fund() (measured, not declared).
    uint256 public totalFunded;
    uint256 public totalClaimed;
    uint256 public totalWithdrawn;

    mapping(uint256 => Run) internal _runs;
    mapping(uint256 => mapping(address => bool)) public claimed;

    Rotation public pendingRotation;
    /// @notice 0 when no emergency withdrawal is pending, else the time it may execute.
    uint64 public emergencyReadyAt;
    /// @notice Counts emergency withdrawals ever started (the cancel signature names one of them).
    uint64 public emergencyCount;

    uint256 private _entered = 1;

    // ---------------------------------------------------------------- events
    event Funded(address indexed from, uint256 amount);
    event RunApproved(
        uint256 indexed runId, bytes32 root, uint256 total, uint64 validUntil, uint256 nonce, bytes signature
    );
    event Claimed(uint256 indexed runId, address indexed recipient, uint256 amount);
    event RunCancelled(uint256 indexed runId, uint256 released, uint256 nonce);
    event Withdrawn(address indexed to, uint256 amount, uint256 nonce);
    event RotationStarted(bytes32 indexed newKeyHash, uint64 readyAt, uint256 nonce, bytes newPublicKey);
    event RotationCancelled(bytes32 indexed newKeyHash, address indexed by);
    event KeyRotated(bytes32 indexed oldKeyHash, bytes32 indexed newKeyHash);
    event EmergencyStarted(uint64 indexed emergencyId, uint64 readyAt, uint256 unlockedNow);
    event EmergencyCancelled(uint64 indexed emergencyId, uint256 nonce);
    event EmergencyExecuted(uint64 indexed emergencyId, address indexed to, uint256 amount);

    // ---------------------------------------------------------------- errors
    error Rejected(uint256 reasons);
    error Reentrancy();
    error TransferFailed();
    error WrongValue();

    modifier nonReentrant() {
        if (_entered != 1) revert Reentrancy();
        _entered = 2;
        _;
        _entered = 1;
    }

    constructor(address employer_, address token_, MLDSAKeyFactory mldsa_, bytes32 keyHash_) {
        employer = employer_;
        token = token_;
        mldsa = mldsa_;
        keyHash = keyHash_;
        factory = msg.sender;
    }

    // ================================================================ views
    function runs(uint256 runId) external view returns (Run memory) {
        return _runs[runId];
    }

    function balance() public view returns (uint256) {
        return token == address(0) ? address(this).balance : _balanceOf(token, address(this));
    }

    /// @notice Balance not owed to any approved run: the only money a run approval, a signed
    ///         withdrawal or an emergency withdrawal can touch.
    function unlocked() public view returns (uint256) {
        uint256 b = balance();
        return b > locked ? b - locked : 0;
    }

    function approveDigest(bytes32 root, uint256 total, uint64 validUntil) public view returns (bytes32) {
        return keccak256(
            abi.encode(TAG_APPROVE_RUN, block.chainid, address(this), nonce, runCount + 1, root, total, validUntil)
        );
    }

    function cancelRunDigest(uint256 runId, uint64 validUntil) public view returns (bytes32) {
        return keccak256(abi.encode(TAG_CANCEL_RUN, block.chainid, address(this), nonce, runId, validUntil));
    }

    function withdrawDigest(uint256 amount, uint64 validUntil) public view returns (bytes32) {
        return keccak256(abi.encode(TAG_WITHDRAW, block.chainid, address(this), nonce, employer, amount, validUntil));
    }

    function rotateDigest(bytes32 newKeyHash, uint64 validUntil) public view returns (bytes32) {
        return keccak256(abi.encode(TAG_ROTATE_KEY, block.chainid, address(this), nonce, newKeyHash, validUntil));
    }

    function cancelRotationDigest(bytes32 newKeyHash, uint64 validUntil) public view returns (bytes32) {
        return keccak256(
            abi.encode(TAG_CANCEL_ROTATION, block.chainid, address(this), nonce, newKeyHash, validUntil)
        );
    }

    function cancelEmergencyDigest(uint64 emergencyId, uint64 validUntil) public view returns (bytes32) {
        return keccak256(
            abi.encode(TAG_CANCEL_EMERGENCY, block.chainid, address(this), nonce, emergencyId, validUntil)
        );
    }

    function verifySignature(bytes32 digest, bytes calldata signature) public view returns (bool) {
        return mldsa.verify(ML_DSA_65, keyHash, abi.encodePacked(digest), signature);
    }

    /// @notice Every reason approveRun would refuse for, without sending anything.
    function checkApproveRun(address sender, bytes32 root, uint256 total, uint64 validUntil, bytes calldata signature)
        public
        view
        returns (uint256 r)
    {
        if (sender != employer) r |= R_NOT_EMPLOYER;
        if (root == bytes32(0)) r |= R_ZERO_ROOT;
        if (total == 0) r |= R_ZERO_AMOUNT;
        if (total > unlocked()) r |= R_OVER_UNLOCKED;
        if (validUntil < block.timestamp) r |= R_EXPIRED;
        if (!mldsa.isRegistered(ML_DSA_65, keyHash)) r |= R_KEY_NOT_REGISTERED;
        else if (!verifySignature(approveDigest(root, total, validUntil), signature)) r |= R_BAD_SIGNATURE;
    }

    function checkClaim(uint256 runId, address recipient, uint256 amount, bytes32[] calldata proof)
        public
        view
        returns (uint256 r)
    {
        Run storage run = _runs[runId];
        if (run.root == bytes32(0)) return R_UNKNOWN_RUN;
        if (run.cancelled) r |= R_RUN_CANCELLED;
        if (claimed[runId][recipient]) r |= R_ALREADY_CLAIMED;
        if (amount == 0) r |= R_ZERO_AMOUNT;
        if (PayntumMerkle.rootOf(PayntumMerkle.leaf(runId, recipient, token, amount), proof) != run.root) {
            r |= R_BAD_PROOF;
        }
        // Accounting makes this unreachable for a valid proof; kept as a belt-and-braces check.
        if (run.claimed + amount > run.total) r |= R_OVER_UNLOCKED;
    }

    function checkCancelRun(uint256 runId, uint64 validUntil, bytes calldata signature) public view returns (uint256 r) {
        Run storage run = _runs[runId];
        if (run.root == bytes32(0)) return R_UNKNOWN_RUN;
        if (run.cancelled) r |= R_RUN_CANCELLED;
        if (validUntil < block.timestamp) r |= R_EXPIRED;
        if (!verifySignature(cancelRunDigest(runId, validUntil), signature)) r |= R_BAD_SIGNATURE;
    }

    function checkWithdraw(uint256 amount, uint64 validUntil, bytes calldata signature) public view returns (uint256 r) {
        if (amount == 0) r |= R_ZERO_AMOUNT;
        if (amount > unlocked()) r |= R_OVER_UNLOCKED;
        if (validUntil < block.timestamp) r |= R_EXPIRED;
        if (!verifySignature(withdrawDigest(amount, validUntil), signature)) r |= R_BAD_SIGNATURE;
    }

    function checkStartEmergency(address sender) public view returns (uint256 r) {
        if (sender != employer) r |= R_NOT_EMPLOYER;
        if (emergencyReadyAt != 0) r |= R_EMERGENCY_ACTIVE;
    }

    function checkCancelEmergency(uint64 validUntil, bytes calldata signature) public view returns (uint256 r) {
        if (emergencyReadyAt == 0) return R_NO_EMERGENCY;
        if (validUntil < block.timestamp) r |= R_EXPIRED;
        if (!verifySignature(cancelEmergencyDigest(emergencyCount, validUntil), signature)) r |= R_BAD_SIGNATURE;
    }

    function checkExecuteEmergency() public view returns (uint256 r) {
        if (emergencyReadyAt == 0) return R_NO_EMERGENCY;
        if (block.timestamp < emergencyReadyAt) r |= R_TOO_EARLY;
    }

    function checkRotateKey(bytes32 newKeyHash, uint64 validUntil, bytes calldata signature)
        public
        view
        returns (uint256 r)
    {
        if (pendingRotation.readyAt != 0) r |= R_ROTATION_ACTIVE;
        if (newKeyHash == keyHash) r |= R_SAME_KEY;
        if (!mldsa.isRegistered(ML_DSA_65, newKeyHash)) r |= R_KEY_NOT_REGISTERED;
        if (validUntil < block.timestamp) r |= R_EXPIRED;
        if (!verifySignature(rotateDigest(newKeyHash, validUntil), signature)) r |= R_BAD_SIGNATURE;
    }

    // ================================================================ money in
    /// @notice Anyone may add money; only the measured amount received is counted.
    function fund(uint256 amount) external payable nonReentrant {
        uint256 received;
        if (token == address(0)) {
            if (msg.value != amount || amount == 0) revert WrongValue();
            received = amount;
        } else {
            if (msg.value != 0 || amount == 0) revert WrongValue();
            uint256 before = _balanceOf(token, address(this));
            _safeTransferFrom(token, msg.sender, address(this), amount);
            received = _balanceOf(token, address(this)) - before;
        }
        totalFunded += received;
        emit Funded(msg.sender, received);
    }

    // ================================================================ pay runs
    /// @notice Locks `total` for a new run whose rows hash to `root`. Needs BOTH the employer wallet as
    ///         sender and an ML-DSA-65 signature over approveDigest(root, total, validUntil).
    function approveRun(bytes32 root, uint256 total, uint64 validUntil, bytes calldata signature)
        external
        nonReentrant
        returns (uint256 runId)
    {
        uint256 r = checkApproveRun(msg.sender, root, total, validUntil, signature);
        if (r != 0) revert Rejected(r);
        uint256 usedNonce = nonce;
        nonce = usedNonce + 1;
        runId = ++runCount;
        _runs[runId] = Run({
            root: root,
            total: total,
            claimed: 0,
            validUntil: validUntil,
            approvedAt: uint64(block.timestamp),
            cancelled: false
        });
        locked += total;
        emit RunApproved(runId, root, total, validUntil, usedNonce, signature);
    }

    /// @notice The recipient (msg.sender) takes its whole row of run `runId`.
    function claim(uint256 runId, uint256 amount, bytes32[] calldata proof) external nonReentrant {
        uint256 r = checkClaim(runId, msg.sender, amount, proof);
        if (r != 0) revert Rejected(r);
        claimed[runId][msg.sender] = true;
        _runs[runId].claimed += amount;
        locked -= amount;
        totalClaimed += amount;
        emit Claimed(runId, msg.sender, amount);
        _pay(msg.sender, amount);
    }

    /// @notice Stops a run; only its unclaimed part goes back to the unlocked balance. Rows already
    ///         claimed stay paid. Authorised by the ML-DSA key alone (any sender may submit).
    function cancelRun(uint256 runId, uint64 validUntil, bytes calldata signature) external nonReentrant {
        uint256 r = checkCancelRun(runId, validUntil, signature);
        if (r != 0) revert Rejected(r);
        uint256 usedNonce = nonce;
        nonce = usedNonce + 1;
        Run storage run = _runs[runId];
        run.cancelled = true;
        uint256 released = run.total - run.claimed;
        locked -= released;
        emit RunCancelled(runId, released, usedNonce);
    }

    /// @notice Returns unlocked money to the employer address (never elsewhere) with an ML-DSA signature.
    function withdraw(uint256 amount, uint64 validUntil, bytes calldata signature) external nonReentrant {
        uint256 r = checkWithdraw(amount, validUntil, signature);
        if (r != 0) revert Rejected(r);
        uint256 usedNonce = nonce;
        nonce = usedNonce + 1;
        totalWithdrawn += amount;
        emit Withdrawn(employer, amount, usedNonce);
        _pay(employer, amount);
    }

    // ================================================================ emergency withdrawal
    /// @notice For a lost ML-DSA key. Started by the employer wallet; public 30-day countdown; any valid
    ///         ML-DSA signature cancels it; on execution it pays only the unlocked balance, only to employer.
    function startEmergencyWithdraw() external {
        uint256 r = checkStartEmergency(msg.sender);
        if (r != 0) revert Rejected(r);
        uint64 readyAt = uint64(block.timestamp + EMERGENCY_DELAY);
        emergencyReadyAt = readyAt;
        uint64 id = ++emergencyCount;
        emit EmergencyStarted(id, readyAt, unlocked());
    }

    function cancelEmergencyWithdraw(uint64 validUntil, bytes calldata signature) external {
        uint256 r = checkCancelEmergency(validUntil, signature);
        if (r != 0) revert Rejected(r);
        uint256 usedNonce = nonce;
        nonce = usedNonce + 1;
        emergencyReadyAt = 0;
        emit EmergencyCancelled(emergencyCount, usedNonce);
    }

    function executeEmergencyWithdraw() external nonReentrant {
        uint256 r = checkExecuteEmergency();
        if (r != 0) revert Rejected(r);
        emergencyReadyAt = 0;
        uint256 amount = unlocked();
        totalWithdrawn += amount;
        emit EmergencyExecuted(emergencyCount, employer, amount);
        if (amount != 0) _pay(employer, amount);
    }

    // ================================================================ key rotation
    /// @notice Signed by the CURRENT key. The new key must already be precomputed in the ML-DSA factory.
    function rotateKey(bytes calldata newPublicKey, uint64 validUntil, bytes calldata signature) external {
        bytes32 newKeyHash = keccak256(newPublicKey);
        uint256 r = checkRotateKey(newKeyHash, validUntil, signature);
        if (r != 0) revert Rejected(r);
        uint256 usedNonce = nonce;
        nonce = usedNonce + 1;
        uint64 readyAt = uint64(block.timestamp + ROTATION_DELAY);
        pendingRotation = Rotation({newKeyHash: newKeyHash, readyAt: readyAt});
        emit RotationStarted(newKeyHash, readyAt, usedNonce, newPublicKey);
    }

    /// @notice Veto by the employer wallet during the timelock (so a stolen ML-DSA key alone cannot take over).
    function vetoRotation() external {
        if (msg.sender != employer) revert Rejected(R_NOT_EMPLOYER);
        bytes32 h = pendingRotation.newKeyHash;
        if (pendingRotation.readyAt == 0) revert Rejected(R_NO_ROTATION);
        delete pendingRotation;
        emit RotationCancelled(h, msg.sender);
    }

    /// @notice The current key changes its mind (any sender may submit the signature).
    function cancelRotation(uint64 validUntil, bytes calldata signature) external {
        Rotation memory p = pendingRotation;
        uint256 r;
        if (p.readyAt == 0) r |= R_NO_ROTATION;
        if (validUntil < block.timestamp) r |= R_EXPIRED;
        if (!verifySignature(cancelRotationDigest(p.newKeyHash, validUntil), signature)) r |= R_BAD_SIGNATURE;
        if (r != 0) revert Rejected(r);
        nonce += 1;
        delete pendingRotation;
        emit RotationCancelled(p.newKeyHash, msg.sender);
    }

    function executeRotation() external {
        Rotation memory p = pendingRotation;
        if (p.readyAt == 0) revert Rejected(R_NO_ROTATION);
        if (block.timestamp < p.readyAt) revert Rejected(R_TOO_EARLY);
        bytes32 old = keyHash;
        keyHash = p.newKeyHash;
        delete pendingRotation;
        emit KeyRotated(old, p.newKeyHash);
    }

    // ================================================================ token plumbing
    function _pay(address to, uint256 amount) private {
        if (token == address(0)) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert TransferFailed();
        } else {
            _safeTransfer(token, to, amount);
        }
    }

    function _balanceOf(address t, address who) private view returns (uint256) {
        (bool ok, bytes memory data) = t.staticcall(abi.encodeWithSelector(0x70a08231, who));
        if (!ok || data.length < 32) revert TransferFailed();
        return abi.decode(data, (uint256));
    }

    function _safeTransfer(address t, address to, uint256 amount) private {
        (bool ok, bytes memory data) = t.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) revert TransferFailed();
        if (data.length == 0 && t.code.length == 0) revert TransferFailed();
    }

    function _safeTransferFrom(address t, address from, address to, uint256 amount) private {
        (bool ok, bytes memory data) = t.call(abi.encodeWithSelector(0x23b872dd, from, to, amount));
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) revert TransferFailed();
        if (data.length == 0 && t.code.length == 0) revert TransferFailed();
    }
}
