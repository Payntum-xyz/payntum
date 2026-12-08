import { encodeAbiParameters, keccak256, toBytes, type Hex } from "viem";

/*
 * The digests the ML-DSA-65 key signs, byte for byte as PayntumPayroll.sol builds them (approveDigest, cancelRunDigest,
 * withdrawDigest, rotateDigest, cancelRotationDigest, cancelEmergencyDigest). Every digest binds the chain id, the payroll
 * address and the payroll's current nonce, so a signature works once, on one payroll, on one chain. The contract also
 * exposes each digest as a view; the site compares both before asking for a signature.
 */

export const TAGS = {
  approveRun: keccak256(toBytes("PAYNTUM_APPROVE_RUN_V1")),
  cancelRun: keccak256(toBytes("PAYNTUM_CANCEL_RUN_V1")),
  withdraw: keccak256(toBytes("PAYNTUM_WITHDRAW_V1")),
  rotateKey: keccak256(toBytes("PAYNTUM_ROTATE_KEY_V1")),
  cancelRotation: keccak256(toBytes("PAYNTUM_CANCEL_ROTATION_V1")),
  cancelEmergency: keccak256(toBytes("PAYNTUM_CANCEL_EMERGENCY_V1")),
} as const;

export type Scope = { chainId: bigint; payroll: Hex; nonce: bigint };

const head = [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "uint256" }] as const;

export function approveRunDigest(s: Scope, runId: bigint, root: Hex, total: bigint, validUntil: bigint): Hex {
  return keccak256(
    encodeAbiParameters(
      [...head, { type: "uint256" }, { type: "bytes32" }, { type: "uint256" }, { type: "uint64" }],
      [TAGS.approveRun, s.chainId, s.payroll, s.nonce, runId, root, total, validUntil],
    ),
  );
}

export function cancelRunDigest(s: Scope, runId: bigint, validUntil: bigint): Hex {
  return keccak256(encodeAbiParameters([...head, { type: "uint256" }, { type: "uint64" }], [TAGS.cancelRun, s.chainId, s.payroll, s.nonce, runId, validUntil]));
}

export function withdrawDigest(s: Scope, employer: Hex, amount: bigint, validUntil: bigint): Hex {
  return keccak256(
    encodeAbiParameters([...head, { type: "address" }, { type: "uint256" }, { type: "uint64" }], [TAGS.withdraw, s.chainId, s.payroll, s.nonce, employer, amount, validUntil]),
  );
}

export function rotateDigest(s: Scope, newKeyHash: Hex, validUntil: bigint): Hex {
  return keccak256(encodeAbiParameters([...head, { type: "bytes32" }, { type: "uint64" }], [TAGS.rotateKey, s.chainId, s.payroll, s.nonce, newKeyHash, validUntil]));
}

export function cancelRotationDigest(s: Scope, newKeyHash: Hex, validUntil: bigint): Hex {
  return keccak256(encodeAbiParameters([...head, { type: "bytes32" }, { type: "uint64" }], [TAGS.cancelRotation, s.chainId, s.payroll, s.nonce, newKeyHash, validUntil]));
}

export function cancelEmergencyDigest(s: Scope, emergencyId: bigint, validUntil: bigint): Hex {
  return keccak256(encodeAbiParameters([...head, { type: "uint64" }, { type: "uint64" }], [TAGS.cancelEmergency, s.chainId, s.payroll, s.nonce, emergencyId, validUntil]));
}
