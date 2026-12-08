/* Reason bits of PayntumPayroll's check views, in plain words. Same values as the R_* constants in the contract
 * (checked against the ABI in reasons.test.ts). */

export const REASONS: { bit: number; key: string; text: string }[] = [
  { bit: 0, key: "R_NOT_EMPLOYER", text: "Only the employer wallet of this payroll can send this" },
  { bit: 1, key: "R_BAD_SIGNATURE", text: "The ML-DSA-65 signature does not verify against the payroll's current key" },
  { bit: 2, key: "R_EXPIRED", text: "The signature's validity window has passed" },
  { bit: 3, key: "R_ZERO_ROOT", text: "The Merkle root is empty" },
  { bit: 4, key: "R_ZERO_AMOUNT", text: "The amount is zero" },
  { bit: 5, key: "R_OVER_UNLOCKED", text: "More than the unlocked balance (money not owed to approved runs)" },
  { bit: 6, key: "R_KEY_NOT_REGISTERED", text: "The ML-DSA key is not precomputed in the key factory yet" },
  { bit: 7, key: "R_UNKNOWN_RUN", text: "No run with this number" },
  { bit: 8, key: "R_RUN_CANCELLED", text: "This run was cancelled" },
  { bit: 9, key: "R_ALREADY_CLAIMED", text: "This row was already claimed" },
  { bit: 10, key: "R_BAD_PROOF", text: "Address, amount and proof do not lead to this run's root" },
  { bit: 11, key: "R_NO_EMERGENCY", text: "No emergency withdrawal is pending" },
  { bit: 12, key: "R_EMERGENCY_ACTIVE", text: "An emergency withdrawal is already counting down" },
  { bit: 13, key: "R_TOO_EARLY", text: "The countdown has not finished" },
  { bit: 14, key: "R_NO_ROTATION", text: "No key rotation is pending" },
  { bit: 15, key: "R_ROTATION_ACTIVE", text: "A key rotation is already pending" },
  { bit: 16, key: "R_SAME_KEY", text: "The new key is the current key" },
];

export function reasonsOf(bits: bigint): { key: string; text: string }[] {
  return REASONS.filter((r) => (bits >> BigInt(r.bit)) & 1n).map(({ key, text }) => ({ key, text }));
}

export function reasonText(bits: bigint): string {
  const list = reasonsOf(bits);
  return list.length ? list.map((r) => r.text).join("; ") : "no reason";
}
