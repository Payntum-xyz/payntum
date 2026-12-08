import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { keccak256, toBytes, type Hex } from "viem";
import { buildTree, proofOf, rootFromProof } from "./merkle";
import { approveRunDigest, cancelEmergencyDigest, cancelRotationDigest, cancelRunDigest, rotateDigest, withdrawDigest } from "./digest";

// Values written by the contract itself (contracts/test/PayntumParity.t.sol). Regenerate with
// `cd contracts && forge test --match-contract Parity`.
const fx = JSON.parse(readFileSync(new URL("../../../contracts/test/fixtures/parity.json", import.meta.url), "utf8")) as Record<string, Hex>;

const scope = { chainId: 4663n, payroll: fx.payroll, nonce: 5n };
const until = 1_800_000_000n;

test("Merkle root, leaf and proof match the contract", () => {
  const rows = Array.from({ length: 5 }, (_, i) => ({
    recipient: `0x${(0xa11ce0 + i).toString(16).padStart(40, "0")}` as Hex,
    amount: BigInt((i + 1) * 1_250_000),
  }));
  const t = buildTree(3n, fx.token, rows);
  assert.equal(t.leaves[0], fx.leaf0);
  assert.equal(t.root, fx.root);
  const p = proofOf(t.leaves, 3);
  assert.equal(p[0], fx.proof3_0);
  assert.equal(rootFromProof(t.leaves[3], p), fx.root);
  assert.equal(t.total, 18_750_000n);
});

test("every signed digest matches the contract", () => {
  assert.equal(approveRunDigest(scope, 3n, fx.root, 18_750_000n, until), fx.approveDigest);
  assert.equal(cancelRunDigest(scope, 2n, until), fx.cancelRunDigest);
  assert.equal(withdrawDigest(scope, fx.employer, 999n, until), fx.withdrawDigest);
  const next = keccak256(toBytes("next"));
  assert.equal(rotateDigest(scope, next, until), fx.rotateDigest);
  assert.equal(cancelRotationDigest(scope, next, until), fx.cancelRotationDigest);
  assert.equal(cancelEmergencyDigest(scope, 4n, until), fx.cancelEmergencyDigest);
});

test("a digest changes with every bound field", () => {
  const base = approveRunDigest(scope, 3n, fx.root, 18_750_000n, until);
  assert.notEqual(approveRunDigest({ ...scope, nonce: 6n }, 3n, fx.root, 18_750_000n, until), base);
  assert.notEqual(approveRunDigest({ ...scope, chainId: 1n }, 3n, fx.root, 18_750_000n, until), base);
  assert.notEqual(approveRunDigest(scope, 3n, fx.root, 18_750_001n, until), base);
  assert.notEqual(approveRunDigest(scope, 3n, fx.root, 18_750_000n, until + 1n), base);
});
