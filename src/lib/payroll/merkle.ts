import { encodeAbiParameters, keccak256, concat, type Hex } from "viem";

/*
 * The pay-run tree, built exactly like contracts/src/PayntumMerkle.sol and contracts/test/PayntumBase.sol:
 *   leaf  = keccak256(abi.encode(uint256 runId, address recipient, address token, uint256 amount))   (128-byte preimage)
 *   node  = keccak256(lo ‖ hi) of the sorted pair                                                    (64-byte preimage)
 *   rows keep the order they were entered; an odd node at the end of a layer moves up unchanged.
 * A proof is the list of sibling hashes from the leaf to the root.
 */

export type Row = { recipient: Hex; amount: bigint };

export function leafOf(runId: bigint, recipient: Hex, token: Hex, amount: bigint): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: "uint256" }, { type: "address" }, { type: "address" }, { type: "uint256" }],
      [runId, recipient, token, amount],
    ),
  );
}

export function hashPair(a: Hex, b: Hex): Hex {
  const [lo, hi] = BigInt(a) < BigInt(b) ? [a, b] : [b, a];
  return keccak256(concat([lo, hi]));
}

function up(layer: Hex[]): Hex[] {
  const out: Hex[] = [];
  for (let i = 0; i < layer.length; i += 2) out.push(i + 1 < layer.length ? hashPair(layer[i], layer[i + 1]) : layer[i]);
  return out;
}

export function rootOf(leaves: Hex[]): Hex {
  if (leaves.length === 0) throw new Error("A pay run needs at least one row.");
  let layer = leaves;
  while (layer.length > 1) layer = up(layer);
  return layer[0];
}

export function proofOf(leaves: Hex[], index: number): Hex[] {
  if (index < 0 || index >= leaves.length) throw new Error("Row index out of range.");
  const proof: Hex[] = [];
  let layer = leaves;
  let idx = index;
  while (layer.length > 1) {
    const sib = idx ^ 1;
    if (sib < layer.length) proof.push(layer[sib]);
    layer = up(layer);
    idx = Math.floor(idx / 2);
  }
  return proof;
}

export function rootFromProof(leaf: Hex, proof: Hex[]): Hex {
  return proof.reduce<Hex>((node, sib) => hashPair(node, sib), leaf);
}

export type Tree = { runId: bigint; token: Hex; root: Hex; total: bigint; leaves: Hex[]; rows: Row[] };

export function buildTree(runId: bigint, token: Hex, rows: Row[]): Tree {
  const leaves = rows.map((r) => leafOf(runId, r.recipient, token, r.amount));
  return { runId, token, root: rootOf(leaves), total: rows.reduce((s, r) => s + r.amount, 0n), leaves, rows };
}
