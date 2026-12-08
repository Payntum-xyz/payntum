import { getAddress, isAddress, isHex, keccak256, type Hex } from "viem";
import { buildTree, leafOf, proofOf, rootFromProof, type Row } from "./merkle";
import { approveRunDigest } from "./digest";

/*
 * The run file: everything needed to check a pay run without trusting PAYNTUM's server, and to claim from it.
 * The employer's browser writes it after approving a run; recipients get either the whole file or a claim link that
 * carries only their own row and proof (in the URL fragment, which browsers never send to a server).
 */

export type RunFile = {
  kind: "payntum-run";
  v: 1;
  chainId: number;
  payroll: Hex;
  token: Hex;
  decimals: number;
  symbol: string;
  runId: string;
  nonce: string;
  root: Hex;
  total: string;
  validUntil: string;
  publicKey?: Hex;
  signature?: Hex;
  rows: { recipient: Hex; amount: string }[];
};

export type ClaimTicket = {
  v: 1;
  chainId: number;
  payroll: Hex;
  token: Hex;
  decimals: number;
  symbol: string;
  runId: string;
  recipient: Hex;
  amount: string;
  proof: Hex[];
};

const hex32 = (v: unknown): v is Hex => typeof v === "string" && /^0x[0-9a-fA-F]{64}$/.test(v);
const uintStr = (v: unknown) => typeof v === "string" && /^\d{1,78}$/.test(v);

export function makeRunFile(input: Omit<RunFile, "kind" | "v" | "rows" | "total" | "root"> & { rows: Row[] }): RunFile {
  const tree = buildTree(BigInt(input.runId), input.token, input.rows);
  return {
    kind: "payntum-run",
    v: 1,
    chainId: input.chainId,
    payroll: input.payroll,
    token: input.token,
    decimals: input.decimals,
    symbol: input.symbol,
    runId: input.runId,
    nonce: input.nonce,
    root: tree.root,
    total: tree.total.toString(),
    validUntil: input.validUntil,
    publicKey: input.publicKey,
    signature: input.signature,
    rows: input.rows.map((r) => ({ recipient: r.recipient, amount: r.amount.toString() })),
  };
}

/** Parses and shape-checks a pasted run file. Never trusts it: verifyRunFile() recomputes everything. */
export function parseRunFile(text: string): { ok: true; file: RunFile } | { ok: false; error: string } {
  let j: Partial<RunFile>;
  try {
    j = JSON.parse(text) as Partial<RunFile>;
  } catch {
    return { ok: false, error: "This is not JSON. Paste the run file exactly as the employer exported it." };
  }
  if (j.kind !== "payntum-run" || j.v !== 1) return { ok: false, error: "Not a PAYNTUM run file (kind/v missing)." };
  if (!Number.isInteger(j.chainId) || !isAddress(j.payroll ?? "") || !isAddress(j.token ?? "")) return { ok: false, error: "chainId, payroll or token is missing or malformed." };
  if (!Number.isInteger(j.decimals) || (j.decimals as number) < 0 || (j.decimals as number) > 36) return { ok: false, error: "decimals is malformed." };
  if (!uintStr(j.runId) || !uintStr(j.nonce) || !uintStr(j.total) || !uintStr(j.validUntil) || !hex32(j.root)) return { ok: false, error: "runId, nonce, total, validUntil or root is malformed." };
  if (j.publicKey !== undefined && !(isHex(j.publicKey) && j.publicKey.length === 2 + 1952 * 2)) return { ok: false, error: "publicKey must be an ML-DSA-65 public key (1,952 bytes)." };
  if (j.signature !== undefined && !(isHex(j.signature) && j.signature.length === 2 + 3309 * 2)) return { ok: false, error: "signature must be an ML-DSA-65 signature (3,309 bytes)." };
  if (!Array.isArray(j.rows) || j.rows.length === 0 || j.rows.length > 500) return { ok: false, error: "rows must list 1 to 500 recipients." };
  for (const r of j.rows) if (!r || !isAddress(r.recipient ?? "") || !uintStr(r.amount)) return { ok: false, error: "A row is malformed (recipient/amount)." };
  return { ok: true, file: { ...(j as RunFile), payroll: getAddress(j.payroll!) as Hex, token: getAddress(j.token!) as Hex } };
}

export type Check = { id: string; label: string; ok: boolean | null; detail: string };

/**
 * Recomputes a run file in the browser. `verifySig` is ML-DSA-65 verify (noble), passed in so this file stays pure.
 * `onChain`, when the run was read from the contract, adds the checks against what the chain recorded.
 */
/**
 * Recomputes a run file in the browser. `verifySig` is ML-DSA-65 verify (noble), passed in so this file stays pure.
 * `onChain`, when the run was read from the contract, adds the checks against what the chain recorded.
 *
 * A signature only counts when its public key is BOUND to the payroll: keccak256(publicKey) must equal the key hash the
 * contract held when it approved the run (read from the chain). Anyone can make a key and sign a fake run, so a valid
 * signature under a key taken from the pasted file alone is "unbound / cannot confirm signer", never verified.
 * `verified` is true only when every check passes and the key is bound; null when the signer cannot be confirmed.
 */
export function verifyRunFile(
  f: RunFile,
  verifySig: (sig: Uint8Array, msg: Uint8Array, pk: Uint8Array) => boolean,
  onChain?: { root: Hex; total: bigint; validUntil: bigint; keyHash: Hex | null; signature: Hex | null; nonce: bigint | null },
): { checks: Check[]; digest: Hex; verified: boolean | null } {
  const rows: Row[] = f.rows.map((r) => ({ recipient: getAddress(r.recipient) as Hex, amount: BigInt(r.amount) }));
  const tree = buildTree(BigInt(f.runId), f.token, rows);
  const dupes = new Set(rows.map((r) => r.recipient.toLowerCase())).size !== rows.length;
  const digest = approveRunDigest({ chainId: BigInt(f.chainId), payroll: f.payroll, nonce: BigInt(f.nonce) }, BigInt(f.runId), f.root, BigInt(f.total), BigInt(f.validUntil));
  const checks: Check[] = [
    { id: "rows", label: "Rows hash to the stated Merkle root", ok: tree.root.toLowerCase() === f.root.toLowerCase(), detail: `recomputed ${tree.root}` },
    { id: "total", label: "Rows add up to the stated total", ok: tree.total === BigInt(f.total), detail: `sum ${tree.total.toString()} vs stated ${f.total}` },
    { id: "unique", label: "Each recipient appears once", ok: !dupes, detail: dupes ? "a recipient appears twice: the contract would pay only one of the rows" : `${rows.length} distinct recipients` },
  ];
  const sig = onChain?.signature ?? f.signature ?? null;
  const pk = f.publicKey ?? null;
  const chainKey = onChain?.keyHash ?? null;
  let sigOk: boolean | null = null;
  if (sig && pk) {
    try {
      sigOk = verifySig(hexBytes(sig), hexBytes(digest), hexBytes(pk));
    } catch {
      sigOk = false;
    }
  }
  // Key binding: always shown. Without a key hash read from the chain the signer cannot be confirmed.
  let keyOk: boolean | null = null;
  if (!pk) {
    checks.push({ id: "key", label: "Signer key is the payroll's key on chain", ok: null, detail: "no public key to check" });
  } else if (!chainKey) {
    checks.push({ id: "key", label: "Signer key is the payroll's key on chain", ok: null, detail: "unbound: no key hash could be read from the chain (contract not deployed, RPC unreachable or unknown payroll), so the signer cannot be confirmed" });
  } else {
    const kh = keccak256(pk);
    keyOk = kh.toLowerCase() === chainKey.toLowerCase();
    checks.push({ id: "key", label: "Signer key is the payroll's key on chain", ok: keyOk, detail: keyOk ? `keccak256(publicKey) ${kh} equals the key hash on chain` : `keccak256(publicKey) ${kh} is NOT the payroll's key ${chainKey}: anyone can sign with their own key` });
  }
  if (sigOk === null) {
    checks.push({ id: "mldsa", label: "ML-DSA-65 signature by the payroll's key over the approval digest (checked in this browser)", ok: null, detail: "no signature or public key to check: load the run from the chain, or paste a file that carries both" });
  } else if (!sigOk) {
    checks.push({ id: "mldsa", label: "ML-DSA-65 signature by the payroll's key over the approval digest (checked in this browser)", ok: false, detail: `does not verify over digest ${digest}` });
  } else {
    // A mathematically valid signature is only green when its key is bound to the payroll.
    checks.push({
      id: "mldsa",
      label: "ML-DSA-65 signature by the payroll's key over the approval digest (checked in this browser)",
      ok: keyOk === true ? true : keyOk === false ? false : null,
      detail: keyOk === true ? `verifies over digest ${digest}` : keyOk === false ? "verifies only under a key that is not this payroll's key" : "verifies under the pasted key, but the signer cannot be confirmed (unbound)",
    });
  }
  if (onChain) {
    checks.push({ id: "chain-root", label: "Root equals the root the contract recorded", ok: onChain.root.toLowerCase() === f.root.toLowerCase(), detail: onChain.root });
    checks.push({ id: "chain-total", label: "Total equals the total the contract locked", ok: onChain.total === BigInt(f.total), detail: onChain.total.toString() });
    if (onChain.nonce !== null) checks.push({ id: "chain-nonce", label: "Nonce equals the nonce the contract consumed", ok: onChain.nonce === BigInt(f.nonce), detail: onChain.nonce.toString() });
  }
  const verified = checks.some((c) => c.ok === false) ? false : checks.every((c) => c.ok === true) ? true : null;
  return { checks, digest, verified };
}

export function ticketsFor(f: RunFile): ClaimTicket[] {
  const rows: Row[] = f.rows.map((r) => ({ recipient: getAddress(r.recipient) as Hex, amount: BigInt(r.amount) }));
  const leaves = rows.map((r) => leafOf(BigInt(f.runId), r.recipient, f.token, r.amount));
  return rows.map((r, i) => ({
    v: 1,
    chainId: f.chainId,
    payroll: f.payroll,
    token: f.token,
    decimals: f.decimals,
    symbol: f.symbol,
    runId: f.runId,
    recipient: r.recipient,
    amount: r.amount.toString(),
    proof: proofOf(leaves, i),
  }));
}

/** Root a ticket's row and proof lead to. */
export function ticketRoot(t: ClaimTicket): Hex {
  return rootFromProof(leafOf(BigInt(t.runId), t.recipient, t.token, BigInt(t.amount)), t.proof);
}

const b64url = (s: string) => (typeof btoa === "function" ? btoa(s) : Buffer.from(s, "binary").toString("base64")).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64url = (s: string) => {
  const t = s.replace(/-/g, "+").replace(/_/g, "/");
  return typeof atob === "function" ? atob(t) : Buffer.from(t, "base64").toString("binary");
};

export function encodeTicket(t: ClaimTicket): string {
  return b64url(JSON.stringify([t.v, t.chainId, t.payroll, t.token, t.decimals, t.symbol, t.runId, t.recipient, t.amount, t.proof]));
}

export function decodeTicket(s: string): ClaimTicket | null {
  try {
    const a = JSON.parse(unb64url(s.trim())) as unknown[];
    if (!Array.isArray(a) || a[0] !== 1 || a.length !== 10) return null;
    const [v, chainId, payroll, token, decimals, symbol, runId, recipient, amount, proof] = a as [1, number, string, string, number, string, string, string, string, string[]];
    if (!Number.isInteger(chainId) || !isAddress(payroll) || !isAddress(token) || !isAddress(recipient) || !uintStr(runId) || !uintStr(amount)) return null;
    if (!Number.isInteger(decimals) || typeof symbol !== "string" || symbol.length > 12) return null;
    if (!Array.isArray(proof) || proof.length > 32 || !proof.every(hex32)) return null;
    return { v, chainId, payroll: getAddress(payroll) as Hex, token: getAddress(token) as Hex, decimals, symbol, runId, recipient: getAddress(recipient) as Hex, amount, proof: proof as Hex[] };
  } catch {
    return null;
  }
}

/** Pulls a ticket out of a pasted claim link, a bare fragment, or the encoded string itself. */
export function ticketFromText(text: string): ClaimTicket | null {
  const t = text.trim();
  const m = t.match(/[#&]c=([A-Za-z0-9_-]+)/);
  return decodeTicket(m ? m[1] : t);
}

export function hexBytes(h: string): Uint8Array {
  const s = h.startsWith("0x") ? h.slice(2) : h;
  if (s.length % 2 || /[^0-9a-fA-F]/.test(s)) throw new Error("bad hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesHex(b: Uint8Array): Hex {
  let s = "0x";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s as Hex;
}
