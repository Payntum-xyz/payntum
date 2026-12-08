import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import type { Hex } from "viem";
import { formatUnits, parseAmount, parseCsv } from "./csv";
import { REASONS, reasonsOf } from "./reasons";
import { decodeTicket, encodeTicket, makeRunFile, parseRunFile, ticketFromText, ticketRoot, ticketsFor, verifyRunFile } from "./runfile";
import { keyPairFromSeed, mldsaVerify, signDigest } from "../pq/keys";

const A = "0x00000000000000000000000000000000000a11ce" as Hex;
const B = "0x0000000000000000000000000000000000000b0b" as Hex;
const PAYROLL = "0x000000000000000000000000000000000000fA17" as Hex;
const USDG = "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168" as Hex;

test("amounts parse exactly, with the token's decimals", () => {
  assert.equal(parseAmount("500", 6), 500_000_000n);
  assert.equal(parseAmount("512.25", 6), 512_250_000n);
  assert.equal(parseAmount("0.000001", 6), 1n);
  assert.equal(parseAmount("0.0000001", 6), null);
  assert.equal(parseAmount("1e6", 6), null);
  assert.equal(parseAmount("-1", 6), null);
  assert.equal(formatUnits(6_000_000_000n, 6), "6,000");
  assert.equal(formatUnits(1_234_500_000n, 6), "1,234.5");
});

test("CSV: header, comments, errors with line numbers, repeated addresses refused", () => {
  const ok = parseCsv(`address,amount\n# December\n${A},500\n${B}, 512.25\n`, 6);
  assert.ok(ok.ok);
  if (ok.ok) {
    assert.equal(ok.rows.length, 2);
    assert.equal(ok.total, 1_012_250_000n);
  }
  const bad = parseCsv(`${A},500\nnot-an-address,3\n${A},1\n${B},0\n${B},1.1234567`, 6);
  assert.equal(bad.ok, false);
  if (!bad.ok) {
    assert.match(bad.errors.join("\n"), /Line 2: .* is not an address/);
    assert.match(bad.errors.join("\n"), /Line 3: .* already appears on line 1/);
    assert.match(bad.errors.join("\n"), /Line 4: amount is zero/);
    assert.match(bad.errors.join("\n"), /Line 5: .* at most 6 decimals/);
  }
  assert.equal(parseCsv("", 6).ok, false);
  assert.equal(parseCsv("0x0000000000000000000000000000000000000000,1", 6).ok, false);
});

test("reason bits equal the contract's R_* constants", () => {
  const sol = readFileSync(new URL("../../../contracts/src/PayntumPayroll.sol", import.meta.url), "utf8");
  const found = [...sol.matchAll(/uint256 public constant (R_[A-Z_]+) = 1 << (\d+);/g)].map((m) => ({ key: m[1], bit: Number(m[2]) }));
  assert.equal(found.length, REASONS.length);
  for (const f of found) assert.equal(REASONS.find((r) => r.key === f.key)?.bit, f.bit, f.key);
  assert.deepEqual(reasonsOf((1n << 1n) | (1n << 5n)).map((r) => r.key), ["R_BAD_SIGNATURE", "R_OVER_UNLOCKED"]);
});

test("run file: signed in the browser, verified in the browser, tampering caught", () => {
  const kp = keyPairFromSeed(new Uint8Array(32).fill(7));
  const draft = makeRunFile({ chainId: 4663, payroll: PAYROLL, token: USDG, decimals: 6, symbol: "USDG", runId: "1", nonce: "0", validUntil: "1800000000", rows: [{ recipient: A, amount: 2_500_000_000n }, { recipient: B, amount: 3_500_000_000n }] });
  const { digest } = verifyRunFile(draft, mldsaVerify);
  const file = { ...draft, publicKey: `0x${Buffer.from(kp.publicKey).toString("hex")}` as Hex, signature: signDigest(kp.secretKey, digest) };
  const parsed = parseRunFile(JSON.stringify(file));
  assert.ok(parsed.ok);
  const good = verifyRunFile(file, mldsaVerify, { root: file.root, total: 6_000_000_000n, validUntil: 1_800_000_000n, keyHash: kp.keyHash, signature: null, nonce: 0n });
  assert.ok(good.checks.every((c) => c.ok === true), JSON.stringify(good.checks.filter((c) => !c.ok)));
  assert.equal(good.verified, true);
  // Change one amount: rows no longer hash to the root, the total breaks, and the signature still covers the old root only.
  const tampered = { ...file, rows: [{ ...file.rows[0], amount: "2600000000" }, file.rows[1]] };
  const bad = verifyRunFile(tampered, mldsaVerify);
  assert.equal(bad.checks.find((c) => c.id === "rows")?.ok, false);
  assert.equal(bad.checks.find((c) => c.id === "total")?.ok, false);
  // Change the stated total too: the ML-DSA signature fails, because the digest covers the total.
  const sigFail = verifyRunFile({ ...file, total: "6000000001" }, mldsaVerify);
  assert.equal(sigFail.checks.find((c) => c.id === "mldsa")?.ok, false);
  assert.equal(parseRunFile("{}").ok, false);
});

test("claim tickets round-trip and lead to the run's root", () => {
  const file = makeRunFile({ chainId: 4663, payroll: PAYROLL, token: USDG, decimals: 6, symbol: "USDG", runId: "4", nonce: "3", validUntil: "1800000000", rows: [A, B, "0x0000000000000000000000000000000000000c0c" as Hex].map((r, i) => ({ recipient: r, amount: BigInt(i + 1) * 1_000_000n })) });
  for (const t of ticketsFor(file)) {
    const s = encodeTicket(t);
    const back = decodeTicket(s)!;
    assert.deepEqual(back, t);
    assert.equal(ticketRoot(back), file.root);
    assert.deepEqual(ticketFromText(`https://payntum.xyz/claim#c=${s}`), t);
  }
  assert.equal(decodeTicket("garbage"), null);
});

test("a valid signature only counts when its key is the payroll's key read from the chain", () => {
  const kp = keyPairFromSeed(new Uint8Array(32).fill(7));
  const forger = keyPairFromSeed(new Uint8Array(32).fill(9));
  const draft = makeRunFile({ chainId: 4663, payroll: PAYROLL, token: USDG, decimals: 6, symbol: "USDG", runId: "1", nonce: "0", validUntil: "1800000000", rows: [{ recipient: A, amount: 1_000_000n }] });
  const { digest } = verifyRunFile(draft, mldsaVerify);
  const hex = (b: Uint8Array) => `0x${Buffer.from(b).toString("hex")}` as Hex;
  const chain = (keyHash: Hex | null) => ({ root: draft.root, total: 1_000_000n, validUntil: 1_800_000_000n, keyHash, signature: null, nonce: 0n });
  // (1) Someone makes their own key and signs a fake run: valid math, wrong key => not verified.
  const forged = { ...draft, publicKey: hex(forger.publicKey), signature: signDigest(forger.secretKey, digest) };
  const r1 = verifyRunFile(forged, mldsaVerify, chain(kp.keyHash));
  assert.equal(r1.verified, false);
  assert.equal(r1.checks.find((c) => c.id === "key")?.ok, false);
  assert.equal(r1.checks.find((c) => c.id === "mldsa")?.ok, false);
  // (2) The payroll's own key => verified.
  const real = { ...draft, publicKey: hex(kp.publicKey), signature: signDigest(kp.secretKey, digest) };
  const r2 = verifyRunFile(real, mldsaVerify, chain(kp.keyHash));
  assert.equal(r2.verified, true);
  // (3) No key hash from the chain => unknown, never verified (even for the real key).
  const r3 = verifyRunFile(real, mldsaVerify);
  assert.equal(r3.verified, null);
  assert.equal(r3.checks.find((c) => c.id === "key")?.ok, null);
  assert.equal(r3.checks.find((c) => c.id === "mldsa")?.ok, null);
  const r3b = verifyRunFile(real, mldsaVerify, chain(null));
  assert.equal(r3b.verified, null);
});
