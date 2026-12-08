import { getAddress, isAddress, type Hex } from "viem";
import type { Row } from "./merkle";

/*
 * Pay-run list from pasted CSV: one row per line, "address,amount" (amount in whole token units with up to `decimals`
 * decimals, e.g. 500 or 512.25). A header line, blank lines and "#" comments are skipped. Every problem is reported with its
 * line number; nothing is guessed. The same address twice is refused (the contract pays each address once per run).
 */

export const MAX_ROWS = 500;

export type ParseResult = { ok: true; rows: Row[]; total: bigint } | { ok: false; errors: string[] };

export function parseAmount(text: string, decimals: number): bigint | null {
  const t = text.trim().replace(/_/g, "");
  if (!/^\d+(\.\d+)?$/.test(t)) return null;
  const [whole, frac = ""] = t.split(".");
  if (frac.length > decimals) return null;
  return BigInt(whole) * 10n ** BigInt(decimals) + BigInt((frac + "0".repeat(decimals)).slice(0, decimals) || "0");
}

export function formatUnits(value: bigint, decimals: number, maxFrac = decimals): string {
  const neg = value < 0n;
  const v = neg ? -value : value;
  const base = 10n ** BigInt(decimals);
  const whole = (v / base).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  let frac = (v % base).toString().padStart(decimals, "0").slice(0, maxFrac).replace(/0+$/, "");
  if (decimals === 0) frac = "";
  return `${neg ? "-" : ""}${whole}${frac ? `.${frac}` : ""}`;
}

export function parseCsv(text: string, decimals: number): ParseResult {
  const errors: string[] = [];
  const rows: Row[] = [];
  const seen = new Map<string, number>();
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, i) => {
    const n = i + 1;
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const parts = line.split(/[,;\t]/).map((s) => s.trim());
    if (rows.length === 0 && errors.length === 0 && !isAddress(parts[0] ?? "") && /address|wallet|recipient/i.test(line)) return; // header
    if (parts.length !== 2) {
      errors.push(`Line ${n}: expected "address,amount".`);
      return;
    }
    const [addr, amt] = parts;
    if (!isAddress(addr, { strict: false })) {
      errors.push(`Line ${n}: "${addr.slice(0, 44)}" is not an address.`);
      return;
    }
    const recipient = getAddress(addr) as Hex;
    if (/^0x0{40}$/i.test(recipient)) {
      errors.push(`Line ${n}: the zero address cannot claim.`);
      return;
    }
    const amount = parseAmount(amt, decimals);
    if (amount === null) {
      errors.push(`Line ${n}: "${amt.slice(0, 30)}" is not an amount with at most ${decimals} decimals.`);
      return;
    }
    if (amount === 0n) {
      errors.push(`Line ${n}: amount is zero.`);
      return;
    }
    const prev = seen.get(recipient.toLowerCase());
    if (prev) {
      errors.push(`Line ${n}: ${recipient} already appears on line ${prev}. Merge the two amounts into one row.`);
      return;
    }
    seen.set(recipient.toLowerCase(), n);
    rows.push({ recipient, amount });
  });
  if (rows.length > MAX_ROWS) errors.push(`At most ${MAX_ROWS} rows per run (this list has ${rows.length}).`);
  if (rows.length === 0 && errors.length === 0) errors.push("No rows found. Paste one \"address,amount\" per line.");
  if (errors.length) return { ok: false, errors };
  return { ok: true, rows, total: rows.reduce((s, r) => s + r.amount, 0n) };
}
