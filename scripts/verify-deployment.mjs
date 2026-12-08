// Checks a PAYNTUM deployment against this source tree, read-only, with no keys:
//   1. the RPC answers chain id 4663;
//   2. the runtime code at MLDSAKeyFactory and PayntumFactory equals the compiled code in src/lib/contracts/artifacts.json
//      (immutable slots are compared against the expected values, not skipped);
//   3. PayntumFactory.mldsa() and stablecoin() point at the MLDSAKeyFactory above and USDG;
//   4. optionally (--payroll 0x…) that a payroll was created by the factory and its runtime code matches PayntumPayroll.
// Usage: node scripts/verify-deployment.mjs [--rpc URL] [--payroll 0x…]   (RPC default: ROBINHOOD_RPC_URL or the public RPC)
import { readFileSync } from "node:fs";
import { decodeFunctionResult, encodeFunctionData } from "viem";

const arg = (k) => {
  const i = process.argv.indexOf(k);
  return i > 0 ? process.argv[i + 1] : null;
};
const RPC = arg("--rpc") || process.env.ROBINHOOD_RPC_URL || "https://rpc.mainnet.chain.robinhood.com";
const USDG = "0x5fc5360d0400a0fd4f2af552add042d716f1d168";
const art = JSON.parse(readFileSync(new URL("../src/lib/contracts/artifacts.json", import.meta.url), "utf8")).contracts;
const cfg = readFileSync(new URL("../src/config/contracts.ts", import.meta.url), "utf8");
const pick = (k) => cfg.match(new RegExp(`\\n\\s*${k}:\\s*"(0x[0-9a-fA-F]{40})?"`))?.[1] ?? "";
const mldsa = (process.env.NEXT_PUBLIC_PAYNTUM_TEST_CONTRACTS && JSON.parse(process.env.NEXT_PUBLIC_PAYNTUM_TEST_CONTRACTS).mldsa) || pick("mldsa");
const factory = (process.env.NEXT_PUBLIC_PAYNTUM_TEST_CONTRACTS && JSON.parse(process.env.NEXT_PUBLIC_PAYNTUM_TEST_CONTRACTS).factory) || pick("factory");

let id = 0;
const rpc = async (method, params = []) => {
  const r = await (await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }) })).json();
  if (r.error) throw new Error(`${method}: ${r.error.message}`);
  return r.result;
};
let failed = 0;
const check = (ok, text) => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${text}`);
  if (!ok) failed++;
};
const word = (addr) => addr.toLowerCase().replace(/^0x/, "").padStart(64, "0");

/** Expected runtime: the artifact with each immutable slot filled with its expected 32-byte value. */
function expected(a, values) {
  let hex = a.runtime.replace(/^0x/, "").toLowerCase();
  for (const im of a.immutables) {
    const v = values[im.name];
    if (!v) throw new Error(`no expected value for immutable ${im.name}`);
    hex = hex.slice(0, im.start * 2) + v + hex.slice((im.start + im.length) * 2);
  }
  return hex;
}

if (!mldsa || !factory) {
  console.log("Not deployed yet: DEPLOYED in src/config/contracts.ts has no addresses. Nothing to check.");
  process.exit(0);
}
check(Number(BigInt(await rpc("eth_chainId"))) === 4663, `chain id 4663 at ${RPC}`);
const codeM = (await rpc("eth_getCode", [mldsa, "latest"])).replace(/^0x/, "").toLowerCase();
check(codeM === expected(art.MLDSAKeyFactory, {}), `MLDSAKeyFactory ${mldsa} runtime code equals the build (${codeM.length / 2} bytes)`);
const codeF = (await rpc("eth_getCode", [factory, "latest"])).replace(/^0x/, "").toLowerCase();
check(codeF === expected(art.PayntumFactory, { mldsa: word(mldsa), stablecoin: word(USDG) }), `PayntumFactory ${factory} runtime code equals the build with mldsa=${mldsa} and stablecoin=USDG`);
const call = async (to, abi, functionName, args = []) => decodeFunctionResult({ abi, functionName, data: await rpc("eth_call", [{ to, data: encodeFunctionData({ abi, functionName, args }) }, "latest"]) });
check((await call(factory, art.PayntumFactory.abi, "mldsa")).toLowerCase() === mldsa.toLowerCase(), "PayntumFactory.mldsa() is the MLDSAKeyFactory above");
check((await call(factory, art.PayntumFactory.abi, "stablecoin")).toLowerCase() === USDG, `PayntumFactory.stablecoin() is USDG ${USDG}`);
console.log(`INFO  payrolls created: ${await call(factory, art.PayntumFactory.abi, "payrollCount")}`);
const payroll = arg("--payroll");
if (payroll) {
  check((await call(factory, art.PayntumFactory.abi, "isPayroll", [payroll])) === true, `PayntumFactory.isPayroll(${payroll})`);
  const P = art.PayntumPayroll;
  const values = {};
  for (const name of ["employer", "token", "mldsa", "factory"]) values[name] = word(await call(payroll, P.abi, name));
  check(values.factory === word(factory) && values.mldsa === word(mldsa), "payroll points at this factory and this MLDSAKeyFactory");
  const code = (await rpc("eth_getCode", [payroll, "latest"])).replace(/^0x/, "").toLowerCase();
  check(code === expected(P, values), `payroll ${payroll} runtime code equals the PayntumPayroll build`);
}
console.log(failed ? `\n${failed} check(s) failed.` : "\nAll checks passed.");
process.exit(failed ? 1 : 0);
