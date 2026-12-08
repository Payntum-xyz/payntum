import { isAddress } from "@/config/brand";

/*
 * PAYNTUM's contracts on Robinhood Chain (chain 4663). NOT DEPLOYED YET: the owner deploys them from the local-only /deploy
 * page, in this order:
 *   mldsa    MLDSAKeyFactory from skalenetwork/mldsa-solidity (MIT, pinned commit 088fee22, compiled unchanged): per-key
 *            ML-DSA precomputation (registerA + registerT) and verification against a registered key.
 *   factory  PayntumFactory(mldsa, USDG): creates one PayntumPayroll per employer and token (ETH or USDG). No owner, no fee.
 * Until both addresses are filled in, every write on the site is disabled and says "not deployed yet"; the browser-side key
 * tools and /verify-run still work.
 */
const DEPLOYED = {
  mldsa: "",
  factory: "",
  /** Block of the PayntumFactory deployment (log scans start here). */
  block: 0,
  /** Creation transactions. */
  mldsaTx: "",
  factoryTx: "",
};

/**
 * Local tests only: NEXT_PUBLIC_PAYNTUM_TEST_CONTRACTS='{"mldsa":"0x…","factory":"0x…","block":1}' at build time points a
 * second build at contracts on an anvil chain. Never set it on Vercel.
 */
function testOverride(): typeof DEPLOYED | null {
  const raw = process.env.NEXT_PUBLIC_PAYNTUM_TEST_CONTRACTS;
  if (!raw) return null;
  try {
    const v = { ...DEPLOYED, ...(JSON.parse(raw) as Partial<typeof DEPLOYED>) };
    return isAddress(v.factory) && isAddress(v.mldsa) ? v : null;
  } catch {
    return null;
  }
}

export const CONTRACTS = testOverride() ?? DEPLOYED;
export const deployed = () => isAddress(CONTRACTS.factory) && isAddress(CONTRACTS.mldsa);
