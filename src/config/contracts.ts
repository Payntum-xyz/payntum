import { isAddress } from "@/config/brand";

/*
 * PAYNTUM's contracts on Robinhood Chain (chain 4663), deployed by the owner on 8 Dec 2026 from
 * 0x31a6c64fb007415af143b3cdafb31a9cf4baf26f, in this order:
 *   mldsa    MLDSAKeyFactory from skalenetwork/mldsa-solidity (MIT, pinned commit 088fee22, compiled unchanged): per-key
 *            ML-DSA precomputation (registerA + registerT) and verification against a registered key.
 *   factory  PayntumFactory(mldsa, USDG): creates one PayntumPayroll per employer and token (ETH or USDG). No owner, no fee.
 * Without both addresses every write on the site is disabled and says "not deployed yet"; the browser-side key tools and
 * /verify-run work either way. `npm run verify-deployment` checks the runtime code at these addresses against the build.
 */
const DEPLOYED = {
  mldsa: "0xa29ced91d8a3c34de96680f76a31dcc5e55d9447",
  factory: "0xaf3e479ef68c7ff22768d93ba3ff0adbd79a8ae0",
  /** Block of the PayntumFactory deployment (log scans start here). MLDSAKeyFactory was deployed in block 133194595. */
  block: 133194699,
  /** Creation transactions. */
  mldsaTx: "0x142a5df71a04aacffcfd8ca703ac204f7ba39ec8536caa4d2bec275555686b9d",
  factoryTx: "0x00272745e74d271e4c3245da6728687f369deb3d08709f81a904d6f597e11ba9",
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
