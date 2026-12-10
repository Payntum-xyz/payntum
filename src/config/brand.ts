// Single place to change project identity. Everything on the site reads from here.
// To publish the real token contract address, replace the value of CA below. The header pill, the footer, the token page
// and every explorer link derive from it. Anything that is not a 0x + 40 hex address is treated as "not launched yet".

/** Contract address of $PAYNTUM on Robinhood Chain, live since 10 Dec 2026. */
const CA: string = "0x707ab667598848df44089744c34352f136dfc6cd";

/**
 * True once the domain points at this deployment. While false, the production *.vercel.app host is served as is (kept
 * out of search with noindex) instead of redirecting to a domain that does not serve the site.
 * 8 Dec 2026: payntum.xyz is registered, attached to this Vercel project and serves the site (checked: /api/health on
 * https://payntum.xyz answers with this repository's commit), so true.
 */
export const DOMAIN_LIVE = true;

export const isAddress = (v: string): v is `0x${string}` => /^0x[0-9a-fA-F]{40}$/.test(v);

const NAME = "PAYNTUM";
const SLUG = "payntum";
/** Shown upper case everywhere. The only place the ticker is written. */
const TICKER = "PAYNTUM";
const DOMAIN = "payntum.xyz";
/** X account of the project (named by the owner 8 Dec 2026). Footer link, twitter:site/creator, JSON-LD sameAs and llms.txt all read it. */
const X_HANDLE: string = "payntumxyz";

export const BRAND = {
  name: NAME,
  short: NAME,
  slug: SLUG,
  ticker: TICKER,
  symbol: `$${TICKER}`,
  domain: DOMAIN,
  url: `https://${DOMAIN}`,
  tokenName: "PAYNTUM",
  slogan: "Team payroll on Robinhood Chain where every pay run needs an ML-DSA signature.",
  tagline: "A stolen wallet key alone cannot pay anyone.",
  category: "Payroll with post-quantum approval",
  chainName: "Robinhood Chain",
  description: `${NAME} is team payroll on Robinhood Chain. Salary money sits in a payroll contract, and a pay run only opens after the contract verifies an ML-DSA-65 signature (NIST FIPS 204) from the employer's key, made in the browser. Recipients then claim their own row with a Merkle proof. A wallet key alone cannot pay anyone: it can only start a 30-day public withdrawal back to the employer that the ML-DSA key can cancel.`,
  x: X_HANDLE ? `https://x.com/${X_HANDLE}` : "",
  hasX: X_HANDLE.length > 0,
  xHandle: X_HANDLE ? `@${X_HANDLE}` : "",
  // Public source repository (MIT).
  github: "https://github.com/Payntum-xyz/payntum",
  /** Private security reports when the repository's Security tab is not available. */
  securityEmail: `security@${DOMAIN}`,
  ca: CA,
} as const;

/** True once BRAND.github points at an actual repository, not the bare host. */
export const hasGithub = /^https:\/\/github\.com\/[^/]+\/[^/]+/.test(BRAND.github);

// Public endpoints are the default. An operator can point the site at a private RPC with ROBINHOOD_RPC_URL
// (server) / NEXT_PUBLIC_ROBINHOOD_RPC_URL (browser). Both are optional.
const PUBLIC_RPC = "https://rpc.mainnet.chain.robinhood.com";

export const CHAIN = {
  id: 4663,
  hex: "0x1237",
  name: "Robinhood Chain",
  nativeSymbol: "ETH",
  decimals: 18,
  publicRpc: PUBLIC_RPC,
  rpc: process.env.NEXT_PUBLIC_ROBINHOOD_RPC_URL || PUBLIC_RPC,
  /** Second public endpoint, used for reads only when the first one fails. */
  fallbackRpc: "https://robinhood-rpc.publicnode.com",
  /** Third read endpoint for server code (some networks intercept the official host). */
  spareRpc: "https://robinhood.drpc.org",
  explorer: "https://robinhoodchain.blockscout.com",
} as const;

/** wallet_addEthereumChain parameters, used when the wallet does not know the chain yet (error 4902). */
export function addChainParams() {
  return {
    chainId: CHAIN.hex,
    chainName: CHAIN.name,
    rpcUrls: [CHAIN.publicRpc],
    blockExplorerUrls: [CHAIN.explorer],
    nativeCurrency: { name: "Ether", symbol: CHAIN.nativeSymbol, decimals: CHAIN.decimals },
  };
}

/** RPC for server code: the private endpoint when set, else the public one. */
export function serverRpc() {
  return process.env.ROBINHOOD_RPC_URL || process.env.NEXT_PUBLIC_ROBINHOOD_RPC_URL || PUBLIC_RPC;
}

export const TOKEN = {
  get isLive() {
    return isAddress(BRAND.ca);
  },
  get explorerUrl() {
    return isAddress(BRAND.ca) ? explorerToken(BRAND.ca) : null;
  },
};

export function explorerAddress(address: string) {
  return `${CHAIN.explorer}/address/${address}`;
}
export function explorerToken(address: string) {
  return `${CHAIN.explorer}/token/${address}`;
}
export function explorerTx(hash: string) {
  return `${CHAIN.explorer}/tx/${hash}`;
}
export function shortAddress(address: string, head = 6, tail = 4) {
  if (address.length <= head + tail + 2) return address;
  return `${address.slice(0, head)}…${address.slice(-tail)}`;
}

/** Chart links: DEXTools only (chain slug "robinhood"). */
export function chartUrl(address: string): string | null {
  return isAddress(address) ? `https://www.dextools.io/app/en/robinhood/pair-explorer/${address.toLowerCase()}` : null;
}

/**
 * Where $PAYNTUM launches: TBA in public copy. Before the CA is real, the buy button says "At launch".
 * PAYNTUM itself never needs the token: monthly single-token payroll costs only gas.
 */
export const LAUNCHPAD = {
  name: "Pons",
  home: "https://ponsfamily.com/launchpad",
  tokenUrl: (address: string) => `https://ponsfamily.com/launchpad/${address.toLowerCase()}`,
} as const;

export function buyUrl(): string | null {
  return isAddress(BRAND.ca) ? LAUNCHPAD.tokenUrl(BRAND.ca) : null;
}
