# PAYNTUM

PAYNTUM is team payroll on Robinhood Chain for crypto teams that pay contributors on chain. Today many teams pay from one ordinary wallet, so one leaked key can send the whole payroll anywhere. In PAYNTUM the salary money sits in a payroll contract, and a pay run only opens after the contract verifies an ML-DSA-65 signature (NIST FIPS 204) from a second key that the employer makes in the browser. Recipients then claim their own row with a Merkle proof.

Team payroll on Robinhood Chain where every pay run needs an ML-DSA signature. A stolen wallet key alone cannot pay anyone.

## Read this before anything else

This repository (https://github.com/Payntum-xyz/payntum) holds the code behind https://payntum.xyz and is published in stages. Each stage adds a part of the code together with its tests.

- **In this repository now.** The contracts (`PayntumFactory`, `PayntumPayroll`, `PayntumMerkle`) with their Foundry tests, including the cross-implementation check that signatures made in Node by `@noble/post-quantum` verify in the Solidity ML-DSA verifier. The TypeScript code that builds exactly what the contracts check: the Merkle tree of a pay run, the signed digests, CSV parsing, run files and claim links, and ML-DSA-65 key generation, signing and sealing. The script that compares a deployment with this source (`verify-deployment`), the contract artifact builder and the ML-DSA fixture scripts.
- **What the live site runs that is not in this repository yet.** The website itself: the pages for employers, recipients (claim), run verification without a wallet, public payroll pages, how it works, evidence, the token page and the roadmap; the wallet dialog; the browser storage for sealed keys; the API routes (RPC relay with rate limits, chain facts, payroll reads, health and proof); and the browser test of the whole flow. They are added here in later stages.
- **Deployed on Robinhood Chain mainnet.** On 8 December 2026 MLDSAKeyFactory and PayntumFactory were deployed (addresses under Contracts); their runtime code matches this build (`npm run verify-deployment`) and their source is verified on Blockscout and Sourcify. As of that day no payroll had been created yet.
- **What the wallet key can do.** A wallet key alone cannot pay anyone; it can only start a 30-day public withdrawal back to the employer that the ML-DSA key can cancel. If both keys are taken, the payroll is taken. The transaction sender is still a normal secp256k1 account and the chain uses classic signatures; PAYNTUM adds a post-quantum signature to the action that moves salary money, nothing more.
- **Planned, not built.** Per-second streaming and cliffs, CSV export for accounting, several tokens in one run (Stage 2 of the product roadmap); a second approver key, recurring run templates and on-chain claim notifications (Stage 3 of the product roadmap).
- **What nothing here claims.** No claim that funds cannot be lost, no promised value for $PAYNTUM, and no endorsement by NIST or anyone else: NIST is named only as the publisher of the FIPS 204 standard.

## Layout

| Path | What it is |
|---|---|
| `contracts/` | `src/PayntumFactory.sol`, `src/PayntumPayroll.sol`, `src/PayntumMerkle.sol`, Foundry tests in `test/` (with ML-DSA and parity fixtures in `test/fixtures/`), `setup.sh` for the pinned dependencies. |
| `src/lib/payroll/` | Merkle tree, signed digests, CSV parsing, run files and claim links, contract reason codes, with tests that compare them to values computed by the contract. |
| `src/lib/pq/keys.ts` | ML-DSA-65 keys: generation, signing, verification, AES-256-GCM sealing under a passphrase, backup files. |
| `src/config/` | `brand.ts` (name, ticker, token address, links) and `contracts.ts` (deployed addresses). |
| `src/lib/contracts/artifacts.json` | Compiled contracts (ABI, bytecode, immutable ranges) generated from the Foundry build. |
| `scripts/` | `verify-deployment`, the contract artifact builder, ML-DSA test fixtures and the signing helper the Foundry tests call. |

## Run the tests

Fork https://github.com/Payntum-xyz/payntum or use **Code > Download ZIP**, then, with Node.js 20 or newer:

```
npm install
npm run typecheck
npm test
```

Contracts use [Foundry](https://book.getfoundry.sh/). The Foundry tests call `node ../scripts/mldsa-sign.mjs`, so run `npm install` first:

```
cd contracts
bash setup.sh
forge test --no-match-contract Fork
forge test --match-contract Fork --fork-url https://rpc.mainnet.chain.robinhood.com --evm-version cancun -vv
```

To check that `src/lib/contracts/artifacts.json` matches the contracts, build them and compare:

```
(cd contracts && forge build --force) && node scripts/contracts-artifacts.mjs --check
```

### What was checked for this snapshot

8 December 2026 (UTC), Node.js 25.8.2, forge 1.5.1, solc 0.8.37 (via-IR, cancun), on exactly the files in this commit:

- `npm run typecheck` exit 0; `npm test` 12 pass / 0 fail (Merkle and digest parity with the contract, CSV and run files, ML-DSA-65 keys and sealing, the repository link).
- `forge test --no-match-contract Fork` 37 passed / 0 failed: cross-implementation ML-DSA check 3 (signatures made in Node by `@noble/post-quantum` verify in the Solidity verifier on both its full and precomputed-key paths; tampered, other-message, other-key, context-signed and wrong-parameter-set signatures are rejected), payroll 30 (including 2 fuzz tests), invariants 3, digest and Merkle parity 1.
- `node scripts/contracts-artifacts.mjs --check`: the committed artifacts match a fresh forge build.
- Fork of Robinhood Chain mainnet with real USDG: 1 passed (deploy, key precompute, create, fund, approve, claim, emergency start and cancel). Execution gas from that run: approveRun 3,788,670 (one ML-DSA-65 verification whatever the number of rows), claim 102,072.
- Not run for this snapshot: anything on mainnet, and the browser test of the whole flow (it needs the site code, which comes in a later stage).

## Look at the site

The site code lands in a later stage. Until then, the site runs at https://payntum.xyz.

## Contracts

| Contract | Address | Explorer |
|---|---|---|
| MLDSAKeyFactory (skalenetwork/mldsa-solidity, unchanged) | `0xa29ced91d8a3c34de96680f76a31dcc5e55d9447` | [Blockscout](https://robinhoodchain.blockscout.com/address/0xa29ced91d8a3c34de96680f76a31dcc5e55d9447?tab=contract) (source verified) |
| PayntumFactory | `0xaf3e479ef68c7ff22768d93ba3ff0adbd79a8ae0` (block 133194699) | [Blockscout](https://robinhoodchain.blockscout.com/address/0xaf3e479ef68c7ff22768d93ba3ff0adbd79a8ae0?tab=contract) (source verified) |
| PayntumPayroll (one per employer, created by the factory) | — | — |

`PayntumFactory(mldsa, USDG)` creates one `PayntumPayroll` per employer, token (ETH or USDG only) and registered ML-DSA key. A payroll holds the employer's funds and records runs. `approveRun(root, total, validUntil, signature)` is accepted only from the employer wallet and only with a valid ML-DSA-65 signature over a tagged digest that binds the chain id, the payroll address, the payroll's nonce, the run id, the root, the total and an expiry; the total is then locked. `claim(runId, amount, proof)` pays the row to the recipient who sends it, once. Cancelling a run and withdrawing unlocked funds (to the employer address only) need ML-DSA signatures. `startEmergencyWithdraw()` by the employer wallet starts a public 30-day countdown that any valid ML-DSA signature cancels; after it, anyone can send the unlocked balance (never money locked to runs) to the employer address. Key changes are signed by the current key and wait 48 hours; the employer wallet can veto. There is no owner, no admin, no fee and no upgrade path.

## Verify a deployment

```
npm run verify-deployment
npm run verify-deployment -- --rpc <url> --payroll <payroll address>
```

The script reads the addresses in `src/config/contracts.ts`, checks the chain id, compares the runtime code of MLDSAKeyFactory, PayntumFactory and (with `--payroll`) one payroll with the build in this repository, immutable values included, and prints PASS or FAIL per check. Without addresses it says "Not deployed yet".

## Add the network to your wallet

| Field | Value |
|---|---|
| Network | Robinhood Chain |
| Chain ID | 4663 |
| Currency | ETH |
| RPC | https://rpc.mainnet.chain.robinhood.com |
| Explorer | https://robinhoodchain.blockscout.com |

The site offers to add it when you connect a wallet.

## Data sources and limits

- The contracts read nothing from outside the chain: no price feed, no oracle. A payroll holds ETH or USDG only.
- USDG (`0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168`), an issuer-controlled upgradeable token: PAYNTUM does not control it.
- Pay-run rows are not stored on chain. The employer keeps the run file; recipients get their row and proof in their claim link.
- `verify-deployment` reads Robinhood Chain JSON-RPC (`ROBINHOOD_RPC_URL`, or the official public RPC) and needs no keys.
- The fork test reads the real USDG contract from Robinhood Chain mainnet at the latest block, so its gas numbers can move slightly between runs.

## Token

$PAYNTUM is the PAYNTUM token on Robinhood Chain. Contract address: `0x707ab667598848df44089744c34352f136dfc6cd` (shown on https://payntum.xyz/token). It has no promised value. Token features (Concept, not built): $PAYNTUM would unlock streaming payrolls and several tokens per run; a monthly single-token payroll stays free apart from gas.

## Deploy your own

1. Contracts: `MLDSAKeyFactory` from the pinned dependency (no constructor arguments), then `PayntumFactory(MLDSAKeyFactory address, USDG address)`. Deploy them from your own wallet with any deployment tool, using the compiled code in `src/lib/contracts/artifacts.json` (or `forge create` in `contracts/`).
2. Put both addresses, the factory's block and the two transaction hashes into `DEPLOYED` in `src/config/contracts.ts`, then run `npm run verify-deployment`.
3. Optional environment variable (name and format only): `ROBINHOOD_RPC_URL`, the https URL of a Robinhood Chain RPC used by `verify-deployment`.

## Contributing

Fork the repository, branch from `main`, and run `npm run typecheck`, `npm test`, and `bash setup.sh && forge test` in `contracts/` before opening a pull request. For a bug, open an issue with the expected and actual behavior and minimal steps. Keep private keys, seed phrases, ML-DSA backup files and environment values out of issues.

## Security

Please do not open a public issue for a suspected vulnerability. Use GitHub private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. The PAYNTUM contracts, the ML-DSA key handling and the digest and Merkle code are in scope; wallets, RPC providers, explorers, the USDG issuer and the third-party ML-DSA verifier library itself are not (report those to their projects). There is no bug bounty.

## Notices and license

This project's original code is released under the [MIT License](LICENSE). NOTICE: the on-chain ML-DSA verifier is [skalenetwork/mldsa-solidity](https://github.com/skalenetwork/mldsa-solidity) (MIT, pinned at commit `088fee22`), fetched by `contracts/setup.sh` with its own LICENSE and compiled unchanged; it is not copied into `contracts/src`. The PAYNTUM name, logo and artwork belong to the project and are not licensed for reuse as a brand.
