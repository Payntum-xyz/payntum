// Writes ML-DSA fixtures signed with @noble/post-quantum (the same library the site uses in the browser)
// so the Solidity verifier can be checked against them in forge (contracts/test/CrossImpl.t.sol).
// The seeds below are public test seeds: never use them for a real payroll.
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ml_dsa44, ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, "..", "contracts", "test", "fixtures");
const hex = (b) => "0x" + bytesToHex(b);

function seed(label) {
  return keccak_256(utf8ToBytes(`payntum public test seed: ${label}`));
}

function build(name, alg) {
  const keys = alg.keygen(seed(name));
  const digest = keccak_256(utf8ToBytes(`payntum cross-implementation digest ${name}`));
  const otherDigest = keccak_256(utf8ToBytes(`payntum cross-implementation digest ${name} (other)`));
  const sigDet = alg.sign(digest, keys.secretKey, { extraEntropy: false });
  const sigHedged = alg.sign(digest, keys.secretKey); // randomized (default), still pure ML-DSA, empty context
  const sigCtx = alg.sign(digest, keys.secretKey, { context: utf8ToBytes("payntum"), extraEntropy: false });
  const tampered = sigDet.slice();
  tampered[17] ^= 0x01;
  const otherKeys = alg.keygen(seed(name + " other key"));
  // Self-checks on the JS side so a broken fixture never reaches forge.
  if (!alg.verify(sigDet, digest, keys.publicKey)) throw new Error("js: det verify failed");
  if (!alg.verify(sigHedged, digest, keys.publicKey)) throw new Error("js: hedged verify failed");
  if (alg.verify(tampered, digest, keys.publicKey)) throw new Error("js: tampered verified");
  if (alg.verify(sigDet, otherDigest, keys.publicKey)) throw new Error("js: other digest verified");
  return {
    publicKey: hex(keys.publicKey),
    publicKeyHash: hex(keccak_256(keys.publicKey)),
    otherPublicKey: hex(otherKeys.publicKey),
    digest: hex(digest),
    otherDigest: hex(otherDigest),
    sigDeterministic: hex(sigDet),
    sigHedged: hex(sigHedged),
    sigWithContext: hex(sigCtx),
    sigTampered: hex(tampered),
    sizes: { publicKey: keys.publicKey.length, signature: sigDet.length },
  };
}

const lib = JSON.parse(
  (await import("node:fs")).readFileSync(join(here, "..", "node_modules", "@noble", "post-quantum", "package.json"), "utf8"),
);
const fixtures = {
  generator: `@noble/post-quantum ${lib.version}`,
  variant: "FIPS 204 pure ML-DSA, empty context unless stated",
  mldsa44: build("ML-DSA-44", ml_dsa44),
  mldsa65: build("ML-DSA-65", ml_dsa65),
};
writeFileSync(join(out, "mldsa.json"), JSON.stringify(fixtures, null, 1) + "\n");
console.log(`wrote ${join(out, "mldsa.json")} (${fixtures.generator})`);
console.log("ML-DSA-65 sizes", fixtures.mldsa65.sizes, "ML-DSA-44 sizes", fixtures.mldsa44.sizes);
