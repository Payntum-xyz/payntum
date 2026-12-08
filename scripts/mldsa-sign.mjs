// Test helper for forge (vm.ffi): prints hex only.
//   node scripts/mldsa-sign.mjs pk  <label>            -> ML-DSA-65 public key of the public test seed <label>
//   node scripts/mldsa-sign.mjs sig <label> <digest>   -> ML-DSA-65 signature (pure, empty context) over the 32-byte digest
// The seeds are public test seeds derived from the label; never use them for a real payroll.
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";

const [mode, label, digest] = process.argv.slice(2);
const keys = ml_dsa65.keygen(keccak_256(utf8ToBytes(`payntum public test seed: ${label}`)));
if (mode === "pk") {
  process.stdout.write("0x" + bytesToHex(keys.publicKey));
} else if (mode === "sig") {
  const msg = hexToBytes(digest.replace(/^0x/, ""));
  if (msg.length !== 32) throw new Error("digest must be 32 bytes");
  process.stdout.write("0x" + bytesToHex(ml_dsa65.sign(msg, keys.secretKey, { extraEntropy: false })));
} else {
  throw new Error("usage: pk <label> | sig <label> <digest>");
}
