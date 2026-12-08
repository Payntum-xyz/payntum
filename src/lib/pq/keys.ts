import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { keccak256, type Hex } from "viem";
import { bytesHex, hexBytes } from "@/lib/payroll/runfile";

/*
 * The employer's ML-DSA-65 key (NIST FIPS 204, pure ML-DSA, empty context), made and kept in the browser only.
 * What is stored is the 32-byte key seed, encrypted with AES-256-GCM under a key derived from the passphrase
 * (PBKDF2-SHA256, 600,000 iterations, random 16-byte salt, random 12-byte IV). The ciphertext is bound to the public key's
 * hash as additional data, so a swapped blob does not decrypt. The server never receives the seed, the secret key or the
 * passphrase: nothing in this file makes a network request.
 */

export const PBKDF2_ITERATIONS = 600_000;
export const PUBLIC_KEY_BYTES = 1952;
export const SIGNATURE_BYTES = 3309;

export type KeyPair = { seed: Uint8Array; publicKey: Uint8Array; secretKey: Uint8Array; keyHash: Hex };

export type SealedKey = {
  kind: "payntum-mldsa65-key";
  v: 1;
  label: string;
  createdAt: number;
  keyHash: Hex;
  publicKey: Hex;
  kdf: { name: "PBKDF2-SHA256"; iterations: number; salt: string };
  cipher: { name: "AES-256-GCM"; iv: string; data: string };
};

const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("This browser has no Web Crypto (open the site over https or localhost).");
  return s;
};

const b64 = (b: Uint8Array) => {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
};
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export function randomSeed(): Uint8Array {
  const seed = new Uint8Array(32);
  globalThis.crypto.getRandomValues(seed);
  return seed;
}

export function keyPairFromSeed(seed: Uint8Array): KeyPair {
  if (seed.length !== 32) throw new Error("An ML-DSA seed is 32 bytes.");
  const k = ml_dsa65.keygen(seed);
  return { seed, publicKey: k.publicKey, secretKey: k.secretKey, keyHash: keccak256(k.publicKey) };
}

/** Short, human-checkable fingerprint of a public key: the first 8 bytes of keccak256(pk) in groups of 4 hex digits. */
export function fingerprint(publicKeyOrHash: Uint8Array | Hex): string {
  const h = typeof publicKeyOrHash === "string" && publicKeyOrHash.length === 66 ? publicKeyOrHash : keccak256(publicKeyOrHash);
  return h.slice(2, 18).toUpperCase().match(/.{4}/g)!.join("-");
}

export function signDigest(secretKey: Uint8Array, digest: Hex): Hex {
  const msg = hexBytes(digest);
  if (msg.length !== 32) throw new Error("PAYNTUM only signs 32-byte digests.");
  return bytesHex(ml_dsa65.sign(msg, secretKey));
}

export function verifyDigest(publicKey: Uint8Array, digest: Hex, signature: Hex): boolean {
  try {
    return ml_dsa65.verify(hexBytes(signature), hexBytes(digest), publicKey);
  } catch {
    return false;
  }
}

/** Raw noble verify, for code that already holds bytes. */
export const mldsaVerify = (sig: Uint8Array, msg: Uint8Array, pk: Uint8Array) => ml_dsa65.verify(sig, msg, pk);

async function wrapKey(passphrase: string, salt: Uint8Array, iterations: number) {
  if (passphrase.length < 12) throw new Error("Use a passphrase of at least 12 characters.");
  const base = await subtle().importKey("raw", new TextEncoder().encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  return subtle().deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: salt as BufferSource, iterations }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

export async function sealKey(kp: KeyPair, passphrase: string, label: string, iterations = PBKDF2_ITERATIONS): Promise<SealedKey> {
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(salt);
  globalThis.crypto.getRandomValues(iv);
  const key = await wrapKey(passphrase, salt, iterations);
  const data = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv: iv as BufferSource, additionalData: hexBytes(kp.keyHash) as BufferSource }, key, kp.seed as BufferSource));
  return {
    kind: "payntum-mldsa65-key",
    v: 1,
    label: label.slice(0, 60),
    createdAt: Date.now(),
    keyHash: kp.keyHash,
    publicKey: bytesHex(kp.publicKey),
    kdf: { name: "PBKDF2-SHA256", iterations, salt: b64(salt) },
    cipher: { name: "AES-256-GCM", iv: b64(iv), data: b64(data) },
  };
}

export async function openKey(sealed: SealedKey, passphrase: string): Promise<KeyPair> {
  const key = await wrapKey(passphrase, unb64(sealed.kdf.salt), sealed.kdf.iterations);
  let seed: Uint8Array;
  try {
    seed = new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv: unb64(sealed.cipher.iv) as BufferSource, additionalData: hexBytes(sealed.keyHash) as BufferSource }, key, unb64(sealed.cipher.data) as BufferSource));
  } catch {
    throw new Error("Wrong passphrase, or the key file was changed.");
  }
  const kp = keyPairFromSeed(seed);
  if (kp.keyHash.toLowerCase() !== sealed.keyHash.toLowerCase()) throw new Error("The decrypted key does not match its recorded public key.");
  return kp;
}

/** Shape check for an imported backup file (the content is only trusted after openKey succeeds). */
export function parseSealed(text: string): SealedKey | null {
  try {
    const j = JSON.parse(text) as SealedKey;
    if (j.kind !== "payntum-mldsa65-key" || j.v !== 1) return null;
    if (!/^0x[0-9a-fA-F]{64}$/.test(j.keyHash) || !/^0x[0-9a-fA-F]+$/.test(j.publicKey) || j.publicKey.length !== 2 + PUBLIC_KEY_BYTES * 2) return null;
    if (keccak256(j.publicKey).toLowerCase() !== j.keyHash.toLowerCase()) return null;
    if (j.kdf?.name !== "PBKDF2-SHA256" || !Number.isInteger(j.kdf.iterations) || j.kdf.iterations < 100_000 || j.kdf.iterations > 10_000_000) return null;
    if (j.cipher?.name !== "AES-256-GCM" || typeof j.cipher.iv !== "string" || typeof j.cipher.data !== "string") return null;
    return j;
  } catch {
    return null;
  }
}
