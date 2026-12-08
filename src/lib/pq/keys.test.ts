import { test } from "node:test";
import assert from "node:assert/strict";
import { keccak256, type Hex } from "viem";
import { fingerprint, keyPairFromSeed, openKey, parseSealed, randomSeed, sealKey, signDigest, verifyDigest } from "./keys";

const digest = keccak256("0x1234") as Hex;

test("key pair from seed is deterministic and signs/verifies a digest", () => {
  const a = keyPairFromSeed(new Uint8Array(32).fill(1));
  const b = keyPairFromSeed(new Uint8Array(32).fill(1));
  assert.equal(a.keyHash, b.keyHash);
  assert.equal(a.publicKey.length, 1952);
  const sig = signDigest(a.secretKey, digest);
  assert.equal((sig.length - 2) / 2, 3309);
  assert.ok(verifyDigest(a.publicKey, digest, sig));
  assert.equal(verifyDigest(a.publicKey, keccak256("0x99"), sig), false);
  assert.equal(verifyDigest(keyPairFromSeed(randomSeed()).publicKey, digest, sig), false);
  assert.match(fingerprint(a.publicKey), /^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/);
  assert.equal(fingerprint(a.publicKey), fingerprint(a.keyHash));
});

test("sealed key opens with the passphrase only, and a backup file round-trips", async () => {
  const kp = keyPairFromSeed(randomSeed());
  const sealed = await sealKey(kp, "correct horse battery", "Team key", 100_000);
  assert.equal(JSON.stringify(sealed).includes(Buffer.from(kp.seed).toString("base64")), false);
  const back = await openKey(sealed, "correct horse battery");
  assert.equal(back.keyHash, kp.keyHash);
  await assert.rejects(openKey(sealed, "wrong passphrase!!"), /Wrong passphrase/);
  const parsed = parseSealed(JSON.stringify(sealed));
  assert.ok(parsed);
  // A file whose public key was swapped is refused before any decryption.
  const other = keyPairFromSeed(randomSeed());
  assert.equal(parseSealed(JSON.stringify({ ...sealed, publicKey: `0x${Buffer.from(other.publicKey).toString("hex")}` })), null);
  // A ciphertext moved under another key hash does not decrypt (hash is bound as AES-GCM additional data).
  const moved = { ...sealed, keyHash: other.keyHash, publicKey: `0x${Buffer.from(other.publicKey).toString("hex")}` as Hex };
  await assert.rejects(openKey(moved, "correct horse battery"));
  await assert.rejects(sealKey(kp, "short", "x"), /at least 12/);
});
