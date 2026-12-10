/**
 * ML-DSA-87 test helpers: the shared conformance vectors, and a signer for the
 * negative and structural cases the server will not mint.
 *
 * The verifier under test never signs, so signing here goes through
 * `node:crypto` directly (OpenSSL), with the FIPS 204 context string passed
 * explicitly — written independently of `src/crypto/mlDsa.ts`. A key is
 * identified by its 32-byte seed, the same seed-form PKCS#8 the server stores.
 */

import { createHash, createPrivateKey, createPublicKey, sign as nodeSign, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";

const FIXTURE_DIR = new URL("../fixtures/ml-dsa/", import.meta.url);

/** The FIPS 204 context strings, spelled out here rather than imported from `src`. */
export const CONTEXT = {
  licenseFile: "tamga/license-file/v1",
  machineFile: "tamga/machine-file/v1",
  offlineProof: "tamga/offline-proof/v3",
  validationResponse: "tamga/validation-response/v1",
} as const;

export type TestContext = (typeof CONTEXT)[keyof typeof CONTEXT];

/** Reads a committed vector file as UTF-8 JSON. */
export function readVectors<T>(name: string): T {
  return JSON.parse(readFileSync(new URL(name, FIXTURE_DIR), "utf8")) as T;
}

/** Standard base64 → bytes via `Buffer`, so a test never decodes with the module under test. */
export function b64(text: string): Uint8Array {
  return new Uint8Array(Buffer.from(text, "base64"));
}

/** bytes → standard base64 via `Buffer`. */
export function toB64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

/** An ML-DSA-87 signing key plus the SPKI DER the server would publish for it. */
export interface TestKey {
  /** The 32-byte seed (FIPS 204 `ξ`). */
  secretKey: Uint8Array;
  /** 2614-byte SubjectPublicKeyInfo DER. */
  spki: Uint8Array;
  spkiBase64: string;
}

/** `PrivateKeyInfo` up to the seed: version 0, `id-ml-dsa-87`, `OCTET STRING { [0] seed }`. */
const PKCS8_SEED_PREFIX = Buffer.from("3034020100300b060960864801650304031304228020", "hex");
const SEED_LENGTH = 32;

const privateKeys = new Map<string, KeyObject>();

function privateKeyOf(seed: Uint8Array): KeyObject {
  const id = toB64(seed);
  let key = privateKeys.get(id);
  if (key === undefined) {
    key = createPrivateKey({
      key: Buffer.concat([PKCS8_SEED_PREFIX, Buffer.from(seed)]),
      format: "der",
      type: "pkcs8",
    });
    privateKeys.set(id, key);
  }
  return key;
}

/** The key for a 32-byte seed. */
export function keyFromSecret(seed: Uint8Array): TestKey {
  if (seed.length !== SEED_LENGTH) throw new Error("an ML-DSA seed is 32 bytes");
  const spki = new Uint8Array(createPublicKey(privateKeyOf(seed)).export({ type: "spki", format: "der" }));
  return { secretKey: seed, spki, spkiBase64: toB64(spki) };
}

/** A fresh random key. */
export function newKey(): TestKey {
  return keyFromSecret(new Uint8Array(globalThis.crypto.getRandomValues(new Uint8Array(SEED_LENGTH))));
}

/** The seed inside a 54-byte seed-form ML-DSA-87 PKCS#8. */
export function secretFromPkcs8(pkcs8Base64: string): Uint8Array {
  const der = Buffer.from(pkcs8Base64, "base64");
  if (der.length !== PKCS8_SEED_PREFIX.length + SEED_LENGTH || !der.subarray(0, PKCS8_SEED_PREFIX.length).equals(PKCS8_SEED_PREFIX)) {
    throw new Error("not a seed-form ML-DSA-87 PKCS#8");
  }
  return new Uint8Array(der.subarray(PKCS8_SEED_PREFIX.length));
}

/** The vector key from `ml_dsa_vectors.json`. */
export function vectorKey(): TestKey & { kid: string } {
  const v = readVectors<{ key: { public_key_spki_b64: string; private_key_pkcs8_b64: string; kid: string } }>(
    "ml_dsa_vectors.json",
  );
  const key = keyFromSecret(secretFromPkcs8(v.key.private_key_pkcs8_b64));
  if (key.spkiBase64 !== v.key.public_key_spki_b64) {
    throw new Error("the vector's PKCS#8 and SPKI disagree — the vector file is corrupt");
  }
  return { ...key, kid: v.key.kid };
}

/** Pure ML-DSA-87 over `message` with the FIPS 204 `context`: 4627 bytes. */
export function sign(message: Uint8Array, secretKey: Uint8Array, context: TestContext | Uint8Array): Uint8Array {
  const ctx = typeof context === "string" ? Buffer.from(context, "ascii") : Buffer.from(context);
  return new Uint8Array(nodeSign(null, message, { key: privateKeyOf(secretKey), context: ctx }));
}

/**
 * A deterministic key per label, so kids are stable across runs and a failure
 * message names the same key twice. Not secret — test data only.
 */
export function fixedKey(label: string): TestKey {
  return keyFromSecret(new Uint8Array(createHash("sha256").update(`tamga-js test key: ${label}`).digest()));
}

/**
 * The `kid` of an SPKI, computed with `node:crypto` rather than the SDK, so a
 * test's expectation is independent of the code under test.
 */
export function kidOfSpki(spki: Uint8Array): string {
  return createHash("sha384").update(spki).digest().subarray(0, 8).toString("hex");
}
