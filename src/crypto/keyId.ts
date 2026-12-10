/**
 * `kid` computation — the identifier a signed offline file uses to name the
 * key that signed it.
 *
 * The rule is the first eight bytes of **SHA-384 over the public key's SPKI DER
 * bytes**, as lowercase hex — a sixteen-character string. Because it is a pure
 * function of the key, an application that embeds a public key can compute the
 * `kid` a file would name without any network access, which is what makes a key
 * rotation solvable offline: embed the key set, compute each id, and select the
 * one the file's `kid` claim names.
 *
 * ⚠️ The hash is over the 2614 decoded SPKI bytes — not over the base64 string,
 * and not over the 2592-byte raw key. The result is pinned by the conformance
 * vectors in `test/fixtures/ml-dsa/`.
 *
 * Backed by `@noble/hashes/sha2` — already a dependency, synchronous, and
 * identical across all four target runtimes.
 */

import { sha384 } from "@noble/hashes/sha2.js";

import { SigningKeyError } from "../errors.js";
import { base64Decode } from "../internal/base64.js";
import { isMlDsa87Spki } from "./mlDsa.js";

/** How many leading digest bytes the server takes. */
const KEY_ID_BYTE_LENGTH = 8;

/** Length of a `kid` string: {@link KEY_ID_BYTE_LENGTH} bytes as lowercase hex. */
export const SIGNING_KEY_ID_LENGTH = 16;

/** The `kid` of an ML-DSA-87 public key given as raw SPKI DER bytes. */
export function signingKeyIdFromSpki(spki: Uint8Array): string {
  const digest = sha384(spki);
  let hex = "";
  for (const byte of digest.subarray(0, KEY_ID_BYTE_LENGTH)) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Computes the `kid` for an ML-DSA-87 public key, given as the standard base64
 * of its SubjectPublicKeyInfo DER — the format the server publishes
 * (`attributes.publicKey`, `mlDsa87PublicKey`).
 *
 * Throws {@link SigningKeyError} of kind `"invalid-key"` when the string is not
 * base64 of an ML-DSA-87 SPKI, rather than hashing something that can never name a
 * real key.
 *
 * Computing a `kid` locally is a **cross-check, not a requirement**, for keys
 * fetched from the API: `GET /v1/accounts/{account_id}/signing-keys` already
 * serves this exact value as each resource's `id`, so
 * {@link import("../checkout/keySet.js").SigningKeySet.fromResources} indexes
 * by the served id and uses this function only to notice when the two
 * disagree. It is the sole source of a `kid` on the offline path, where a
 * caller embeds public keys in the application and never calls the API.
 */
export function signingKeyId(publicKeyBase64: string): string {
  let spki: Uint8Array;
  try {
    spki = base64Decode(publicKeyBase64);
  } catch {
    throw SigningKeyError.invalidKey("not valid base64");
  }
  if (!isMlDsa87Spki(spki)) {
    throw SigningKeyError.invalidKey("not an ML-DSA-87 SubjectPublicKeyInfo");
  }
  return signingKeyIdFromSpki(spki);
}
