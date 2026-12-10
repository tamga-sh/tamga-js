/**
 * ML-DSA-87 signature verification (FIPS 204, pure, security category 5) — the
 * only asymmetric signature Tamga produces or accepts.
 *
 * Two implementations, one contract:
 *
 * - **Node.js ≥ 24.8** uses its own OpenSSL 3.5 verifier through `node:crypto`
 *   (`crypto.verify(null, data, { key, context }, sig)`), see
 *   `mlDsaNative.ts`.
 * - **Deno, Bun and browsers** have no usable native ML-DSA (Bun's
 *   `node:crypto` cannot import the key, and WebCrypto's ML-DSA is an
 *   experimental, asynchronous API that most browsers do not ship), so they
 *   use `@noble/post-quantum` (pure TypeScript, MIT, same family as the
 *   `@noble/hashes` this SDK already depends on). Both run the same
 *   conformance vectors in the test suite.
 *
 * Both are synchronous, so every verifier in this SDK stays synchronous.
 *
 * Wire encodings, exact and non-negotiable:
 *
 * - **Public key**: SubjectPublicKeyInfo DER, 2614 bytes — the fixed 22-byte
 *   prefix {@link ML_DSA_87_SPKI_PREFIX} (which carries the `id-ml-dsa-87`
 *   object identifier, 2.16.840.1.101.3.4.3.19) followed by the 2592-byte raw
 *   public key. Comparing the prefix byte for byte is what pins the parameter
 *   set: an ML-DSA-44/65 key or any other algorithm fails it.
 * - **Signature**: the raw FIPS 204 encoding, exactly 4627 bytes.
 * - **Context string**: every Tamga signature is made with the FIPS 204 context
 *   of its format ({@link SIGNING_CONTEXTS}), so a signature made for one format
 *   never verifies as another, even over identical bytes. The caller picks the
 *   context from what it set out to verify, never from the signed payload.
 */

import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

import { loadNativeMlDsa87, type MlDsa87Verify } from "./mlDsaNative.js";

/**
 * The fixed prefix of an ML-DSA-87 SPKI: `SEQUENCE { SEQUENCE { id-ml-dsa-87 },
 * BIT STRING (0 unused bits) }` up to the raw key's first byte.
 */
export const ML_DSA_87_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
  0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
]);

/** Length of a raw ML-DSA-87 public key, in bytes. */
export const ML_DSA_87_PUBLIC_KEY_LENGTH = 2592;

/** Length of an ML-DSA-87 SubjectPublicKeyInfo DER, in bytes. */
export const ML_DSA_87_SPKI_LENGTH = ML_DSA_87_SPKI_PREFIX.length + ML_DSA_87_PUBLIC_KEY_LENGTH;

/** Length of an ML-DSA-87 signature, in bytes. */
export const ML_DSA_87_SIGNATURE_LENGTH = 4627;

/**
 * The FIPS 204 context string of each signed format, as the server signs it.
 * ASCII, passed as its raw bytes with no terminator.
 */
export const SIGNING_CONTEXTS = Object.freeze({
  /** A `-----BEGIN LICENSE FILE-----` certificate. */
  licenseFile: "tamga/license-file/v1",
  /** A `-----BEGIN MACHINE FILE-----` certificate. */
  machineFile: "tamga/machine-file/v1",
  /** A `v3.` offline proof. */
  offlineProof: "tamga/offline-proof/v3",
  /** A signed validation response (`meta.signed`). */
  validationResponse: "tamga/validation-response/v1",
} as const);

/** One of the four {@link SIGNING_CONTEXTS}. */
export type SigningContext = (typeof SIGNING_CONTEXTS)[keyof typeof SIGNING_CONTEXTS];

const KNOWN_CONTEXTS: ReadonlySet<string> = new Set(Object.values(SIGNING_CONTEXTS));

/**
 * Whether `bytes` has the exact shape of an ML-DSA-87 SPKI: 2614 bytes starting
 * with the `id-ml-dsa-87` prefix. Every 2592-byte string is a valid encoding of
 * some ML-DSA-87 public key, so the shape is all there is to check.
 */
export function isMlDsa87Spki(bytes: Uint8Array): boolean {
  if (!(bytes instanceof Uint8Array) || bytes.length !== ML_DSA_87_SPKI_LENGTH) return false;
  for (let i = 0; i < ML_DSA_87_SPKI_PREFIX.length; i++) {
    if (bytes[i] !== ML_DSA_87_SPKI_PREFIX[i]) return false;
  }
  return true;
}

const noble: MlDsa87Verify = (message, signature, publicKeySpki, context) =>
  ml_dsa87.verify(signature, message, publicKeySpki.subarray(ML_DSA_87_SPKI_PREFIX.length), {
    context,
  });

let selected: MlDsa87Verify | undefined;

function implementation(): MlDsa87Verify {
  if (selected === undefined) {
    // Every 2592-byte string encodes some ML-DSA-87 public key, so an all-zero
    // one is a valid probe and needs no real key to be on hand.
    const probe = new Uint8Array(ML_DSA_87_SPKI_LENGTH);
    probe.set(ML_DSA_87_SPKI_PREFIX);
    selected = loadNativeMlDsa87(probe) ?? noble;
  }
  return selected;
}

function run(
  forced: MlDsa87Verify | undefined,
  message: Uint8Array,
  signature: Uint8Array,
  publicKeySpki: Uint8Array,
  context: SigningContext,
): boolean {
  if (!isMlDsa87Spki(publicKeySpki)) return false;
  if (!(signature instanceof Uint8Array) || signature.length !== ML_DSA_87_SIGNATURE_LENGTH) return false;
  if (!(message instanceof Uint8Array)) return false;
  if (typeof context !== "string" || !KNOWN_CONTEXTS.has(context)) return false;
  const verify = forced ?? implementation();
  try {
    return verify(message, signature, publicKeySpki, new TextEncoder().encode(context));
  } catch {
    return false;
  }
}

/**
 * Verifies a pure ML-DSA-87 `signature` (4627 bytes) over `message` with
 * `publicKeySpki` (2614-byte SPKI DER) under the FIPS 204 `context` of the
 * format being verified.
 *
 * `message` is the raw signed bytes — ML-DSA hashes internally, so callers must
 * not pre-hash. Returns `false` for anything malformed (a key that is not an
 * ML-DSA-87 SPKI, a signature of the wrong length, a context that is not one of
 * {@link SIGNING_CONTEXTS}); it never throws.
 */
export function verifyMlDsa87(
  message: Uint8Array,
  signature: Uint8Array,
  publicKeySpki: Uint8Array,
  context: SigningContext,
): boolean {
  return run(undefined, message, signature, publicKeySpki, context);
}

/**
 * Which implementation {@link verifyMlDsa87} uses on this runtime: `"native"`
 * (Node.js `node:crypto`) or `"noble"` (`@noble/post-quantum`). For diagnostics.
 */
export function mlDsa87Implementation(): "native" | "noble" {
  return implementation() === noble ? "noble" : "native";
}

/**
 * {@link verifyMlDsa87} pinned to `@noble/post-quantum`, so the test suite can
 * run the conformance vectors through the implementation Deno, Bun and browsers
 * use while it runs on Node. Not exported from the package.
 */
export function verifyMlDsa87WithNoble(
  message: Uint8Array,
  signature: Uint8Array,
  publicKeySpki: Uint8Array,
  context: SigningContext,
): boolean {
  return run(noble, message, signature, publicKeySpki, context);
}
