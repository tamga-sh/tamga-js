/**
 * `.lic` offline license file parse/verify/decrypt pipeline.
 *
 * Ground-truthed against the Tamga API protocol specification §4.
 *
 * **File format**:
 * ```text
 * -----BEGIN LICENSE FILE-----
 * <base64 of JSON: { "enc": "<base64>", "sig": "<base64 ML-DSA-87 signature, 4627 bytes, over enc's UTF-8 bytes>", "alg": "<algorithm string>" }>
 * -----END LICENSE FILE-----
 * ```
 *
 * **The signed claims.** `iat`/`exp`/`jti`/`kid` live inside the signature, so
 * the expiry a file carries cannot be edited by whoever holds it — the
 * envelope's `ttl`/`expiry` are unsigned metadata. Files from before API 0.6.0
 * (Ed25519, RSA or ECDSA, `+v2` alg strings) are not accepted at all.
 *
 * `alg` is exactly `"base64+ml-dsa-87"` (plain) or `"aes-256-gcm+ml-dsa-87"`
 * (encrypted) — **ML-DSA-87 only**. The gate is an exact string match with no
 * fallback: `alg` is not covered by the signature, so a verifier that accepted
 * an older `alg` under a code path that pins ML-DSA-87 would be trusting
 * attacker-controlled input to choose its policy.
 *
 * The signature is verified with the FIPS 204 context string
 * `tamga/license-file/v1`, chosen by the `BEGIN LICENSE FILE` label and the
 * function that was called, never by the payload. A machine file relabelled as
 * a licence file therefore fails, even though one key signs both.
 *
 * ⚠️ CRITICAL — the single highest-risk interop bug in a from-scratch
 * reimplementation of this format: the ML-DSA signature covers `enc`'s
 * ASCII/UTF-8 **string** bytes (the base64 string itself), NOT the
 * base64-decoded payload bytes. Verifying against the decoded bytes will
 * silently accept forged files in some cases and reject valid ones in
 * others.
 *
 * Verification flow:
 * 1. Strip the `-----BEGIN/END LICENSE FILE-----` PEM markers.
 * 2. Base64-decode the body → parse the inner `{ enc, sig, alg }` JSON.
 * 3. Base64-decode `sig`.
 * 4. ML-DSA-87-verify `sig` (exactly 4627 bytes, pure, context
 *    `tamga/license-file/v1`) against **`enc`'s ASCII/UTF-8 bytes — the base64
 *    STRING itself, not its decoded bytes**.
 * 5. Base64-decode `enc`.
 * 6. If `alg` contains `aes-256-gcm`: split `nonce(12B) ‖ ciphertext ‖
 *    tag(16B)`, AES-256-GCM-open with the key from
 *    `src/crypto/hkdf.ts::deriveLicenseFileKey` — HKDF-SHA256 (RFC 5869) with
 *    `salt = "tamga:license-file-key-v1"`, `ikm = <license key>`,
 *    `info = "license-file"`. The zero-pad/truncate transform is gone,
 *    not deprecated; there is no code path that still produces that key.
 * 7. Parse the resulting bytes as `{"data": <License>, "meta": <claims>}`.
 * 8. **Enforce `meta.exp`.** Steps 1-7 only establish that the file is
 *    authentic; without this step the signed `exp` buys nothing.
 *
 * Other gotchas preserved here (doc comments, and enforced where code can):
 * - `includes` on the checkout response is **always `[]`** — there is no
 *   working `include[]` param despite the field existing; do not build a
 *   "checkout with embedded relationships" feature around it.
 * - `id` is a fresh UUIDv7 per call, **not idempotent** — calling checkout
 *   twice yields two different certificates (different signature nonce for
 *   the encrypted variant).
 * - The envelope's `ttl`/`expiry` fields are still metadata and still must not
 *   be trusted; the authoritative expiry is `meta.exp` inside the signed
 *   payload, which this module enforces. Historical note: `ttl`/`expiry` were **metadata only, not embedded in the signed
 *   payload**, and are **not re-checked by the server on any later
 *   validation** — expiry enforcement for an offline file is entirely this
 *   SDK's/caller's responsibility on the client side.
 */

import { CheckoutError } from "../errors.js";
import { SIGNING_CONTEXTS, verifyMlDsa87 } from "../crypto/mlDsa.js";
import { decryptAesGcm } from "../crypto/aesGcm.js";
import { deriveLicenseFileKey } from "../crypto/hkdf.js";
import { base64Decode } from "../internal/base64.js";
import { findVerifyingKey, labelKeySetFailure, probeKeyIdClaim, type SigningKeySet } from "./keySet.js";
import type { License } from "../models/license.js";
import { protectSecrets } from "../internal/redact.js";
import {
  CLOCK_SKEW_TOLERANCE_SECONDS,
  checkPolicy,
  checkTimeClaims,
  constantTimeEqual,
  parseSignedPayload,
  referenceTime,
  requireSignedString,
  type LicenseVerifyOptions,
} from "./claims.js";

export { CLOCK_SKEW_TOLERANCE_SECONDS } from "./claims.js";
export type { LicenseVerifyOptions } from "./claims.js";

const PEM_HEADER = "-----BEGIN LICENSE FILE-----";
const PEM_FOOTER = "-----END LICENSE FILE-----";
const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;

/** The plain `alg` of a licence or machine file. */
export const ALG_PLAIN = "base64+ml-dsa-87";
/** The encrypted `alg` of a licence or machine file. */
export const ALG_ENCRYPTED = "aes-256-gcm+ml-dsa-87";

/** Discriminated `alg` values for `.lic` files — ML-DSA-87 only. */
export type LicenseFileAlgorithm = typeof ALG_PLAIN | typeof ALG_ENCRYPTED;

/** Parsed-but-unverified `.lic` file envelope. */
export interface ParsedLicenseFile {
  enc: string;
  sig: string;
  alg: string;
}

/** The `license-files` JSON:API resource returned by `POST .../licenses/{id}/actions/check-out`. */
export interface LicenseFileResource {
  /** Fresh UUIDv7 per call — **not idempotent**. */
  id: string;
  /** Always `"license-files"`. */
  type: "license-files";
  attributes: LicenseFile;
}

/** `{ certificate, algorithm, includes, ttl, expiry, issued }` — the checkout response attributes. */
export interface LicenseFile {
  /** The PEM-wrapped `.lic` certificate string — pass to {@link verifyAndDecryptLicenseFile}. */
  certificate: string;
  /** `"base64+ml-dsa-87"` or `"aes-256-gcm+ml-dsa-87"`, matching `certificate`'s inner `alg` field. */
  algorithm: LicenseFileAlgorithm;
  /**
   * **Always `[]`** — there is no working `include[]` param despite this
   * field existing; do not build a "checkout with embedded relationships"
   * feature around it.
   */
  includes: string[];
  /**
   * TTL in seconds, if requested. **Metadata only** — not embedded in the
   * signed payload, and not re-checked by the server on any later
   * validation.
   */
  ttl: number | null;
  /** Absolute expiry timestamp derived from `issued + ttl`, if `ttl` was set. */
  expiry: string | null;
  /** When this checkout call was issued. */
  issued: string;
}

/** Strips PEM markers, base64-decodes the body, and parses the inner `{ enc, sig, alg }` JSON. */
export function parseLicenseFile(pem: string): ParsedLicenseFile {
  const trimmed = pem.trim();
  if (!trimmed.startsWith(PEM_HEADER) || !trimmed.endsWith(PEM_FOOTER)) {
    throw CheckoutError.malformedPem();
  }
  const body = trimmed.slice(PEM_HEADER.length, trimmed.length - PEM_FOOTER.length).trim();

  let certJson: Uint8Array;
  try {
    certJson = base64Decode(body);
  } catch {
    throw CheckoutError.invalidBase64();
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(certJson));
  } catch (error) {
    throw CheckoutError.invalidJson(error instanceof Error ? error.message : String(error));
  }

  if (
    typeof parsed !== "object" ||
    parsed === null ||
    typeof (parsed as ParsedLicenseFile).enc !== "string" ||
    typeof (parsed as ParsedLicenseFile).sig !== "string" ||
    typeof (parsed as ParsedLicenseFile).alg !== "string"
  ) {
    throw CheckoutError.invalidJson("expected { enc, sig, alg }");
  }
  return parsed as ParsedLicenseFile;
}

/**
 * The `alg` gate. Runs before any key or signature work on every entry point,
 * single-key and key-set alike, so an older file gets the same answer whichever
 * key it meets. Exactly two strings are legal; there is no fallback — see the
 * module doc for why.
 */
function assertSupportedLicenseFileAlg(alg: string): LicenseFileAlgorithm {
  if (alg === ALG_PLAIN || alg === ALG_ENCRYPTED) return alg;
  throw CheckoutError.unsupportedAlgorithm(alg);
}

function decodeSignature(sig: string): Uint8Array {
  try {
    return base64Decode(sig);
  } catch {
    throw CheckoutError.invalidBase64();
  }
}

/**
 * Parses and fully verifies a `.lic` file (from either the client's raw PEM
 * string or a {@link LicenseFileResource}'s `certificate` field), returning
 * the embedded {@link License} once the signature (and decryption, if
 * encrypted) has checked out. Works fully offline — no network access
 * required — once `publicKey` is embedded in the calling application. That is
 * the account's ML-DSA-87 public key as SubjectPublicKeyInfo DER (the 2614
 * bytes of the base64 `mlDsa87PublicKey` the API publishes).
 *
 * `licenseKey` is required only for the encrypted (`aes-256-gcm+ml-dsa-87`)
 * variant; omit it for a plain (`base64+ml-dsa-87`) file.
 *
 * Only those two `alg` strings are accepted, and the signed payload must carry
 * its `meta` claims. A file from before API 0.6.0 is rejected outright, with no
 * fallback — see the module doc comment for why.
 *
 * `meta.exp` is enforced here, not left to the caller: expiry is checked
 * against `now` (Unix seconds, defaulting to the system clock) with a
 * 60-second clock-skew tolerance, and an expired file throws a
 * `CheckoutError` of kind `"expired"`.
 *
 * See the module doc comment for the full verification flow this implements,
 * and `src/crypto/mlDsa.ts` for the encodings and the context string. The critical signing gotcha: the signature
 * covers the base64 **string**, not its decoded bytes. The AES key comes from
 * `src/crypto/hkdf.ts::deriveLicenseFileKey` (HKDF-SHA256).
 */
export async function verifyAndDecryptLicenseFile(
  pem: string,
  publicKey: Uint8Array,
  licenseKey?: string,
  now?: number,
  options: LicenseVerifyOptions = {},
): Promise<License> {
  return (await verifyLicenseFileWithClaims(pem, publicKey, licenseKey, now, options))
    .license;
}

/**
 * The claims carried *inside* the signed bytes.
 *
 * These are the point of the signed format: unlike the response envelope, they cannot
 * be edited by whoever holds the file.
 */
export interface LicenseFileClaims {
  /** Issued-at, seconds since the Unix epoch. */
  iat: number;
  /**
   * Expiry, seconds since the Unix epoch. Absent means the file never expires
   * (checkout was made without a `ttl`).
   */
  exp?: number;
  /** Unique per checkout — usable for replay detection. */
  jti: string;
  /** Identifies the signing key, so a file survives a key rotation. */
  kid: string;
}

/** A verified license file: the resource plus the claims signed alongside it. */
export interface VerifiedLicenseFile {
  license: License;
  claims: LicenseFileClaims;
  /**
   * The decrypted payload exactly as the server signed it (`{"data": …,
   * "meta": …}`), so a field this SDK's types do not know about yet is never
   * lost. Parse it yourself if you need one.
   */
  raw: string;
}


/**
 * As {@link verifyAndDecryptLicenseFile}, also returning the signed claims.
 *
 * Use this when you want `jti` for replay detection or `kid` for key-rotation
 * bookkeeping. Expiry is enforced either way — it is not opt-in.
 *
 * `now` overrides the clock, in Unix seconds. Pass a server-supplied timestamp
 * if you are defending against a user winding their clock back to revive an
 * expired file.
 */
export async function verifyLicenseFileWithClaims(
  pem: string,
  publicKey: Uint8Array,
  licenseKey?: string,
  now?: number,
  options: LicenseVerifyOptions = {},
): Promise<VerifiedLicenseFile> {
  const cert = parseLicenseFile(pem);
  const alg = assertSupportedLicenseFileAlg(cert.alg);
  const sigBytes = decodeSignature(cert.sig);

  // ⚠️ The signature covers `enc`'s ASCII/UTF-8 STRING bytes — the base64
  // STRING itself, never its decoded bytes.
  const encStringBytes = new TextEncoder().encode(cert.enc);
  if (!verifyMlDsa87(encStringBytes, sigBytes, publicKey, SIGNING_CONTEXTS.licenseFile)) {
    throw CheckoutError.cryptoFailure("signature verification failed", "signature");
  }

  assertEncryptionRequirement(alg, options);
  const plaintext = await decodeLicenseFilePlaintext(cert, alg, licenseKey);
  return finishLicenseFile(plaintext, alg, licenseKey, now, options);
}

/** Step 2 of the check order: an unsigned `alg` can only fail closed here. */
function assertEncryptionRequirement(alg: LicenseFileAlgorithm, options: LicenseVerifyOptions): void {
  if (options.requireEncrypted === true && alg === ALG_PLAIN) {
    throw CheckoutError.encryptionRequired();
  }
}

/**
 * As {@link verifyLicenseFileWithClaims}, selecting the public key by the
 * file's own `kid` claim from a set of keys the caller already trusts.
 *
 * **This is what makes a signing-key rotation survivable.** Verifying against
 * one embedded key reports a file signed before the rotation with exactly the
 * error a forged file produces. Through a key set the two are distinct
 * outcomes:
 *
 * - no held key verifies the signature and the `kid` is not in the set →
 *   {@link import("../errors.js").SigningKeyError} of kind `"unknown-key-id"`.
 *   Ship an application update carrying the new key (a vendor backend
 *   may refetch its key set) — do not accuse the file;
 * - no held key verifies and the `kid` *is* in the set →
 *   {@link import("../errors.js").CheckoutError} of kind `"crypto"` with
 *   `reason: "signature"`. Refuse the file.
 *
 * Build the set with
 * {@link import("./keySet.js").SigningKeySet.fromPublicKeys} from public keys
 * compiled into your build. A set fetched with
 * {@link import("../client.js").TamgaClient.getSigningKeySet} is trustworthy
 * only in a backend the vendor controls: an installed application must never
 * merge fetched keys into the set it verifies against.
 *
 * `licenseKey` is required only for an encrypted file, and `meta.exp` is
 * enforced, both exactly as in {@link verifyLicenseFileWithClaims}. `now`
 * overrides the clock, in Unix seconds.
 *
 * The order is the same as {@link verifyLicenseFileWithClaims}'s: the `alg`
 * gate, then every held key against the signature over `enc`'s string bytes,
 * and only then is `enc` decoded — so nothing attacker-chosen reaches the
 * decoder, the cipher or the JSON parser on the success path. When no key
 * verifies, `enc` is decoded — and, when encrypted, decrypted under the
 * license key — solely to read `meta.kid` and label the failure. Once a
 * signature has verified, a `"crypto"` failure with `reason: "decryption"`
 * usually means the wrong license key — but not always: `alg` is not covered
 * by the signature, so a verified file whose `alg` was flipped from the plain
 * to the encrypted variant produces this same reason even with the correct
 * key. See {@link import("../errors.js").CheckoutError}'s `reason` doc
 * comment for the full explanation.
 */
export async function verifyLicenseFileWithKeySet(
  pem: string,
  keySet: SigningKeySet,
  licenseKey?: string,
  now?: number,
  options: LicenseVerifyOptions = {},
): Promise<VerifiedLicenseFile> {
  const cert = parseLicenseFile(pem);
  const alg = assertSupportedLicenseFileAlg(cert.alg);
  const sigBytes = decodeSignature(cert.sig);

  // ⚠️ Every held key against `enc`'s STRING bytes, before a byte of `enc`
  // is decoded — the same order as the single-key path.
  const encStringBytes = new TextEncoder().encode(cert.enc);
  if (findVerifyingKey(keySet, encStringBytes, sigBytes, SIGNING_CONTEXTS.licenseFile) === undefined) {
    // No held key signed this. `enc` is opened now, and only now, and only
    // so the `kid` it names can label the failure.
    throw await labelKeySetFailure(keySet, () =>
      decodeLicenseFilePlaintext(cert, alg, licenseKey),
    );
  }

  assertEncryptionRequirement(alg, options);
  const plaintext = await decodeLicenseFilePlaintext(cert, alg, licenseKey);
  // Every file names its key. A verified payload without a `kid` is
  // malformed, not merely unlabelled.
  probeKeyIdClaim(plaintext);
  return finishLicenseFile(plaintext, alg, licenseKey, now, options);
}

/**
 * Base64-decodes `enc` and — for the encrypted variant — AES-256-GCM-opens it
 * with the HKDF-derived license-file key. `alg` comes from
 * {@link assertSupportedLicenseFileAlg}, which every caller has already run.
 *
 * Shared by {@link verifyLicenseFileWithClaims} and
 * {@link verifyLicenseFileWithKeySet}; on both it runs after the signature has
 * verified, with one exception — the key-set failure path opens `enc` solely
 * to read the `kid` that labels the failure.
 */
async function decodeLicenseFilePlaintext(
  cert: ParsedLicenseFile,
  alg: LicenseFileAlgorithm,
  licenseKey: string | undefined,
): Promise<Uint8Array> {
  let encBytes: Uint8Array;
  try {
    encBytes = base64Decode(cert.enc);
  } catch {
    throw CheckoutError.invalidBase64();
  }

  if (alg === ALG_PLAIN) {
    return encBytes;
  }
  if (licenseKey === undefined) {
    throw CheckoutError.licenseKeyMissing();
  }
  if (encBytes.length < NONCE_LENGTH + TAG_LENGTH) {
    throw CheckoutError.cryptoFailure("decryption failed (wrong key or tampered ciphertext)");
  }
  const key = deriveLicenseFileKey(licenseKey);
  const nonce = encBytes.subarray(0, NONCE_LENGTH);
  const ciphertextAndTag = encBytes.subarray(NONCE_LENGTH);
  try {
    return await decryptAesGcm(nonce, ciphertextAndTag, key);
  } catch {
    throw CheckoutError.cryptoFailure(
      "decryption failed (wrong key or tampered ciphertext)",
      "decryption",
    );
  }
}

/**
 * Steps 4–9 of the check order, on an already-verified, already-decoded
 * payload: shape, key compare, product/policy, time claims, license state,
 * entitlements. Steps 1–5 never expose the payload; the expiry and state
 * errors carry it (`error.result`) so an app with a grace period can catch
 * them and keep reading the signed limits.
 */
function finishLicenseFile(
  plaintext: Uint8Array,
  alg: LicenseFileAlgorithm,
  licenseKey: string | undefined,
  now: number | undefined,
  options: LicenseVerifyOptions,
): VerifiedLicenseFile {
  const { raw, data, attributes, meta } = parseSignedPayload(plaintext, "License");
  const policyId = requireSignedString(attributes, "policy_id", "the license");
  const productId = requireSignedString(attributes, "product_id", "the license");
  requireSignedString(data, "id", "the license");

  // Plain file: the key sits in the signed payload, so a caller that supplied
  // one can check it. (An encrypted file is already bound to the key by
  // decryption.)
  const embeddedKey = attributes.key;
  if (
    alg === ALG_PLAIN &&
    licenseKey !== undefined &&
    typeof embeddedKey === "string" &&
    !constantTimeEqual(licenseKey, embeddedKey)
  ) {
    throw CheckoutError.licenseKeyMismatch();
  }

  const claims = meta as unknown as LicenseFileClaims;
  const license = data as unknown as License;
  protectSecrets(license.attributes, ["key"]);
  const result: VerifiedLicenseFile = { license, claims, raw };
  const decorate = (error: CheckoutError): CheckoutError => error.withResult(result);

  // Product and policy come BEFORE the time and state checks: an expired or
  // suspended file of another product must be a PRODUCT_MISMATCH, never an
  // error that hands the other product's license to a grace-period handler.
  if (options.expectedProductId !== undefined && options.expectedProductId !== productId) {
    throw CheckoutError.productMismatch(options.expectedProductId, productId);
  }
  checkPolicy(policyId, options.expectedPolicyIds);

  const clock = options.now ?? now;
  checkTimeClaims(claims, clock, options.requireExpiry === true, decorate);

  if (options.enforceLicenseState !== false) {
    enforceLicenseState(attributes, clock, decorate);
  }
  checkEntitlements(attributes, options.requiredEntitlements);

  return result;
}

function enforceLicenseState(
  attributes: Record<string, unknown>,
  now: number | undefined,
  decorate: (error: CheckoutError) => CheckoutError,
): void {
  if (attributes.suspended === true) {
    throw decorate(CheckoutError.licenseSuspended());
  }
  const expiry = attributes.expiry;
  if (typeof expiry !== "string") return;
  const expiresAt = Date.parse(expiry);
  if (Number.isNaN(expiresAt)) {
    throw CheckoutError.invalidJson("the license 'expiry' is not an RFC 3339 timestamp");
  }
  if (expiresAt / 1000 + CLOCK_SKEW_TOLERANCE_SECONDS < referenceTime(now)) {
    throw decorate(CheckoutError.licenseExpired(expiry));
  }
}

function checkEntitlements(
  attributes: Record<string, unknown>,
  required: readonly string[] | undefined,
): void {
  if (required === undefined || required.length === 0) return;
  const held = attributes.entitlements;
  if (!Array.isArray(held)) {
    throw CheckoutError.entitlementsUnavailable();
  }
  const missing = required.filter((code) => !held.includes(code));
  if (missing.length > 0) {
    throw CheckoutError.entitlementsMissing(missing);
  }
}
