/**
 * `MACHINE FILE` offline machine file parse/verify/decrypt pipeline.
 *
 * Ground-truthed against the Tamga API protocol specification §6.
 *
 * Same inner `{enc, sig, alg}` JSON structure as license files, but wrapped
 * in `-----BEGIN MACHINE FILE-----`/`-----END MACHINE FILE-----` markers,
 * with these machine-specific differences from `licenseFile.ts`:
 *
 * - There is one signing algorithm — ML-DSA-87 with the account's key — and
 *   no per-licence `scheme` to choose between. Machine and licence files are
 *   signed with the same key and carry the same `kid`, but under different
 *   FIPS 204 context strings: a machine file verifies only with
 *   `tamga/machine-file/v1`, so it cannot pass as a licence file (or the
 *   reverse) even over identical bytes.
 * - Encryption key (when encrypted) is HKDF-SHA256 (`src/crypto/hkdf.ts`), as
 *   it is for license files — but with different parameters, and the two must
 *   not be conflated. A machine file binds `salt =
 *   "tamga:machine-file-key-v1"`, `ikm = <license key>`, `info =
 *   <fingerprint>`, so decrypting it requires BOTH the license key and the
 *   target machine's fingerprint; a license file uses `salt =
 *   "tamga:license-file-key-v1"`, `info = "license-file"` and needs only the
 *   license key.
 * - `ttl` is validated server-side (`>0`, `<=31536000` / 365 days) — see
 *   {@link checkTtl} for the client-side pre-check mirroring that range.
 *
 * ## `alg` is exactly one of two strings
 *
 * `base64+ml-dsa-87` (plain) or `aes-256-gcm+ml-dsa-87` (encrypted). The
 * comparison is exact and there is no fallback: a file whose `alg` names an
 * older algorithm (`ed25519`, `rsa-*`, `ecdsa-*`, or a `+v2` suffix) was issued
 * by an older server and is refused, never verified under a code path that
 * pins ML-DSA-87. `alg` is not covered by the
 * signature, so this gate has to hold on its own rather than riding on
 * signature validity.
 *
 * ## An encrypted `enc` is two base64 strings, not one
 *
 * `FieldEncryption::encrypt` returns `"{nonce_b64}.{cipher_b64}"` — the halves
 * are encoded **separately**, and `cipher_b64` already carries the 16-byte GCM
 * tag. Decode each side independently; do not decode once and slice 12 bytes
 * off the front. (The server's own doc comment at `machine_file.rs:59` says
 * `base64(nonce‖ciphertext‖tag)` and contradicts the code five lines below it;
 * that stale comment is why every SDK in this family implemented the same
 * wrong thing. Reported upstream as `tamga-api-internal#2`.)
 *
 * Order matters: the signature covers `enc`'s **string** bytes, so it is
 * verified first, and only then is `enc` split, decoded and decrypted. Never
 * decode attacker-controlled bytes before authenticating them. Plain files
 * remain a single base64 blob with no dot — the branch is on the encoding
 * prefix from `alg`, not on whether a dot happens to be present.
 *
 * ## The payload carries signed claims, and `exp` is enforced
 *
 * The signed bytes are `{"data": <Machine>, "meta": <claims>}`, where `meta` is
 * the same `LicenseFileClaims` a license file carries (`iat`/`exp`/`jti`/
 * `kid`) — the checkout handler builds both from the same struct. `exp` is
 * enforced here with the license-file path's own
 * {@link import("./licenseFile.js").CLOCK_SKEW_TOLERANCE_SECONDS}, and an
 * expired file throws a `CheckoutError` of kind `"expired"` — the same
 * outcome an expired license file produces, so a caller can tell "fetch a
 * fresh one" from "forged or corrupt".
 *
 * `exp` is optional by design: `check_out_machine.rs` sets it to `ttl.map(..)`,
 * so a checkout made without a TTL genuinely never expires. A missing `exp` is
 * legitimate and is not an error. The envelope's `ttl`/`expiry` fields remain
 * unsigned metadata and are still not trustworthy; `meta.exp` is the
 * authoritative one.
 */

import { CheckoutError } from "../errors.js";
import { SIGNING_CONTEXTS, verifyMlDsa87 } from "../crypto/mlDsa.js";
import { deriveHkdfKey, MACHINE_FILE_KEY_SALT } from "../crypto/hkdf.js";
import { decryptAesGcm } from "../crypto/aesGcm.js";
import { base64Decode } from "../internal/base64.js";
import {
  checkPolicy,
  checkTimeClaims,
  constantTimeEqual,
  parseSignedPayload,
  requireSignedString,
  type MachineVerifyOptions,
} from "./claims.js";

export type { MachineVerifyOptions } from "./claims.js";
import { findVerifyingKey, labelKeySetFailure, probeKeyIdClaim, type SigningKeySet } from "./keySet.js";
import { ALG_ENCRYPTED, ALG_PLAIN, type LicenseFileClaims } from "./licenseFile.js";
import type { Machine } from "../models/machine.js";

const PEM_HEADER = "-----BEGIN MACHINE FILE-----";
const PEM_FOOTER = "-----END MACHINE FILE-----";
const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;

/** Separator between an encrypted `enc`'s two independently-base64'd halves. */
const ENC_PART_SEPARATOR = ".";

/** Whether a machine file's payload is AES-256-GCM sealed or plain base64. */
type MachineFileEncoding = "plain" | "encrypted";

/** Maximum `ttl` seconds the server accepts (365 days) — see {@link checkTtl}. */
export const MAX_TTL_SECS = 365 * 24 * 3600;

/**
 * Client-side pre-check mirroring the server's validated `ttl` range
 * (`> 0 && <= 31536000`), so a caller gets a typed error before the round
 * trip instead of only discovering the problem via a `422 TTL_INVALID` API
 * error.
 */
export function checkTtl(ttl: number): void {
  if (ttl <= 0 || ttl > MAX_TTL_SECS) {
    throw CheckoutError.ttlOutOfRange(`must be > 0 and <= ${MAX_TTL_SECS}, got ${ttl}`);
  }
}

/** Parsed-but-unverified machine file envelope. */
export interface ParsedMachineFile {
  enc: string;
  sig: string;
  alg: string;
}

/** The `machine-files` JSON:API resource returned by `POST .../machines/{id}/actions/check-out`. */
export interface MachineFileResource {
  /** Fresh UUIDv7 per call — not idempotent, same as license files. */
  id: string;
  /** Always `"machine-files"`. */
  type: "machine-files";
  attributes: MachineFile;
}

/** `{ certificate, algorithm, includes, ttl, expiry, issued }` — same shape as {@link import("./licenseFile.js").LicenseFile}. */
export interface MachineFile {
  /** The PEM-wrapped `.mach` certificate string — pass to {@link verifyAndDecryptMachineFile}. */
  certificate: string;
  /**
   * `"base64+ml-dsa-87"` or `"aes-256-gcm+ml-dsa-87"`.
   *
   * The same string the certificate carries in its own `alg` field.
   */
  algorithm: string;
  /** Always `[]` — same caveat as license files. */
  includes: string[];
  /** TTL in seconds, if requested. Metadata only — same caveat as license files. */
  ttl: number | null;
  /** Absolute expiry timestamp, if `ttl` was set. */
  expiry: string | null;
  /** When this checkout call was issued. */
  issued: string;
}

/**
 * The `alg` gate: exactly two strings are legal, and anything else — including
 * every pre-0.6.0 `alg` — is refused before a key or signature is touched.
 */
function parseMachineFileAlg(alg: string): MachineFileEncoding {
  if (alg === ALG_PLAIN) return "plain";
  if (alg === ALG_ENCRYPTED) return "encrypted";
  throw CheckoutError.unsupportedAlgorithm(alg);
}

/**
 * Splits an already-authenticated encrypted `enc` into its nonce and
 * ciphertext-with-tag, decoding the two halves independently.
 *
 * Only ever called after the signature over `enc`'s string bytes has verified.
 */
function decodeEncryptedEnc(enc: string): { nonce: Uint8Array; ciphertextAndTag: Uint8Array } {
  const separator = enc.indexOf(ENC_PART_SEPARATOR);
  if (separator < 0) {
    throw CheckoutError.cryptoFailure(
      'encrypted payload is not "<nonce_b64>.<ciphertext_b64>" (missing separator)',
    );
  }

  let nonce: Uint8Array;
  let ciphertextAndTag: Uint8Array;
  try {
    nonce = base64Decode(enc.slice(0, separator));
    ciphertextAndTag = base64Decode(enc.slice(separator + 1));
  } catch {
    throw CheckoutError.invalidBase64();
  }

  if (nonce.length !== NONCE_LENGTH || ciphertextAndTag.length < TAG_LENGTH) {
    throw CheckoutError.cryptoFailure("decryption failed (wrong key or tampered ciphertext)");
  }
  return { nonce, ciphertextAndTag };
}

/** Strips PEM markers, base64-decodes the body, and parses the inner `{ enc, sig, alg }` JSON. */
export function parseMachineFile(pem: string): ParsedMachineFile {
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
    typeof (parsed as ParsedMachineFile).enc !== "string" ||
    typeof (parsed as ParsedMachineFile).sig !== "string" ||
    typeof (parsed as ParsedMachineFile).alg !== "string"
  ) {
    throw CheckoutError.invalidJson("expected { enc, sig, alg }");
  }
  return parsed as ParsedMachineFile;
}

/**
 * Parses and fully verifies a `.mach` file, returning the embedded
 * {@link Machine} once the signature (and decryption, if encrypted) has
 * checked out.
 *
 * The returned machine's `heartbeat_status` is a **real staleness verdict**,
 * unlike the one a ping hands back: the server resolves the machine for
 * checkout through a lookup that joins the policy and reads a row nobody
 * just wrote, so this is the one place in this SDK where
 * {@link import("../models/machine.js").HeartbeatStatus} can legitimately be
 * `"DEAD"`. It is a snapshot from issue time, not a live reading, and
 * `DEAD` still does not mean the row was culled — see that type's doc.
 *
 * The same read gives you the machine's **effective heartbeat window**:
 * `next_heartbeat_at - last_heartbeat_at` is `policy.heartbeat_duration` in
 * milliseconds, which no other response in this SDK reports truthfully. See
 * {@link import("../models/machine.js").MachineAttributes.next_heartbeat_at}.
 *
 * `publicKey` is the account's ML-DSA-87 public key as SubjectPublicKeyInfo
 * DER — the 2614 bytes of the base64 `mlDsa87PublicKey` the API publishes.
 *
 * `licenseKey`/`fingerprint` are required only for an encrypted
 * (`aes-256-gcm+ml-dsa-87`) file — both are needed to re-derive the HKDF key
 * (see `src/crypto/hkdf.ts`). Decrypting a machine file requires BOTH the
 * license key and the target machine's fingerprint — unlike license-file
 * decryption, which needs only the license key.
 *
 * `meta.exp` is enforced here, not left to the caller, exactly as it is for
 * license files: an expired file throws a `CheckoutError` of kind `"expired"`.
 * `now` overrides the clock, in Unix seconds — pass a server-supplied
 * timestamp if you are defending against a user winding their clock back to
 * revive an expired file, since the local clock belongs to whoever holds the
 * file. Use {@link verifyMachineFileWithClaims} when you also want `jti` or
 * `kid` back.
 */
export async function verifyAndDecryptMachineFile(
  pem: string,
  publicKey: Uint8Array,
  keyMaterial?: MachineKeyMaterial,
  now?: number,
  options: MachineVerifyOptions = {},
): Promise<Machine> {
  return (await verifyMachineFileWithClaims(pem, publicKey, keyMaterial, now, options)).machine;
}

/**
 * What a caller knows about the machine a file is for.
 *
 * Both are needed to open an **encrypted** file (they derive its key). For a
 * **plain** file `fingerprint` alone is enough, and it is then compared with the
 * signed `attributes.fingerprint`: without that check a plain `.mach` copies to
 * any number of machines. `licenseKey` is unused for a plain file.
 */
export interface MachineKeyMaterial {
  licenseKey?: string;
  fingerprint?: string;
}

/**
 * The claims carried *inside* a machine file's signed bytes.
 *
 * The same set a license file carries, and deliberately the same type: the
 * checkout handler builds both from one `LicenseFileClaims` struct
 * (`check_out_machine.rs:119-133`), so a separate machine-file copy could only
 * ever drift away from the wire format.
 */
export type MachineFileClaims = LicenseFileClaims;

/** A verified machine file: the resource plus the claims signed alongside it. */
export interface VerifiedMachineFile {
  machine: Machine;
  claims: MachineFileClaims;
  /**
   * The decrypted payload exactly as the server signed it (`{"data": …,
   * "meta": …}`), so a field this SDK's types do not know about yet is never
   * lost.
   */
  raw: string;
}

/**
 * As {@link verifyAndDecryptMachineFile}, also returning the signed claims.
 *
 * Use this when you want `jti` for replay detection or `kid` for key-rotation
 * bookkeeping. Expiry is enforced either way — it is not opt-in.
 *
 * `now` overrides the clock, in Unix seconds; see
 * {@link verifyAndDecryptMachineFile}.
 */
export async function verifyMachineFileWithClaims(
  pem: string,
  publicKey: Uint8Array,
  keyMaterial?: MachineKeyMaterial,
  now?: number,
  options: MachineVerifyOptions = {},
): Promise<VerifiedMachineFile> {
  const cert = parseMachineFile(pem);

  // Throws for any `alg` but the two ML-DSA-87 strings.
  const encoding = parseMachineFileAlg(cert.alg);

  // ⚠️ Same gotcha as license files: signature covers `enc`'s ASCII/UTF-8
  // STRING bytes, never its decoded bytes. This runs before `enc` is split or
  // decoded, so nothing attacker-controlled reaches a decoder unauthenticated.
  let sigBytes: Uint8Array;
  try {
    sigBytes = base64Decode(cert.sig);
  } catch {
    throw CheckoutError.invalidBase64();
  }
  const encStringBytes = new TextEncoder().encode(cert.enc);

  if (!verifyMlDsa87(encStringBytes, sigBytes, publicKey, SIGNING_CONTEXTS.machineFile)) {
    throw CheckoutError.cryptoFailure("signature verification failed", "signature");
  }

  assertEncryptionRequirement(encoding, options);
  const plaintext = await decodeMachineFilePlaintext(cert, encoding, keyMaterial);
  return finishMachineFile(plaintext, keyMaterial, now, options);
}

/** Step 2 of the check order: an unsigned `alg` can only fail closed here. */
function assertEncryptionRequirement(
  encoding: MachineFileEncoding,
  options: MachineVerifyOptions,
): void {
  if (options.requireEncrypted === true && encoding === "plain") {
    throw CheckoutError.encryptionRequired();
  }
}

/**
 * As {@link verifyMachineFileWithClaims}, selecting the public key by the
 * file's own `kid` claim from a set of keys the caller already trusts.
 *
 * Same rotation defect and the same two distinct outcomes as
 * {@link import("./licenseFile.js").verifyLicenseFileWithKeySet}: no held key
 * verifies and the `kid` is unknown → {@link import("../errors.js").SigningKeyError}
 * (a stale key set); no held key verifies and the `kid` is held →
 * {@link import("../errors.js").CheckoutError} `"crypto"`/`reason: "signature"`
 * (a forgery).
 *
 * `keyMaterial` is required only for an encrypted file, and `meta.exp` is
 * enforced, both exactly as in {@link verifyMachineFileWithClaims}. Every held
 * key is tried before either half of `enc` is decoded; after a verified
 * signature, `reason: "decryption"` can only mean the wrong license key or
 * fingerprint.
 */
export async function verifyMachineFileWithKeySet(
  pem: string,
  keySet: SigningKeySet,
  keyMaterial?: MachineKeyMaterial,
  now?: number,
  options: MachineVerifyOptions = {},
): Promise<VerifiedMachineFile> {
  const cert = parseMachineFile(pem);

  // Throws for any `alg` but the two ML-DSA-87 strings.
  const encoding = parseMachineFileAlg(cert.alg);

  let sigBytes: Uint8Array;
  try {
    sigBytes = base64Decode(cert.sig);
  } catch {
    throw CheckoutError.invalidBase64();
  }

  // ⚠️ Every held key against `enc`'s STRING bytes, before either half of
  // the payload is decoded — the same order as `verifyMachineFileWithClaims`.
  const encStringBytes = new TextEncoder().encode(cert.enc);
  if (findVerifyingKey(keySet, encStringBytes, sigBytes, SIGNING_CONTEXTS.machineFile) === undefined) {
    // No held key signed this: opened only so the `kid` can label it.
    throw await labelKeySetFailure(keySet, () =>
      decodeMachineFilePlaintext(cert, encoding, keyMaterial),
    );
  }

  assertEncryptionRequirement(encoding, options);
  const plaintext = await decodeMachineFilePlaintext(cert, encoding, keyMaterial);
  probeKeyIdClaim(plaintext);
  return finishMachineFile(plaintext, keyMaterial, now, options);
}

/**
 * Base64-decodes `enc` and — for the encrypted variant — splits its two halves
 * and AES-256-GCM-opens them with the HKDF-derived machine-file key.
 *
 * Branches on the encoding prefix from `alg`, never on whether `enc` happens to
 * contain a dot. Shared by {@link verifyMachineFileWithClaims} and
 * {@link verifyMachineFileWithKeySet} so the two cannot drift; they differ only
 * in *when* they call it relative to signature verification.
 */
async function decodeMachineFilePlaintext(
  cert: ParsedMachineFile,
  encoding: MachineFileEncoding,
  keyMaterial: MachineKeyMaterial | undefined,
): Promise<Uint8Array> {
  if (encoding === "plain") {
    try {
      return base64Decode(cert.enc);
    } catch {
      throw CheckoutError.invalidBase64();
    }
  }

  if (keyMaterial?.licenseKey === undefined) {
    throw CheckoutError.licenseKeyMissing();
  }
  if (keyMaterial.fingerprint === undefined) {
    throw CheckoutError.fingerprintMissing();
  }
  const { nonce, ciphertextAndTag } = decodeEncryptedEnc(cert.enc);
  const key = deriveHkdfKey(
    new TextEncoder().encode(keyMaterial.licenseKey),
    MACHINE_FILE_KEY_SALT,
    new TextEncoder().encode(keyMaterial.fingerprint),
  );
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
 * Steps 4–8 of the check order on a verified, decoded payload: shape, the
 * fingerprint compare, time claims, license and policy. The expiry error
 * carries the verified machine (`error.result`).
 */
function finishMachineFile(
  plaintext: Uint8Array,
  keyMaterial: MachineKeyMaterial | undefined,
  now: number | undefined,
  options: MachineVerifyOptions,
): VerifiedMachineFile {
  const { raw, data, attributes, meta } = parseSignedPayload(plaintext, "Machine");
  requireSignedString(data, "id", "the machine");
  // `license_id` and `policy_id` are signed by every server since 2026-09-06
  // (tamga-api 748edba, `MachineResource`) and are REQUIRED here, at every
  // entry point: an absent id is a payload error, never a pass. A machine file
  // issued before that date lacks them and is refused — check it out again.
  const licenseId = requireSignedString(attributes, "license_id", "the machine");
  const policyId = requireSignedString(attributes, "policy_id", "the machine");
  requireSignedString(data, "id", "the machine");

  // Always on: a plain `.mach` is not bound to a machine by encryption, so
  // without this it copies to any number of machines.
  const callerFingerprint = keyMaterial?.fingerprint;
  if (callerFingerprint !== undefined) {
    const signedFingerprint = attributes.fingerprint;
    if (typeof signedFingerprint !== "string" || !constantTimeEqual(callerFingerprint, signedFingerprint)) {
      throw CheckoutError.fingerprintMismatch();
    }
  }

  const claims = meta as unknown as MachineFileClaims;
  const machine = data as unknown as Machine;
  const result: VerifiedMachineFile = { machine, claims, raw };
  checkTimeClaims(claims, options.now ?? now, options.requireExpiry === true, (error) =>
    error.withResult(result),
  );

  if (options.expectedLicenseId !== undefined && options.expectedLicenseId !== licenseId) {
    throw CheckoutError.licenseMismatch(
      `machine belongs to license ${licenseId}, expected ${options.expectedLicenseId}`,
    );
  }
  checkPolicy(policyId, options.expectedPolicyIds);
  return result;
}
