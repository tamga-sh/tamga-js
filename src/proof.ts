/**
 * Machine offline proof (air-gapped verification), format `v3`.
 *
 * Ground-truthed against the Tamga API protocol specification §7.
 *
 * `POST /machines/{id}/actions/generate-offline-proof`, body
 * `{ "meta": { "dataset": {...} } }` (`dataset` defaults to `{}`). The response
 * carries `meta.proof`:
 *
 * ```text
 * "v3." + b64url_nopad(payload_json) + "." + b64url_nopad(4627-byte ML-DSA-87 signature)
 * ```
 *
 * The signature is ML-DSA-87 (pure, FIPS 204 context string
 * `tamga/offline-proof/v3`) over the **ASCII bytes of the middle segment** (the
 * base64url text, not the decoded JSON), so the verifier checks it before
 * decoding or parsing anything. The key is the account's ML-DSA-87 key set, the
 * same one licence files use; the context string is what keeps a licence-file
 * or machine-file signature from passing as a proof.
 *
 * The earlier `v1x0.` (RSA) and `v2.` (Ed25519) proofs no longer exist and are
 * refused here as an unrecognised prefix.
 */

import { ProofError } from "./errors.js";
import { assertFiniteNumber } from "./checkout/claims.js";
import { findVerifyingKey, noVerifyingKeyMessage, type SigningKeySet } from "./checkout/keySet.js";
import { base64Decode } from "./internal/base64.js";
import { canonicalJsonStringify } from "./internal/canonicalJson.js";
import { ML_DSA_87_SIGNATURE_LENGTH, SIGNING_CONTEXTS } from "./crypto/mlDsa.js";

/** The prefix of a proof. */
export const PROOF_V3_PREFIX = "v3.";

/** The signed payload of a v3 proof. */
export interface ProofV3Payload {
  v: 3;
  iat: number;
  kid: string;
  account: { id: string };
  license: {
    id: string;
    policy_id: string;
    product_id: string;
    status: string;
    expiry: string | null;
    suspended: boolean;
  };
  machine: { id: string; fingerprint: string };
  dataset: Record<string, unknown>;
}

/** What the verifier expects a v3 proof to say. */
export interface OfflineProofV3Expectations {
  accountId: string;
  machineId: string;
  fingerprint: string;
  /**
   * How old a proof may be, in seconds, or `"unlimited"`. Required on purpose:
   * with no limit a proof captured once is valid forever, so the choice has to
   * be written down. A number must be finite (`RangeError` otherwise); use
   * `"unlimited"`, not `Infinity`.
   */
  maxAge: number | "unlimited";
  /** The license the proof must be about. */
  licenseId?: string;
  /** The product the proof must be about — pin it. */
  productId?: string;
  /**
   * The dataset the proof must carry, compared structurally (key order is
   * irrelevant). Put a fresh random verifier nonce in the dataset you ask the
   * server to sign and pass the same object here: that is what makes a proof
   * unreplayable.
   */
  dataset?: Record<string, unknown>;
  /** The trusted clock in Unix **seconds**, finite. Defaults to the system clock. */
  now?: number;
}

/** The result of a successful {@link verifyOfflineProofV3}. */
export interface VerifiedProofV3 {
  payload: ProofV3Payload;
  /** The signed payload text, exactly as signed. */
  raw: string;
}

const PROOF_CLOCK_TOLERANCE_SECONDS = 60;

const B64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

function decodeBase64Url(segment: string): Uint8Array {
  if (!B64URL_PATTERN.test(segment)) {
    throw ProofError.invalidBase64();
  }
  const standard = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padded = standard + "=".repeat((4 - (standard.length % 4)) % 4);
  try {
    return base64Decode(padded);
  } catch {
    throw ProofError.invalidBase64();
  }
}

/**
 * Verifies an offline proof v3 (`"v3.<payload>.<signature>"`) fully offline.
 *
 * Steps, in order: format; signature over the ASCII bytes of the payload
 * segment with a key from `keySet` (**before** anything is decoded); decode and
 * parse; `v == 3`; account, machine and fingerprint equal the expectations;
 * license and product when given; a suspended license; `iat` more than 60 s in
 * the future; `iat` older than `maxAge`; the dataset when given.
 *
 * `keySet` must be built from keys compiled into your application
 * (`SigningKeySet.fromPublicKeys`); see
 * {@link import("./client.js").TamgaClient.getSigningKeySet}.
 *
 * @throws {ProofError} with `kind` / `code` naming the failed check.
 * @throws {RangeError} when `now` or a numeric `maxAge` is not a finite number
 *   (`NaN` or `Infinity` would switch the age check off).
 */
export function verifyOfflineProofV3(
  proof: string,
  keySet: SigningKeySet,
  expected: OfflineProofV3Expectations,
): VerifiedProofV3 {
  if (expected.now !== undefined) assertFiniteNumber(expected.now, "now");
  if (expected.maxAge !== "unlimited") assertFiniteNumber(expected.maxAge, "maxAge");
  if (!proof.startsWith(PROOF_V3_PREFIX)) {
    throw ProofError.malformedProof("missing v3. prefix");
  }
  const segments = proof.slice(PROOF_V3_PREFIX.length).split(".");
  if (segments.length !== 2 || segments[0] === "" || segments[1] === "") {
    throw ProofError.malformedProof("expected v3.<payload>.<signature>");
  }
  const [payloadSegment, signatureSegment] = segments as [string, string];

  const signature = decodeBase64Url(signatureSegment);
  if (signature.length !== ML_DSA_87_SIGNATURE_LENGTH) {
    throw ProofError.malformedProof(`the signature must be exactly ${ML_DSA_87_SIGNATURE_LENGTH} bytes`);
  }
  const signedBytes = new TextEncoder().encode(payloadSegment);
  if (findVerifyingKey(keySet, signedBytes, signature, SIGNING_CONTEXTS.offlineProof) === undefined) {
    throw ProofError.signatureInvalid(noVerifyingKeyMessage(keySet));
  }

  const raw = new TextDecoder().decode(decodeBase64Url(payloadSegment));
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw ProofError.invalidPayload("not valid JSON");
  }
  const payload = readProofPayload(parsed);

  if (payload.account.id !== expected.accountId) {
    throw ProofError.mismatch("account");
  }
  if (payload.machine.id !== expected.machineId) {
    throw ProofError.mismatch("machine");
  }
  if (payload.machine.fingerprint !== expected.fingerprint) {
    throw ProofError.mismatch("fingerprint");
  }
  if (expected.licenseId !== undefined && payload.license.id !== expected.licenseId) {
    throw ProofError.licenseMismatch();
  }
  if (expected.productId !== undefined && payload.license.product_id !== expected.productId) {
    throw ProofError.productMismatch();
  }
  if (payload.license.suspended) {
    throw ProofError.licenseSuspended();
  }

  const now = expected.now ?? Math.floor(Date.now() / 1000);
  if (payload.iat > now + PROOF_CLOCK_TOLERANCE_SECONDS) {
    throw ProofError.notYetValid(payload.iat);
  }
  if (expected.maxAge !== "unlimited" && now - payload.iat > expected.maxAge) {
    throw ProofError.tooOld(payload.iat, expected.maxAge);
  }

  if (
    expected.dataset !== undefined &&
    canonicalJsonStringify(payload.dataset) !== canonicalJsonStringify(expected.dataset)
  ) {
    throw ProofError.mismatch("dataset");
  }

  return { payload, raw };
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringField(source: Record<string, unknown>, field: string): string {
  const value = source[field];
  if (typeof value !== "string") throw ProofError.invalidPayload(`'${field}' is not a string`);
  return value;
}

/** Shapes a decoded proof payload, rejecting anything the verifier would have to guess at. */
function readProofPayload(parsed: unknown): ProofV3Payload {
  if (!isObject(parsed)) throw ProofError.invalidPayload("not an object");
  if (parsed.v !== 3) throw ProofError.invalidPayload("unsupported proof version");
  const { iat, account, license, machine, dataset } = parsed;
  if (typeof iat !== "number" || !Number.isFinite(iat)) {
    throw ProofError.invalidPayload("'iat' is not a number");
  }
  if (!isObject(account) || !isObject(license) || !isObject(machine) || !isObject(dataset)) {
    throw ProofError.invalidPayload("a required section is missing");
  }
  if (typeof license.suspended !== "boolean") {
    throw ProofError.invalidPayload("'license.suspended' is not a boolean");
  }
  const expiry = license.expiry;
  if (expiry !== null && typeof expiry !== "string") {
    throw ProofError.invalidPayload("'license.expiry' is not a string or null");
  }
  return {
    v: 3,
    iat,
    kid: stringField(parsed, "kid"),
    account: { id: stringField(account, "id") },
    license: {
      id: stringField(license, "id"),
      policy_id: stringField(license, "policy_id"),
      product_id: stringField(license, "product_id"),
      status: stringField(license, "status"),
      expiry: expiry ?? null,
      suspended: license.suspended,
    },
    machine: { id: stringField(machine, "id"), fingerprint: stringField(machine, "fingerprint") },
    dataset,
  };
}
