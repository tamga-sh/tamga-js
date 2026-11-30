/**
 * Machine offline proof (air-gapped verification).
 *
 * Ground-truthed against `tamga-rust`'s `src/proof.rs` (the reference
 * implementation for this SDK family) and the Tamga API protocol
 * specification §7.
 *
 * `POST /machines/{id}/actions/generate-offline-proof`, body
 * `{ "meta": { "dataset": {...} } }` (`dataset` defaults to `{}`). Always
 * signs with **RSA-2048 PKCS#1 v1.5 / SHA-256**, regardless of the
 * license's `scheme` — this module does NOT dispatch by scheme, unlike
 * `src/checkout/machineFile.ts`. Response: `meta.proof = "v1x0.<base64
 * signature>"`.
 *
 * ⚠️ Byte-exact serialization gotcha: the signature covers
 * `{"account":{"id":...},"machine":{"id":...,"fingerprint":...},"dataset":<dataset>}`,
 * but the actual wire bytes are alphabetically sorted at every nesting
 * level (`account`, `dataset`, `machine` — NOT the literal source order),
 * because the server serializes via Rust's `serde_json::json!` macro
 * without the `preserve_order` feature enabled. See
 * `src/internal/canonicalJson.ts`'s module doc comment for the full
 * explanation and ground-truth citation. `buildProofPayloadJson` below
 * builds the payload through that canonical serializer specifically so it
 * self-normalizes to the server's actual byte order regardless of the
 * object-literal order written here — do not "simplify" this to a plain
 * `JSON.stringify` call, and do not manually hardcode a field order.
 */

import { ProofError } from "./errors.js";
import { findVerifyingKey, type SigningKeySet } from "./checkout/keySet.js";
import { verifyRsaPkcs1 } from "./crypto/rsa.js";
import { base64Decode } from "./internal/base64.js";
import { canonicalJsonStringify } from "./internal/canonicalJson.js";

const PROOF_PREFIX = "v1x0.";

/** Builds the byte-exact JSON payload the server signs — see the module doc comment. */
function buildProofPayloadJson(
  accountId: string,
  machineId: string,
  fingerprint: string,
  dataset: Record<string, unknown>,
): string {
  return canonicalJsonStringify({
    account: { id: accountId },
    machine: { id: machineId, fingerprint },
    dataset,
  });
}

/** Splits the `v1x0.` version prefix from the base64 signature. */
export function parseProofToken(proof: string): { version: string; signature: Uint8Array } {
  if (!proof.startsWith(PROOF_PREFIX)) {
    throw ProofError.malformedProof();
  }
  const sigB64 = proof.slice(PROOF_PREFIX.length);
  let signature: Uint8Array;
  try {
    signature = base64Decode(sigB64);
  } catch {
    throw ProofError.invalidBase64();
  }
  return { version: PROOF_PREFIX.slice(0, -1), signature };
}

/**
 * Verifies a `"v1x0.<base64 signature>"` offline proof (from
 * `TamgaClient.generateOfflineProof`'s returned `proof` string) against the
 * exact `(accountId, machineId, fingerprint, dataset)` tuple it should have
 * been generated for. Always RSA-2048 PKCS#1 v1.5 / SHA-256, regardless of
 * the license's own `scheme`.
 *
 * Works fully offline once `rsaPublicKey` is embedded in the calling
 * application. That is the account's RSA public key in DER, in either
 * encoding `src/crypto/rsa.ts` accepts: the PKCS#1 `RSAPublicKey` blob the
 * API actually publishes, or SubjectPublicKeyInfo. Returns `true`/`false` rather than
 * throwing on a verification failure — a malformed proof string (bad
 * prefix/base64) still throws {@link ProofError}, since that's a caller
 * usage error distinct from "the signature didn't verify."
 *
 * @deprecated The `v1x0` proof binds nothing but account, machine, fingerprint
 * and dataset: no issue time, no license, no product, no suspension state. A
 * proof captured once verifies forever, and it verifies for any license on
 * that machine. Use {@link verifyOfflineProofV2}.
 */
export async function verifyOfflineProof(
  proofToken: string,
  accountId: string,
  machineId: string,
  fingerprint: string,
  dataset: Record<string, unknown>,
  rsaPublicKey: Uint8Array,
): Promise<boolean> {
  const { signature } = parseProofToken(proofToken);
  const payloadJson = buildProofPayloadJson(accountId, machineId, fingerprint, dataset);
  return verifyRsaPkcs1(new TextEncoder().encode(payloadJson), signature, rsaPublicKey);
}

/** The prefix of a v2 proof. */
export const PROOF_V2_PREFIX = "v2.";

/** The signed payload of a v2 proof. */
export interface ProofV2Payload {
  v: 2;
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

/** What the verifier expects a v2 proof to say. */
export interface OfflineProofV2Expectations {
  accountId: string;
  machineId: string;
  fingerprint: string;
  /**
   * How old a proof may be, in seconds, or `"unlimited"`. Required on purpose:
   * with no limit a proof captured once is valid forever, so the choice has to
   * be written down.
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
  /** The trusted clock in Unix **seconds**. Defaults to the system clock. */
  now?: number;
}

/** The result of a successful {@link verifyOfflineProofV2}. */
export interface VerifiedProofV2 {
  payload: ProofV2Payload;
  /** The signed payload text, exactly as signed. */
  raw: string;
}

const PROOF_V2_CLOCK_TOLERANCE_SECONDS = 60;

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
 * Verifies an offline proof v2 (`"v2.<payload>.<signature>"`) fully offline.
 *
 * Steps, in order: format; signature over the ASCII bytes of the payload
 * segment with a key from `keySet` (**before** anything is decoded); decode and
 * parse; `v == 2`; account, machine and fingerprint equal the expectations;
 * license and product when given; a suspended license; `iat` more than 60 s in
 * the future; `iat` older than `maxAge`; the dataset when given.
 *
 * `keySet` must be built from keys compiled into your application
 * (`SigningKeySet.fromPublicKeys`); see
 * {@link import("./client.js").TamgaClient.getSigningKeySet}.
 *
 * @throws {ProofError} with `kind` / `code` naming the failed check.
 */
export function verifyOfflineProofV2(
  proof: string,
  keySet: SigningKeySet,
  expected: OfflineProofV2Expectations,
): VerifiedProofV2 {
  if (!proof.startsWith(PROOF_V2_PREFIX)) {
    throw ProofError.malformedProofV2("missing v2. prefix");
  }
  const segments = proof.slice(PROOF_V2_PREFIX.length).split(".");
  if (segments.length !== 2 || segments[0] === "" || segments[1] === "") {
    throw ProofError.malformedProofV2("expected v2.<payload>.<signature>");
  }
  const [payloadSegment, signatureSegment] = segments as [string, string];

  const signature = decodeBase64Url(signatureSegment);
  if (findVerifyingKey(keySet, new TextEncoder().encode(payloadSegment), signature) === undefined) {
    throw ProofError.signatureInvalid();
  }

  const raw = new TextDecoder().decode(decodeBase64Url(payloadSegment));
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw ProofError.invalidPayload("not valid JSON");
  }
  const payload = readProofV2Payload(parsed);

  if (payload.account.id !== expected.accountId) {
    throw ProofError.mismatch("account-mismatch", "account");
  }
  if (payload.machine.id !== expected.machineId) {
    throw ProofError.mismatch("machine-mismatch", "machine");
  }
  if (payload.machine.fingerprint !== expected.fingerprint) {
    throw ProofError.mismatch("fingerprint-mismatch", "fingerprint");
  }
  if (expected.licenseId !== undefined && payload.license.id !== expected.licenseId) {
    throw ProofError.mismatch("license-mismatch", "license");
  }
  if (expected.productId !== undefined && payload.license.product_id !== expected.productId) {
    throw ProofError.mismatch("product-mismatch", "product");
  }
  if (payload.license.suspended) {
    throw ProofError.licenseSuspended();
  }

  const now = expected.now ?? Math.floor(Date.now() / 1000);
  if (payload.iat > now + PROOF_V2_CLOCK_TOLERANCE_SECONDS) {
    throw ProofError.notYetValid(payload.iat);
  }
  if (expected.maxAge !== "unlimited" && now - payload.iat > expected.maxAge) {
    throw ProofError.tooOld(payload.iat, expected.maxAge);
  }

  if (
    expected.dataset !== undefined &&
    canonicalJsonStringify(payload.dataset) !== canonicalJsonStringify(expected.dataset)
  ) {
    throw ProofError.mismatch("dataset-mismatch", "dataset");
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
function readProofV2Payload(parsed: unknown): ProofV2Payload {
  if (!isObject(parsed)) throw ProofError.invalidPayload("not an object");
  if (parsed.v !== 2) throw ProofError.invalidPayload("unsupported proof version");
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
    v: 2,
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
