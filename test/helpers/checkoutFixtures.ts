/**
 * Test-only fixture builders for `.lic`/`.mach` checkout files.
 *
 * ⚠️ **SELF-GENERATED — NOT GROUND TRUTH.** Everything here is built by this
 * repository, so it can only ever encode this repository's *belief* about the
 * wire format. When that belief was wrong in the past, these builders
 * reproduced the error on the signing side and the suite stayed green over a
 * verifier that could not open a single certificate the server had ever
 * emitted (a missing `alg` marker, a wrongly concatenated encrypted payload,
 * a signature over the wrong bytes — all mirrored on both sides).
 *
 * **The ground truth is `test/fixtures/ml-dsa/`** — the API's own conformance
 * vectors, exercised by `test/ml-dsa-vectors.spec.ts`. Anything asserting that
 * this SDK can read what the server writes belongs there, not here.
 *
 * What is legitimate here is the structural and negative space the server will
 * not mint for you: a caller/file mismatch, a payload with a missing claim, a
 * key the file was not signed with, a certificate with an `alg` it must refuse.
 * Each builder follows the encodings documented in the API's `sdk.md`: `alg` is
 * one of the two ML-DSA-87 strings, the signature is a 4627-byte ML-DSA-87
 * signature over `enc`'s string bytes with the format's FIPS 204 context
 * (`tamga/license-file/v1` or `tamga/machine-file/v1`), an encrypted licence file's `enc` is
 * `base64(nonce‖ciphertext‖tag)` and an encrypted machine file's is
 * `"{nonce_b64}.{cipher_b64}"`.
 *
 * Not part of the public API — used only by the `test/*.spec.ts` files.
 */

import { base64Encode } from "../../src/internal/base64.js";
import { encryptAesGcm } from "../../src/crypto/aesGcm.js";
import { CONTEXT, keyFromSecret, newKey, sign } from "./mlDsa.js";

export const ALG_PLAIN = "base64+ml-dsa-87";
export const ALG_ENCRYPTED = "aes-256-gcm+ml-dsa-87";

const enc = new TextEncoder();

/** Identifiers the representative payloads carry (the server always signs them). */
export const FIXTURE_LICENSE_ID = "01926b3e-0000-7000-8000-000000000000";
export const FIXTURE_POLICY_ID = "01926b3e-0000-7000-8000-0000000000c1";
export const FIXTURE_PRODUCT_ID = "01926b3e-0000-7000-8000-0000000000d1";
export const FIXTURE_MACHINE_ID = "01926b3e-2222-7000-8000-000000000000";

/** The representative license payload with `overrides` merged into `data.attributes`. */
export function licensePayloadJsonWithAttributes(overrides: Record<string, unknown>): string {
  const parsed = JSON.parse(representativeLicensePayloadJson()) as {
    data: { attributes: Record<string, unknown> };
  };
  Object.assign(parsed.data.attributes, overrides);
  return JSON.stringify(parsed);
}

/** The representative machine payload with `overrides` merged into `data.attributes`. */
export function machinePayloadJsonWithAttributes(overrides: Record<string, unknown>): string {
  const parsed = JSON.parse(representativeMachinePayloadJson()) as {
    data: { attributes: Record<string, unknown> };
  };
  Object.assign(parsed.data.attributes, overrides);
  return JSON.stringify(parsed);
}

/** A payload with `overrides` merged into the signed `meta` claims. */
export function payloadJsonWithMeta(payloadJson: string, overrides: Record<string, unknown>): string {
  const parsed = JSON.parse(payloadJson) as { meta: Record<string, unknown> };
  Object.assign(parsed.meta, overrides);
  return JSON.stringify(parsed);
}

export function representativeLicensePayloadJson(): string {
  return JSON.stringify({
    data: {
      type: "licenses",
      id: FIXTURE_LICENSE_ID,
      attributes: {
        name: "Acme Corp",
        policy_id: FIXTURE_POLICY_ID,
        product_id: FIXTURE_PRODUCT_ID,
        owner_id: null,
        group_id: null,
        environment_id: null,
        key: "lic-abc123",
        status: "ACTIVE",
        expiry: null,
        suspended: false,
        protected: false,
        scheme: null,
        encrypted: false,
        strict: false,
        floating: false,
        max_machines: null,
        max_users: null,
        last_validated_at: null,
        last_check_in_at: null,
        last_check_out_at: null,
        machines_count: 0,
        metadata: {},
        created: "2026-01-01T00:00:00Z",
        updated: "2026-01-01T00:00:00Z",
      },
    },
    // The claims live inside the signed bytes. A payload without them is
    // refused.
    meta: { iat: 1767225600, jti: "test-jti", kid: "test-kid" },
  });
}

/** The same payload with an `exp` claim, for the expiry tests. */
export function licensePayloadJsonExpiringAt(exp: number): string {
  const parsed = JSON.parse(representativeLicensePayloadJson()) as {
    meta: Record<string, unknown>;
  };
  parsed.meta.exp = exp;
  return JSON.stringify(parsed);
}

export function representativeMachinePayloadJson(): string {
  return JSON.stringify({
    data: {
      type: "machines",
      id: FIXTURE_MACHINE_ID,
      attributes: {
        license_id: FIXTURE_LICENSE_ID,
        policy_id: FIXTURE_POLICY_ID,
        owner_id: null,
        group_id: null,
        environment_id: null,
        fingerprint: "fp-abc123",
        cores: 4,
        memory: null,
        disk: null,
        ip: null,
        hostname: "host1",
        platform: "linux",
        name: null,
        heartbeat_status: "NOT_STARTED",
        last_heartbeat_at: null,
        next_heartbeat_at: null,
        last_check_out_at: null,
        metadata: {},
        created: "2026-01-01T00:00:00Z",
        updated: "2026-01-01T00:00:00Z",
      },
    },
    // The claims live inside the signed bytes. A payload without them is
    // refused.
    meta: { iat: 1767225600, jti: "test-jti", kid: "test-kid" },
  });
}


/** Builds a `.lic` PEM the same way the real server does — see `src/checkout/licenseFile.ts`. */
export async function buildLicensePem(
  payloadJson: string,
  signingSecretKey: Uint8Array,
  encryptionKey?: Uint8Array,
  algOverride?: string,
): Promise<string> {
  let encValue: string;
  let alg: string;
  if (encryptionKey === undefined) {
    encValue = base64Encode(enc.encode(payloadJson));
    alg = ALG_PLAIN;
  } else {
    const { nonce, ciphertextAndTag } = await encryptAesGcm(enc.encode(payloadJson), encryptionKey);
    const combined = new Uint8Array(nonce.length + ciphertextAndTag.length);
    combined.set(nonce, 0);
    combined.set(ciphertextAndTag, nonce.length);
    encValue = base64Encode(combined);
    alg = ALG_ENCRYPTED;
  }
  const sig = base64Encode(sign(enc.encode(encValue), signingSecretKey, CONTEXT.licenseFile));
  const certJson = JSON.stringify({ enc: encValue, sig, alg: algOverride ?? alg });
  const pemBody = base64Encode(enc.encode(certJson));
  return `-----BEGIN LICENSE FILE-----\n${pemBody}\n-----END LICENSE FILE-----`;
}

/**
 * Wraps an arbitrary, caller-supplied `enc` string into a correctly **signed**
 * machine file, with a fresh key.
 *
 * For the structural failures the server will never mint: an encrypted payload
 * with no `.` separator, a wrong-length nonce, a truncated ciphertext. The
 * signature is genuine, so these reach the parsing that follows verification
 * instead of being turned away at the signature.
 */
export async function buildSignedMachinePemFromEnc(
  encValue: string,
  alg: string,
): Promise<{ publicKey: Uint8Array; pem: string }> {
  const key = newKey();
  const signature = sign(enc.encode(encValue), key.secretKey, CONTEXT.machineFile);
  const certJson = JSON.stringify({ enc: encValue, sig: base64Encode(signature), alg });
  const pemBody = base64Encode(enc.encode(certJson));
  return { publicKey: key.spki, pem: `-----BEGIN MACHINE FILE-----\n${pemBody}\n-----END MACHINE FILE-----` };
}

/**
 * Builds a `.mach` PEM signed with a **caller-supplied** key, so a test can name
 * a `kid` in the payload and control which key actually signed the bytes — the
 * two must be varied independently to tell a stale key set apart from a forgery.
 *
 * An encrypted `enc` is `"{nonce_b64}.{cipher_b64}"` — two independently
 * base64-encoded halves, per the server's `FieldEncryption::encrypt`.
 */
export async function buildMachinePemWithKey(
  payloadJson: string,
  signingSecretKey: Uint8Array,
  encryptionKey?: Uint8Array,
  algOverride?: string,
): Promise<string> {
  let encValue: string;
  let alg: string;
  if (encryptionKey === undefined) {
    encValue = base64Encode(enc.encode(payloadJson));
    alg = ALG_PLAIN;
  } else {
    const { nonce, ciphertextAndTag } = await encryptAesGcm(enc.encode(payloadJson), encryptionKey);
    encValue = `${base64Encode(nonce)}.${base64Encode(ciphertextAndTag)}`;
    alg = ALG_ENCRYPTED;
  }
  const sig = base64Encode(sign(enc.encode(encValue), signingSecretKey, CONTEXT.machineFile));
  const certJson = JSON.stringify({ enc: encValue, sig, alg: algOverride ?? alg });
  const pemBody = base64Encode(enc.encode(certJson));
  return `-----BEGIN MACHINE FILE-----\n${pemBody}\n-----END MACHINE FILE-----`;
}

/**
 * Builds a `.mach` PEM with a fresh signing key, returning `{ publicKey, pem }`
 * where `publicKey` is the 2614-byte SPKI the verifier is given.
 */
export async function buildMachinePem(
  payloadJson: string,
  encryptionKey?: Uint8Array,
): Promise<{ publicKey: Uint8Array; pem: string }> {
  const key = newKey();
  return { publicKey: key.spki, pem: await buildMachinePemWithKey(payloadJson, key.secretKey, encryptionKey) };
}

/** The representative license payload with a chosen `kid` claim. */
export function licensePayloadJsonWithKid(kid: string): string {
  const parsed = JSON.parse(representativeLicensePayloadJson()) as { meta: Record<string, unknown> };
  parsed.meta.kid = kid;
  return JSON.stringify(parsed);
}

/** The representative machine payload with a chosen `kid` claim. */
export function machinePayloadJsonWithKid(kid: string): string {
  const parsed = JSON.parse(representativeMachinePayloadJson()) as { meta: Record<string, unknown> };
  parsed.meta.kid = kid;
  return JSON.stringify(parsed);
}

/** A fresh key as `{ secretKey, publicKey (SPKI) }` — the shape most specs destructure. */
export function newSigningKey(): { secretKey: Uint8Array; publicKey: Uint8Array } {
  const { secretKey, spki } = newKey();
  return { secretKey, publicKey: spki };
}

export { keyFromSecret };
