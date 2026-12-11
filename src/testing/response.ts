/**
 * Builder for signed validation responses (`{"meta":{"signed":{…}}}`).
 *
 * TEST-ONLY.
 */

import { sha512 } from "@noble/hashes/sha2.js";
import { SIGNING_CONTEXTS, type SigningContext } from "@tamga/sdk";

import { base64Encode } from "../internal/base64.js";
import type { TestSigningKey } from "./key.js";
import { TEST_DEFAULTS } from "./payloads.js";

const ENCODER = new TextEncoder();
const NONCE_PATTERN = /^[A-Za-z0-9_-]{16,64}$/;
const KEY_ID_PATTERN = /^[0-9a-f]{16}$/;

/** Options for {@link validationResponseBody}. */
export interface TestValidationBodyOptions {
  /** `meta.valid`. Default `true`. */
  valid?: boolean;
  /** `meta.code`. Default `"VALID"` (or `"INVALID"` when `valid` is `false`). */
  code?: string;
  /** `meta.detail`. */
  detail?: string;
  /** `meta.ts`, an RFC 3339 timestamp. Default: now. */
  ts?: string;
  /** `data.id`. */
  licenseId?: string;
  policyId?: string;
  productId?: string;
}

/**
 * The body a validate endpoint would send unsigned: the licence in `data`, the
 * verdict and its `ts` in `meta`. Pass it (or any body of your own with a
 * timestamp) as the `body` of {@link buildSignedValidationResponse}.
 */
export function validationResponseBody(options: TestValidationBodyOptions = {}): Record<string, unknown> {
  const valid = options.valid ?? true;
  return {
    data: {
      type: "licenses",
      id: options.licenseId ?? TEST_DEFAULTS.licenseId,
      attributes: {
        policy_id: options.policyId ?? TEST_DEFAULTS.policyId,
        product_id: options.productId ?? TEST_DEFAULTS.productId,
        status: "ACTIVE",
      },
    },
    meta: {
      ts: options.ts ?? new Date().toISOString(),
      valid,
      detail: options.detail ?? (valid ? "is valid" : "is not valid"),
      code: options.code ?? (valid ? "VALID" : "INVALID"),
    },
  };
}

/** Options for {@link buildSignedValidationResponse}. */
export interface BuildSignedResponseOptions {
  /** Signs the response. Must be a *live* key of the `SigningKeySet` the client verifies with. */
  signingKey: TestSigningKey;
  /**
   * The request's `Tamga-Accept-Signature` nonce, `[A-Za-z0-9_-]{16,64}`. The
   * client echoes it, so set `responseSigning.generateNonce` to return the same
   * string.
   */
  nonce: string;
  /**
   * The unsigned response body the signature covers: a string verbatim, anything
   * else `JSON.stringify`-ed. Default {@link validationResponseBody}. Must carry
   * a timestamp (`meta.ts`, or a flat `ts` for quick-validate) for the verifier.
   */
  body?: string | object;
  /** The request's HTTP method. Default `"POST"`. */
  method?: string;
  /** The request's path from `/v1/` on, without the query. */
  path: string;
  /**
   * The exact request body bytes the client sent. Present and non-empty selects
   * the 5-component form that also binds the request; absent selects the
   * 4-component form (quick-validate).
   */
  requestBody?: string | Uint8Array;
  /** The response status. Default `200`. */
  status?: number;
  /**
   * The `created` parameter, Unix seconds. Default: the body's own timestamp (so
   * the verifier's 60-second check passes), or now when it has none.
   */
  createdAt?: number;
  /** The `keyid` the response names. Default: the signing key's. **For negative tests.** */
  keyId?: string;
  /**
   * The FIPS 204 context to sign under. Default `tamga/validation-response/v1`.
   * **For negative tests only.**
   */
  context?: SigningContext;
}

function toBytes(value: string | Uint8Array): Uint8Array {
  return typeof value === "string" ? ENCODER.encode(value) : value;
}

function contentDigest(bytes: Uint8Array): string {
  return `sha-512=:${base64Encode(sha512(bytes))}:`;
}

/** The body's own timestamp in Unix seconds: `meta.ts`, else a flat `ts`. */
function timestampOf(bodyText: string): number | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null) return undefined;
  const meta = (parsed as { meta?: unknown }).meta;
  const ts =
    typeof meta === "object" && meta !== null ? (meta as { ts?: unknown }).ts : (parsed as { ts?: unknown }).ts;
  const millis = typeof ts === "string" ? Date.parse(ts) : Number.NaN;
  return Number.isNaN(millis) ? undefined : Math.floor(millis / 1000);
}

/**
 * The wire body of a signed validation response, byte for byte what the server
 * sends for a request that carried `Tamga-Accept-Signature` (an RFC 9421
 * subset, ML-DSA-87 only): `{"meta":{"signed":{"body","content_digest",
 * "signature_input","signature"}}}`.
 *
 * Use it as the mocked HTTP response body of a validate call to exercise the
 * client's `responseSigning` check.
 *
 * **Test-only**: the response is signed with a throwaway key.
 *
 * @throws {RangeError} when `nonce` or `keyId` is not in the grammar the
 *   verifier accepts (it could never verify).
 */
export function buildSignedValidationResponse(options: BuildSignedResponseOptions): string {
  const keyId = options.keyId ?? options.signingKey.kid;
  if (!NONCE_PATTERN.test(options.nonce)) throw new RangeError("nonce must match [A-Za-z0-9_-]{16,64}");
  if (!KEY_ID_PATTERN.test(keyId)) throw new RangeError("keyId must be 16 lower-case hex characters");

  const bodyText =
    typeof options.body === "string" ? options.body : JSON.stringify(options.body ?? validationResponseBody());
  const bodyBytes = ENCODER.encode(bodyText);
  const requestBody = options.requestBody === undefined ? undefined : toBytes(options.requestBody);
  const bound = requestBody !== undefined && requestBody.length > 0;
  const created = options.createdAt ?? timestampOf(bodyText) ?? Math.floor(Date.now() / 1000);
  const digest = contentDigest(bodyBytes);

  const params =
    `("@status" "content-digest" "@method";req "@path";req${bound ? ' "content-digest";req' : ""})` +
    `;created=${created};keyid="${keyId}";alg="ml-dsa-87";nonce="${options.nonce}"`;
  const base = [
    `"@status": ${options.status ?? 200}`,
    `"content-digest": ${digest}`,
    `"@method";req: ${(options.method ?? "POST").toUpperCase()}`,
    `"@path";req: ${options.path}`,
    ...(bound ? [`"content-digest";req: ${contentDigest(requestBody)}`] : []),
    `"@signature-params": ${params}`,
  ].join("\n");
  const signature = options.signingKey.sign(ENCODER.encode(base), options.context ?? SIGNING_CONTEXTS.validationResponse);

  return JSON.stringify({
    meta: {
      signed: {
        body: base64Encode(bodyBytes),
        content_digest: digest,
        signature_input: `sig1=${params}`,
        signature: `sig1=:${base64Encode(signature)}:`,
      },
    },
  });
}
