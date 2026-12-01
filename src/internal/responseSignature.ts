/**
 * Verification of signed validation responses (an RFC 9421 subset, Ed25519
 * only).
 *
 * The three validate endpoints sign their reply when the request carries
 * `Tamga-Accept-Signature: algorithm="ed25519"; nonce="<nonce>"`. The server
 * answers with `Content-Digest`, `Signature-Input` and `Signature` in one exact
 * canonical form, which is why this parser is a strict match and not a general
 * structured-field parser: anything it does not recognise is a failure.
 */

import { sha256 } from "@noble/hashes/sha2.js";

import { findVerifyingKey, type SigningKeySet } from "../checkout/keySet.js";
import { verifyEd25519 } from "../crypto/ed25519.js";
import { ResponseSignatureError } from "../errors.js";
import { base64Decode, base64Encode } from "./base64.js";
import { getWebCrypto } from "./webcrypto.js";

/** Response-signature settings for a client. */
export interface ResponseSigningConfig {
  /**
   * Keys the signatures are checked against. Build it from keys compiled into
   * your application (`SigningKeySet.fromPublicKeys`); see
   * {@link import("../client.js").TamgaClient.getSigningKeySet}.
   */
  keySet: SigningKeySet;
  /**
   * Fail with `RESPONSE_SIGNATURE_MISSING` when a validation response carries
   * no signature. Default `false`, which passes an unsigned response through
   * unverified: set it to `true`, or a server that simply drops the headers
   * downgrades you silently.
   */
  require?: boolean;
  /** Replaces the nonce generator. For tests: nonces must be fresh in production. */
  generateNonce?: () => string | Promise<string>;
}

/** Maximum distance between the signature's `created` and the signed `meta.ts`. */
const MAX_CREATED_SKEW_SECONDS = 60;

/** 4-component form: the reply to a request that carried no body. */
const SIGNATURE_INPUT_NO_BODY =
  /^sig1=\("@status" "content-digest" "@method";req "@path";req\);created=(\d{1,12});keyid="([0-9a-f]{16})";alg="ed25519";nonce="([A-Za-z0-9_-]{16,64})"$/;

/** 5-component form: the reply to a request with a body, which it binds. */
const SIGNATURE_INPUT_WITH_BODY =
  /^sig1=\("@status" "content-digest" "@method";req "@path";req "content-digest";req\);created=(\d{1,12});keyid="([0-9a-f]{16})";alg="ed25519";nonce="([A-Za-z0-9_-]{16,64})"$/;

const SIGNATURE_PATTERN = /^sig1=:([A-Za-z0-9+/]+={0,2}):$/;

const NONCE_BYTES = 24;
const ED25519_SIGNATURE_LENGTH = 64;

/**
 * 24 CSPRNG bytes as unpadded base64url — 32 characters. Async because Node 18
 * has no `globalThis.crypto`; see `getWebCrypto`.
 */
export async function generateNonce(): Promise<string> {
  const bytes = new Uint8Array(NONCE_BYTES);
  (await getWebCrypto()).getRandomValues(bytes);
  return base64Encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** The `Tamga-Accept-Signature` header value for `nonce`. */
export function acceptSignatureHeader(nonce: string): string {
  return `algorithm="ed25519"; nonce="${nonce}"`;
}

/** `/v1/...` out of a request pathname, so a path-prefixing proxy still matches. */
export function signedPath(pathname: string): string {
  const index = pathname.indexOf("/v1/");
  return index < 0 ? pathname : pathname.slice(index);
}

/** The `meta.ts` (or flat `ts`, for quick-validate) of a response body, in Unix seconds. */
function bodyTimestamp(body: unknown): number | undefined {
  if (typeof body !== "object" || body === null) return undefined;
  const meta = (body as { meta?: unknown }).meta;
  const ts =
    typeof meta === "object" && meta !== null
      ? (meta as { ts?: unknown }).ts
      : (body as { ts?: unknown }).ts;
  if (typeof ts !== "string") return undefined;
  const millis = Date.parse(ts);
  return Number.isNaN(millis) ? undefined : millis / 1000;
}

export interface SignedResponse {
  status: number;
  headers: Headers;
  /** The raw body bytes, exactly as received. */
  bytes: Uint8Array;
  method: string;
  /** The request URL's pathname. */
  pathname: string;
  /** The nonce this request sent. */
  nonce: string;
  /**
   * The exact request body bytes the SDK put on the wire, or `undefined` /
   * empty when it sent none. This — never anything in the response — decides
   * which form is expected and supplies the `"content-digest";req` line.
   */
  requestBody?: Uint8Array | undefined;
}

/**
 * Verifies `response` per the contract, or throws
 * {@link ResponseSignatureError} (`missing` when `require` is set and there is
 * no signature at all, `invalid` for every other failure).
 *
 * Returns `false` when the response carries no signature and none is required:
 * the caller then passes it through unverified. The local clock is never read.
 */
export function verifyResponseSignature(
  response: SignedResponse,
  config: ResponseSigningConfig,
): boolean {
  const signatureInput = response.headers.get("Signature-Input");
  const signature = response.headers.get("Signature");
  const contentDigest = response.headers.get("Content-Digest");

  if (signatureInput === null && signature === null && contentDigest === null) {
    if (config.require === true) throw ResponseSignatureError.missing();
    return false;
  }
  if (signatureInput === null || signature === null || contentDigest === null) {
    throw ResponseSignatureError.invalid("a signature header is missing");
  }

  // A signed reply carries no content-coding: the digest is over the bytes the
  // server sent. A coded reply (whose wire bytes `fetch` may already have
  // decompressed before we see them) cannot be checked against that digest, so
  // it is refused rather than hashed as something it is not.
  const coding = (response.headers.get("Content-Encoding") ?? "").trim().toLowerCase();
  if (coding !== "" && coding !== "identity") {
    throw ResponseSignatureError.invalid("the reply is content-coded, so its digest cannot be checked");
  }

  // 1. The form is chosen by what was sent. The other form — in particular a
  // 4-component reply to a request that had a body — is a downgrade.
  const sentBody = response.requestBody !== undefined && response.requestBody.length > 0;
  const input = (sentBody ? SIGNATURE_INPUT_WITH_BODY : SIGNATURE_INPUT_NO_BODY).exec(signatureInput);
  if (input === null) throw ResponseSignatureError.invalid("Signature-Input is not in the expected form");
  const [, createdText, keyId, nonce] = input as unknown as [string, string, string, string];

  if (nonce !== response.nonce) {
    throw ResponseSignatureError.invalid("nonce does not match this request");
  }

  const expectedDigest = `sha-256=:${base64Encode(sha256(response.bytes))}:`;
  if (contentDigest !== expectedDigest) {
    throw ResponseSignatureError.invalid("Content-Digest does not match the body");
  }

  const signatureMatch = SIGNATURE_PATTERN.exec(signature);
  if (signatureMatch === null) throw ResponseSignatureError.invalid("Signature is not in the expected form");
  let signatureBytes: Uint8Array;
  try {
    signatureBytes = base64Decode(signatureMatch[1] as string);
  } catch {
    throw ResponseSignatureError.invalid("Signature is not valid base64");
  }
  if (signatureBytes.length !== ED25519_SIGNATURE_LENGTH) {
    throw ResponseSignatureError.invalid("Signature has the wrong length");
  }

  const params = signatureInput.slice("sig1=".length);
  // 4. Built from this SDK's own request, never from the response: the request
  // digest is recomputed from the bytes that were sent and is not a header.
  const base = [
    `"@status": ${response.status}`,
    `"content-digest": ${contentDigest}`,
    `"@method";req: ${response.method.toUpperCase()}`,
    `"@path";req: ${signedPath(response.pathname)}`,
    ...(sentBody
      ? [`"content-digest";req: sha-256=:${base64Encode(sha256(response.requestBody as Uint8Array))}:`]
      : []),
    `"@signature-params": ${params}`,
  ].join("\n");
  const message = new TextEncoder().encode(base);
  // The `keyid` names the likely key; every other held key is still tried,
  // so a stale label cannot lock out a genuine signature.
  const named = config.keySet.find(keyId);
  const verified =
    (named !== undefined && verifyEd25519(message, signatureBytes, named)) ||
    findVerifyingKey(config.keySet, message, signatureBytes) !== undefined;
  if (!verified) {
    throw ResponseSignatureError.invalid("signature does not verify against any key in the key set");
  }

  let body: unknown;
  try {
    body = JSON.parse(new TextDecoder().decode(response.bytes));
  } catch {
    throw ResponseSignatureError.invalid("body is not JSON");
  }
  const signedAt = bodyTimestamp(body);
  if (signedAt === undefined) {
    throw ResponseSignatureError.invalid("body carries no signed timestamp");
  }
  if (Math.abs(Number(createdText) - signedAt) > MAX_CREATED_SKEW_SECONDS) {
    throw ResponseSignatureError.invalid("signature time is not within 60 s of the response timestamp");
  }
  return true;
}
