/**
 * Verification of signed validation responses (an RFC 9421 subset, ML-DSA-87
 * only).
 *
 * The three validate endpoints sign their reply when the request carries
 * `Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce="<nonce>"`. A signed
 * `2xx` reply keeps its status but replaces its body with the envelope
 *
 * ```json
 * {"meta":{"signed":{"body":"<b64>","content_digest":"sha-512=:…:","signature_input":"sig1=(…)…","signature":"sig1=:<b64>:"}}}
 * ```
 *
 * and sends no signature headers (a 4627-byte signature is too large for a
 * reverse proxy's default response-header buffer). `body` is the response the
 * endpoint would have sent unsigned; it is handed to the caller only after
 * every check below has passed. The parser is a strict match, not a general
 * structured-field or JSON parser: anything it does not recognise, an unknown
 * member or a duplicated key included, is a failure, so a relay cannot add an
 * unsigned `data` or `meta.valid` beside a genuine envelope.
 */

import { sha512 } from "@noble/hashes/sha2.js";

import type { SigningKeySet } from "../checkout/keySet.js";
import { ML_DSA_87_SIGNATURE_LENGTH, SIGNING_CONTEXTS, verifyMlDsa87 } from "../crypto/mlDsa.js";
import { ResponseSignatureError } from "../errors.js";
import { base64Decode, base64Encode } from "./base64.js";
import { getWebCrypto } from "./webcrypto.js";

/** Response-signature settings for a client. */
export interface ResponseSigningConfig {
  /**
   * Keys the signatures are checked against. Build it from keys compiled into
   * your application (`SigningKeySet.fromPublicKeys`); see
   * {@link import("../client.js").TamgaClient.getSigningKeySet}. Only the key
   * whose `kid` equals the signature's `keyid` is used, and only if the set
   * holds it as live ({@link SigningKeySet.isLive}): responses are always
   * signed with the active key.
   */
  keySet: SigningKeySet;
  /**
   * Fail with `RESPONSE_SIGNATURE_MISSING` when a validation response is not a
   * signed envelope. Default `false`, which passes an unsigned response through
   * unverified: set it to `true`, or a relay that simply strips the envelope
   * downgrades you silently.
   */
  require?: boolean;
  /** Replaces the nonce generator. For tests: nonces must be fresh in production. */
  generateNonce?: () => string | Promise<string>;
}

/** Maximum distance between the signature's `created` and the signed `ts`. */
const MAX_CREATED_SKEW_SECONDS = 60;

/** 4-component form: the reply to a request that carried no body. */
const SIGNATURE_INPUT_NO_BODY =
  /^sig1=\("@status" "content-digest" "@method";req "@path";req\);created=([0-9]{1,12});keyid="([0-9a-f]{16})";alg="ml-dsa-87";nonce="([A-Za-z0-9_-]{16,64})"$/;

/** 5-component form: the reply to a request with a body, which it binds. */
const SIGNATURE_INPUT_WITH_BODY =
  /^sig1=\("@status" "content-digest" "@method";req "@path";req "content-digest";req\);created=([0-9]{1,12});keyid="([0-9a-f]{16})";alg="ml-dsa-87";nonce="([A-Za-z0-9_-]{16,64})"$/;

const SIGNATURE_PATTERN = /^sig1=:([A-Za-z0-9+/]+={0,2}):$/;

const NONCE_BYTES = 24;

/** 24 CSPRNG bytes as unpadded base64url — 32 characters. */
export async function generateNonce(): Promise<string> {
  const bytes = new Uint8Array(NONCE_BYTES);
  (await getWebCrypto()).getRandomValues(bytes);
  return base64Encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** The `Tamga-Accept-Signature` header value for `nonce`. */
export function acceptSignatureHeader(nonce: string): string {
  return `algorithm="ml-dsa-87"; nonce="${nonce}"`;
}

/** `/v1/...` out of a request pathname, so a path-prefixing proxy still matches. */
export function signedPath(pathname: string): string {
  const index = pathname.indexOf("/v1/");
  return index < 0 ? pathname : pathname.slice(index);
}

/** The four members of `meta.signed`. */
export interface SignedEnvelope {
  body: string;
  content_digest: string;
  signature_input: string;
  signature: string;
}

const ENVELOPE_FIELDS: readonly (keyof SignedEnvelope)[] = [
  "body",
  "content_digest",
  "signature_input",
  "signature",
];

/**
 * A strict reader for exactly `{"meta":{"signed":{four strings}}}`: objects and
 * strings only, every member required and named, no duplicate keys. `JSON.parse`
 * cannot be used for this because it keeps the last of two duplicated keys
 * without saying so.
 *
 * It only ever sees text that `JSON.parse` has already accepted whole (see
 * {@link verifyResponseSignature}), so trailing data after the closing brace
 * has been refused before it gets here and is not checked again.
 */
class EnvelopeReader {
  private pos = 0;

  constructor(private readonly text: string) {}

  read(): SignedEnvelope {
    const top = this.object(["meta"], (name) => (name === "meta" ? this.metaObject() : undefined));
    return top.meta as SignedEnvelope;
  }

  private metaObject(): SignedEnvelope {
    const meta = this.object(["signed"], () => this.signedObject());
    return meta.signed as SignedEnvelope;
  }

  private signedObject(): SignedEnvelope {
    return this.object(ENVELOPE_FIELDS, () => this.string()) as unknown as SignedEnvelope;
  }

  private object(
    names: readonly string[],
    value: (name: string) => unknown,
  ): Record<string, unknown> {
    const result: Record<string, unknown> = {};
    const seen = new Set<string>();
    this.expect("{");
    this.whitespace();
    if (this.peek() === "}") this.fail("an envelope object is empty");
    for (;;) {
      this.whitespace();
      const name = this.string();
      if (!names.includes(name)) this.fail(`unexpected member ${JSON.stringify(name)}`);
      if (seen.has(name)) this.fail(`duplicated member ${JSON.stringify(name)}`);
      seen.add(name);
      this.whitespace();
      this.expect(":");
      this.whitespace();
      result[name] = value(name);
      this.whitespace();
      if (this.peek() === ",") {
        this.pos++;
        continue;
      }
      this.expect("}");
      break;
    }
    if (seen.size !== names.length) this.fail("an envelope member is missing");
    return result;
  }

  private string(): string {
    if (this.peek() !== '"') this.fail("expected a string");
    const start = this.pos;
    this.pos++;
    while (this.pos < this.text.length) {
      const ch = this.text[this.pos];
      if (ch === "\\") {
        this.pos += 2;
        continue;
      }
      this.pos++;
      if (ch === '"') {
        try {
          return JSON.parse(this.text.slice(start, this.pos)) as string;
        } catch {
          this.fail("malformed string");
        }
      }
    }
    return this.fail("unterminated string");
  }

  private whitespace(): void {
    while (this.pos < this.text.length && " \t\n\r".includes(this.text[this.pos] as string)) this.pos++;
  }

  private peek(): string | undefined {
    return this.text[this.pos];
  }

  private expect(ch: string): void {
    if (this.peek() !== ch) this.fail(`expected ${JSON.stringify(ch)}`);
    this.pos++;
  }

  private fail(reason: string): never {
    throw ResponseSignatureError.invalid(`the body is not the signed envelope: ${reason}`);
  }
}

/** Whether a parsed body carries `meta.signed` at all, i.e. claims to be signed. */
function claimsToBeSigned(body: unknown): boolean {
  if (typeof body !== "object" || body === null || Array.isArray(body)) return false;
  const meta = (body as { meta?: unknown }).meta;
  return typeof meta === "object" && meta !== null && Object.hasOwn(meta, "signed");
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

function decodeStrictBase64(value: string, what: string): Uint8Array {
  if (value !== value.trim()) throw ResponseSignatureError.invalid(`${what} is not valid base64`);
  try {
    return base64Decode(value);
  } catch {
    throw ResponseSignatureError.invalid(`${what} is not valid base64`);
  }
}

export interface SignedResponse {
  status: number;
  /** The response body text, after any transport decompression. */
  text: string;
  method: string;
  /** The request URL's pathname, exactly as it went on the wire. */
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
 * Verifies `response` per the contract (sdk.md §2a) and returns the decoded
 * inner body text — the response the endpoint would have sent unsigned.
 *
 * Returns `undefined` when the body does not claim to be signed (it has no
 * `meta.signed`) and none is required: the caller then uses the body as it
 * came, unverified. Throws {@link ResponseSignatureError} `missing` when a
 * signature is required and absent, and `invalid` for every other failure; a
 * failure never yields the unverified body. The local clock is never read.
 */
export function verifyResponseSignature(
  response: SignedResponse,
  config: ResponseSigningConfig,
): string | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(response.text);
  } catch {
    parsed = undefined;
  }
  if (!claimsToBeSigned(parsed)) {
    if (config.require === true) throw ResponseSignatureError.missing();
    return undefined;
  }

  // 1. Strict shape, then the original body.
  const envelope = new EnvelopeReader(response.text).read();
  const bodyBytes = decodeStrictBase64(envelope.body, "body");

  // 2. The form is chosen by what was sent. The other form — in particular a
  // 4-component reply to a request that had a body — is a downgrade.
  const sentBody = response.requestBody !== undefined && response.requestBody.length > 0;
  const input = (sentBody ? SIGNATURE_INPUT_WITH_BODY : SIGNATURE_INPUT_NO_BODY).exec(
    envelope.signature_input,
  );
  if (input === null) throw ResponseSignatureError.invalid("signature_input is not in the expected form");
  const [, createdText, keyId, nonce] = input as unknown as [string, string, string, string];

  // 3.
  if (nonce !== response.nonce) {
    throw ResponseSignatureError.invalid("nonce does not match this request");
  }

  // 4.
  const expectedDigest = `sha-512=:${base64Encode(sha512(bodyBytes))}:`;
  if (envelope.content_digest !== expectedDigest) {
    throw ResponseSignatureError.invalid("content_digest does not match the body");
  }

  // 5. Built from this SDK's own request, never from the response.
  const base = [
    `"@status": ${response.status}`,
    `"content-digest": ${envelope.content_digest}`,
    `"@method";req: ${response.method.toUpperCase()}`,
    `"@path";req: ${signedPath(response.pathname)}`,
    ...(sentBody
      ? [`"content-digest";req: sha-512=:${base64Encode(sha512(response.requestBody as Uint8Array))}:`]
      : []),
    `"@signature-params": ${envelope.signature_input.slice("sig1=".length)}`,
  ].join("\n");

  // 6. The `keyid` key and no other, and only a live one: a response is
  // live and always signed with the active key, while trying every key would
  // let a verdict signed with a retired key that is still in the set pass
  // forever. `keyId` matched [0-9a-f]{16} above, so it is safe to echo.
  const signatureMatch = SIGNATURE_PATTERN.exec(envelope.signature);
  if (signatureMatch === null) throw ResponseSignatureError.invalid("signature is not in the expected form");
  const signatureBytes = decodeStrictBase64(signatureMatch[1] as string, "signature");
  if (signatureBytes.length !== ML_DSA_87_SIGNATURE_LENGTH) {
    throw ResponseSignatureError.invalid("signature has the wrong length");
  }
  const key = config.keySet.find(keyId);
  if (key === undefined) {
    throw ResponseSignatureError.invalid(`the key set holds no key with kid ${keyId}`);
  }
  if (!config.keySet.isLive(keyId)) {
    throw ResponseSignatureError.invalid(
      `the key with kid ${keyId} is not live (not published as active, or pinned as retired); responses are signed with the active key`,
    );
  }
  const message = new TextEncoder().encode(base);
  if (!verifyMlDsa87(message, signatureBytes, key, SIGNING_CONTEXTS.validationResponse)) {
    throw ResponseSignatureError.invalid("signature does not verify");
  }

  // 7. Both values are signed, so the local clock is not involved.
  let bodyText: string;
  let body: unknown;
  try {
    bodyText = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bodyBytes);
    body = JSON.parse(bodyText);
  } catch {
    throw ResponseSignatureError.invalid("the signed body is not JSON");
  }
  const signedAt = bodyTimestamp(body);
  if (signedAt === undefined) {
    throw ResponseSignatureError.invalid("the signed body carries no timestamp");
  }
  if (Math.abs(Number(createdText) - signedAt) > MAX_CREATED_SKEW_SECONDS) {
    throw ResponseSignatureError.invalid("signature time is not within 60 s of the response timestamp");
  }
  return bodyText;
}
