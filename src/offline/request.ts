/**
 * The activation request (`tor1`), docs/sdk.md §19.2.
 *
 * The text is `"tor1." + base64url_nopad(payload_json)`, at most 1536 bytes, and
 * the request digest is the SHA-256 of that text exactly as transmitted. The
 * payload's members are written **by hand, in wire order**: the server parses
 * by name, but the digest binds the bytes, and the cross-SDK vectors pin the
 * layout (`null` for an absent `license_id`/`machine_id`, an omitted `source`,
 * an omitted `machine` member, no escaping beyond what serde_json does).
 *
 * `JSON.stringify` writes a string the way the server's serde_json does (only
 * the quote, the backslash and the C0 controls are escaped, and U+2028/U+2029
 * stay raw); every string reaching it has been checked to be well-formed
 * Unicode, so it never writes a lone-surrogate escape.
 */

import { OfflineError } from "./errors.js";
import { base64UrlDecode, base64UrlEncode, isCanonicalUuid, sha256Hex, utf8 } from "./encoding.js";

/** What an offline request asks for. */
export type OfflineRequestKind = "activate" | "renew" | "deactivate";

/** The prefix of every request text. */
export const OFFLINE_REQUEST_PREFIX = "tor1.";
/** The longest request text, in bytes, so the page URL still fits a QR code at level M. */
export const MAX_OFFLINE_REQUEST_BYTES = 1536;
/** The length of a request nonce, in bytes before base64url. */
export const OFFLINE_NONCE_BYTES = 32;

const REQUEST_VERSION = 1;
const MAX_FINGERPRINT_BYTES = 255;
const MAX_TEXT_BYTES = 255;
const MAX_LABEL_BYTES = 64;
const MAX_SDK_BYTES = 64;
const MAX_CORES = 2 ** 31 - 1;
const MAX_I64 = 2n ** 63n - 1n;

/**
 * The optional description of this machine the console shows beside the seat.
 * Every member is optional (leave it out; never `null`). `memory` and `disk`
 * are **megabytes**, as in the online API; a `bigint` is accepted for values
 * beyond 2^53.
 */
export interface OfflineMachineInfo {
  name?: string;
  hostname?: string;
  platform?: string;
  cores?: number;
  memory?: number | bigint;
  disk?: number | bigint;
}

/** A built request, ready to be shown or saved. */
export interface OfflineRequest {
  /** What the request asks for. */
  readonly kind: OfflineRequestKind;
  /** `"tor1."` plus base64url of the payload, at most 1536 bytes. Its SHA-256 is the digest the bundle echoes. */
  readonly text: string;
  /** Lower-case hex SHA-256 of {@link text}. */
  readonly digest: string;
  /** `tamga-<kind>-<first 8 hex of SHA-256(fingerprint)>.req`. */
  readonly fileName: string;
  /** {@link text} plus one newline: the content of the `.req` file. */
  readonly fileBytes: Uint8Array;
  /**
   * The offline activation page with the request in the URL fragment, which
   * browsers never send to a server. Present only when a page base URL is
   * configured.
   */
  readonly url?: string;
}

/** The members of a request payload, before encoding. */
export interface OfflineRequestFields {
  kind: OfflineRequestKind;
  accountId: string;
  productId: string;
  licenseId: string | null;
  machineId: string | null;
  fingerprint: string;
  /** `fingerprint_meta.scheme`. */
  scheme: string;
  /** `fingerprint_meta.source`; omitted from the wire when `undefined`. */
  source?: string | undefined;
  machine?: OfflineMachineInfo | undefined;
  /** base64url without padding of 32 bytes. */
  nonce: string;
  /** Unix seconds. */
  iat: number;
  /** `"<sdk-name>/<version>"`. */
  sdk: string;
}

const KINDS: ReadonlySet<string> = new Set<OfflineRequestKind>(["activate", "renew", "deactivate"]);

/** UTF-8 byte length of a well-formed string. */
function byteLength(text: string): number {
  return utf8(text).length;
}

/** Whether `text` holds a lone surrogate, which has no UTF-8 encoding. */
export function hasLoneSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i++;
        continue;
      }
      return true;
    }
    if (unit >= 0xdc00 && unit <= 0xdfff) return true;
  }
  return false;
}

const FORBIDDEN_CATEGORIES = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const WHITESPACE_ONLY = /^\p{White_Space}+$/u;
const HAS_NON_WHITESPACE = /[^\p{White_Space}]/u;

/**
 * The free-text rule of §19.2: non-empty, within `maxBytes`, not whitespace
 * only (Unicode `White_Space`), and no character of the Unicode categories Cc,
 * Cf (bidi overrides, zero-width characters, U+FEFF, U+00AD), Zl or Zp.
 */
function checkFreeText(name: string, value: unknown, maxBytes: number): asserts value is string {
  if (typeof value !== "string") throw OfflineError.invalidRequest(`${name} must be a string`);
  if (hasLoneSurrogate(value)) throw OfflineError.invalidRequest(`${name} must be valid Unicode text`);
  // A UTF-16 unit is at least one byte: refuse an oversized text before encoding all of it.
  const bytes = value.length > maxBytes ? Infinity : byteLength(value);
  if (bytes < 1 || bytes > maxBytes) {
    throw OfflineError.invalidRequest(`${name} must be 1 to ${maxBytes} bytes of UTF-8`);
  }
  if (WHITESPACE_ONLY.test(value)) throw OfflineError.invalidRequest(`${name} must not be whitespace only`);
  if (FORBIDDEN_CATEGORIES.test(value)) {
    throw OfflineError.invalidRequest(`${name} must not contain control, format or separator characters`);
  }
}

function checkCount(name: string, value: unknown, max: number | bigint): string {
  if (typeof value === "bigint") {
    if (value < 0n || value > BigInt(max)) throw OfflineError.invalidRequest(`${name} is out of range`);
    return value.toString();
  }
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw OfflineError.invalidRequest(`${name} must be a non-negative integer`);
  }
  if (BigInt(value) > BigInt(max)) throw OfflineError.invalidRequest(`${name} is out of range`);
  return String(value);
}

/** The strict nonce shape: 43 base64url characters, canonical, decoding to exactly 32 bytes. */
export function isCanonicalNonce(nonce: unknown): nonce is string {
  return typeof nonce === "string" && base64UrlDecode(nonce)?.length === OFFLINE_NONCE_BYTES;
}

/**
 * Checks every member against the server's rules (§19.2) and throws
 * {@link OfflineError} (`invalid-request`) naming the first offending member.
 * The server refuses anything this refuses, so an SDK never mints a request the
 * page would turn away.
 */
export function validateOfflineRequestFields(f: OfflineRequestFields): void {
  if (!KINDS.has(f.kind)) throw OfflineError.invalidRequest("unknown request kind");
  if (f.kind === "activate") {
    if (f.machineId !== null) throw OfflineError.invalidRequest("an activate request carries no machine_id");
  } else if (f.licenseId === null || f.machineId === null) {
    throw OfflineError.invalidRequest(`a ${f.kind} request needs license_id and machine_id`);
  }
  const ids: readonly (readonly [string, string | null, boolean])[] = [
    ["account_id", f.accountId, false],
    ["product_id", f.productId, false],
    ["license_id", f.licenseId, true],
    ["machine_id", f.machineId, true],
  ];
  for (const [name, id, optional] of ids) {
    if ((id !== null || !optional) && !isCanonicalUuid(id)) {
      throw OfflineError.invalidRequest(`${name} must be a lower-case canonical UUID`);
    }
  }
  if (typeof f.fingerprint !== "string" || hasLoneSurrogate(f.fingerprint)) {
    throw OfflineError.invalidRequest("the fingerprint must be valid Unicode text");
  }
  const fingerprintBytes = byteLength(f.fingerprint);
  if (fingerprintBytes < 1 || fingerprintBytes > MAX_FINGERPRINT_BYTES) {
    throw OfflineError.invalidRequest(`the fingerprint must be 1 to ${MAX_FINGERPRINT_BYTES} bytes`);
  }
  if (f.fingerprint.includes("\u0000")) {
    throw OfflineError.invalidRequest("the fingerprint must not contain U+0000");
  }
  checkFreeText("fingerprint_meta.scheme", f.scheme, MAX_LABEL_BYTES);
  if (f.source !== undefined) checkFreeText("fingerprint_meta.source", f.source, MAX_LABEL_BYTES);
  if (!isCanonicalNonce(f.nonce)) {
    throw OfflineError.invalidRequest("the nonce must be 32 bytes, base64url without padding");
  }
  if (!Number.isSafeInteger(f.iat) || f.iat < 0) throw OfflineError.invalidRequest("iat must be a non-negative integer");
  checkFreeText("sdk", f.sdk, MAX_SDK_BYTES);
  const slash = f.sdk.indexOf("/");
  if (slash < 0 || !HAS_NON_WHITESPACE.test(f.sdk.slice(0, slash)) || !HAS_NON_WHITESPACE.test(f.sdk.slice(slash + 1))) {
    throw OfflineError.invalidRequest("sdk must be <name>/<version>");
  }
  const m = f.machine ?? {};
  for (const key of ["name", "hostname", "platform"] as const) {
    if (m[key] !== undefined) checkFreeText(`machine.${key}`, m[key], MAX_TEXT_BYTES);
  }
  if (m.cores !== undefined) checkCount("machine.cores", m.cores, MAX_CORES);
  if (m.memory !== undefined) checkCount("machine.memory", m.memory, MAX_I64);
  if (m.disk !== undefined) checkCount("machine.disk", m.disk, MAX_I64);
}

function str(value: string): string {
  return JSON.stringify(value);
}

function machineJson(m: OfflineMachineInfo | undefined): string {
  const parts: string[] = [];
  for (const key of ["name", "hostname", "platform"] as const) {
    const value = m?.[key];
    if (value !== undefined) parts.push(`"${key}":${str(value)}`);
  }
  for (const key of ["cores", "memory", "disk"] as const) {
    const value = m?.[key];
    if (value !== undefined) parts.push(`"${key}":${String(value)}`);
  }
  return `{${parts.join(",")}}`;
}

/** The payload JSON, members in wire order. Validates first. */
export function encodeOfflineRequestPayload(f: OfflineRequestFields): string {
  validateOfflineRequestFields(f);
  const nullable = (value: string | null): string => (value === null ? "null" : str(value));
  const meta = `{"scheme":${str(f.scheme)}${f.source === undefined ? "" : `,"source":${str(f.source)}`}}`;
  return (
    `{"v":${REQUEST_VERSION},"kind":${str(f.kind)},"account_id":${str(f.accountId)},` +
    `"product_id":${str(f.productId)},"license_id":${nullable(f.licenseId)},` +
    `"machine_id":${nullable(f.machineId)},"fingerprint":${str(f.fingerprint)},` +
    `"fingerprint_meta":${meta},"machine":${machineJson(f.machine)},` +
    `"nonce":${str(f.nonce)},"iat":${f.iat},"sdk":${str(f.sdk)}}`
  );
}

/** Encodes `f` into the `tor1` text and its digest. Throws `invalid-request` or `request-too-large`. */
export function encodeOfflineRequest(f: OfflineRequestFields): { text: string; digest: string } {
  const text = OFFLINE_REQUEST_PREFIX + base64UrlEncode(utf8(encodeOfflineRequestPayload(f)));
  if (text.length > MAX_OFFLINE_REQUEST_BYTES) throw OfflineError.requestTooLarge(text.length);
  return { text, digest: sha256Hex(text) };
}

/** A fresh nonce: 32 bytes from the platform CSPRNG, base64url without padding. */
export function newOfflineNonce(): string {
  return base64UrlEncode(globalThis.crypto.getRandomValues(new Uint8Array(OFFLINE_NONCE_BYTES)));
}

/**
 * Checks a page base URL (`https://console.example.com`) and drops trailing
 * slashes: http(s) only, no credentials, query or fragment.
 */
export function normalizePageBaseUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw OfflineError.config("pageBaseUrl is not a URL");
  }
  if (
    (url.protocol !== "https:" && url.protocol !== "http:") ||
    url.host === "" ||
    url.username !== "" ||
    url.password !== "" ||
    raw.includes("?") ||
    raw.includes("#")
  ) {
    throw OfflineError.config("pageBaseUrl must be an http(s) URL without credentials, query or fragment");
  }
  let end = raw.length;
  while (end > 0 && raw.charCodeAt(end - 1) === 0x2f) end -= 1;
  return raw.slice(0, end);
}

/**
 * The {@link OfflineRequest} of a request text, so one created before a restart
 * can be shown again byte for byte.
 */
export function requestFromText(
  kind: OfflineRequestKind,
  text: string,
  fingerprint: string,
  accountId: string,
  pageBaseUrl: string | undefined,
): OfflineRequest {
  const request: OfflineRequest = {
    kind,
    text,
    digest: sha256Hex(text),
    fileName: `tamga-${kind}-${sha256Hex(fingerprint).slice(0, 8)}.req`,
    fileBytes: utf8(`${text}\n`),
  };
  if (pageBaseUrl === undefined) return Object.freeze(request);
  return Object.freeze({ ...request, url: `${normalizePageBaseUrl(pageBaseUrl)}/${accountId}/activate#r=${text}` });
}
