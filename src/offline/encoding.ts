/**
 * Small encoders shared by the offline-activation modules. Not part of the
 * public API.
 */

import { sha256 } from "@noble/hashes/sha2.js";

import { base64Decode, base64Encode } from "../internal/base64.js";

const ENCODER = new TextEncoder();

/** UTF-8 bytes of `text`. */
export function utf8(text: string): Uint8Array {
  return ENCODER.encode(text);
}

/** Lower-case hex of `bytes`. */
export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

/** Lower-case hex SHA-256 of the UTF-8 bytes of `text`. */
export function sha256Hex(text: string): string {
  return toHex(sha256(utf8(text)));
}

/** base64url (RFC 4648 §5) without padding. */
export function base64UrlEncode(bytes: Uint8Array): string {
  return base64Encode(bytes).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

const BASE64URL_NO_PAD = /^[A-Za-z0-9_-]*$/;

/**
 * Strict base64url decode: no padding, no standard-alphabet characters, no
 * whitespace and no stray trailing bits (the encoding is canonical, so one byte
 * string has exactly one text). Returns `undefined` for anything else.
 */
export function base64UrlDecode(text: string): Uint8Array | undefined {
  if (!BASE64URL_NO_PAD.test(text) || text.length % 4 === 1) return undefined;
  const padded = text.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (text.length % 4)) % 4);
  let bytes: Uint8Array;
  try {
    bytes = base64Decode(padded);
  } catch {
    return undefined;
  }
  return base64UrlEncode(bytes) === text ? bytes : undefined;
}

/** Constant-time equality of two strings, compared as UTF-8 bytes. */
export { constantTimeEqual } from "../checkout/claims.js";

/** Whether `text` is a lower-case canonical hyphenated UUID (8-4-4-4-12). */
export function isCanonicalUuid(text: unknown): text is string {
  return typeof text === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(text);
}
