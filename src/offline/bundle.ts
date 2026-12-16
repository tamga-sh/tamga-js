/**
 * The offline bundle (`.tamga`), docs/sdk.md §19.3: parsing, signature check and
 * shape check. Pure functions over text; no state, no clock.
 *
 * The order is the security property. Every failure up to and including the
 * signature check is the one {@link OfflineError.bundleInvalid} with one fixed
 * message, and nothing inside `enc` is decoded before a trusted key has vouched
 * for its bytes.
 */

import { constantTimeEqual } from "../checkout/claims.js";
import type { SigningKeySet } from "@tamga/sdk";
import { ML_DSA_87_SIGNATURE_LENGTH, SIGNING_CONTEXTS, verifyMlDsa87 } from "../crypto/mlDsa.js";
import { base64Decode, base64Encode } from "../internal/base64.js";
import { isCanonicalNonce } from "./request.js";
import { isCanonicalUuid, utf8 } from "./encoding.js";
import { OfflineError } from "./errors.js";

/** The armour of a bundle. */
export const OFFLINE_BUNDLE_BEGIN = "-----BEGIN TAMGA OFFLINE BUNDLE-----";
export const OFFLINE_BUNDLE_END = "-----END TAMGA OFFLINE BUNDLE-----";
/** The only `alg` a bundle may carry: the bundle itself is signed, not encrypted. */
export const OFFLINE_BUNDLE_ALG = "base64+ml-dsa-87";
/** A bundle text over this many bytes is refused before it is decoded. */
export const MAX_OFFLINE_BUNDLE_BYTES = 1024 * 1024;

/** `data.type` of a bundle's signed resource. */
const BUNDLE_TYPE = "offline-bundles";

/** The `{enc, sig, alg}` envelope after the signature check. */
export interface OfflineBundleEnvelope {
  /** The signed base64 text, exactly as transmitted. */
  readonly enc: string;
  /** The signature's base64 text, as transmitted. */
  readonly sig: string;
  /** `enc` decoded once by the envelope check, so the payload is not decoded a second time. */
  readonly encBytes: Uint8Array;
  readonly signature: Uint8Array;
}

/**
 * The canonical text of a bundle: the signed `enc` and `sig` re-armoured at 64
 * columns, with every unknown member and all unsigned whitespace dropped. This is
 * what is stored, so padding in an imported text cannot grow the state record.
 */
export function armourBundle(enc: string, sig: string): string {
  const body = base64Encode(utf8(JSON.stringify({ enc, sig, alg: OFFLINE_BUNDLE_ALG })));
  const lines: string[] = [];
  for (let i = 0; i < body.length; i += 64) lines.push(body.slice(i, i + 64));
  return `${OFFLINE_BUNDLE_BEGIN}\n${lines.join("\n")}\n${OFFLINE_BUNDLE_END}\n`;
}

/** What a bundle answers. */
export type OfflineBundleKind = "activate" | "renew";

/** The signed attributes of a bundle. */
export interface OfflineBundleAttributes {
  kind: OfflineBundleKind;
  account_id: string;
  product_id: string;
  license_id: string;
  machine_id: string;
  fingerprint: string;
  request_nonce: string;
  request_digest: string;
  license_file: string;
  machine_file: string;
}

/** The signed claims of a bundle. */
export interface OfflineBundleMeta {
  iat: number;
  exp?: number;
  jti: string;
  kid: string;
}

/** A bundle payload after the signature and shape checks. */
export interface OfflineBundlePayload {
  data: { type: "offline-bundles"; id: string; attributes: OfflineBundleAttributes };
  meta: OfflineBundleMeta;
}

const ASCII_WHITESPACE = /[ \t\r\n\f]/g;
const isAsciiWhitespace = (code: number): boolean => code === 0x20 || (code >= 0x09 && code <= 0x0d);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The text with ASCII whitespace stripped from both ends. Never alters the inside. */
export function trimBundleText(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && isAsciiWhitespace(text.charCodeAt(start))) start += 1;
  while (end > start && isAsciiWhitespace(text.charCodeAt(end - 1))) end -= 1;
  return text.slice(start, end);
}

/** Standard base64 that is exactly what the encoder would write for its bytes: no whitespace, zero padding bits. */
function decodeCanonicalBase64(text: string): Uint8Array | undefined {
  try {
    const bytes = base64Decode(text);
    return base64Encode(bytes) === text ? bytes : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Steps 1 and 2 of the import: parse the envelope, require `alg` exactly
 * `base64+ml-dsa-87`, and verify `sig` over the UTF-8 bytes of `enc` under the
 * `tamga/offline-bundle/v1` context against the key set. `liveOnly` restricts
 * the signer to live (`active`) keys: an import takes a fresh bundle, an
 * installed one may predate a rotation.
 *
 * Every failure, whatever its cause, throws the one fixed
 * {@link OfflineError.bundleInvalid}. Members the envelope does not know are
 * ignored: the signature covers `enc`, so a newer server may add one.
 */
export function verifyBundleEnvelope(text: unknown, keys: SigningKeySet, liveOnly: boolean): OfflineBundleEnvelope {
  const fail = (): never => {
    throw OfflineError.bundleInvalid();
  };
  if (typeof text !== "string" || text.length > MAX_OFFLINE_BUNDLE_BYTES) return fail();
  if (utf8(text).length > MAX_OFFLINE_BUNDLE_BYTES) return fail();
  const trimmed = trimBundleText(text);
  if (!trimmed.startsWith(OFFLINE_BUNDLE_BEGIN) || !trimmed.endsWith(OFFLINE_BUNDLE_END)) return fail();
  const body = trimmed
    .slice(OFFLINE_BUNDLE_BEGIN.length, trimmed.length - OFFLINE_BUNDLE_END.length)
    .replace(ASCII_WHITESPACE, "");
  let envelope: unknown;
  try {
    envelope = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(base64Decode(body)));
  } catch {
    return fail();
  }
  if (!isRecord(envelope)) return fail();
  const { enc, sig, alg } = envelope;
  if (alg !== OFFLINE_BUNDLE_ALG || typeof enc !== "string" || typeof sig !== "string") return fail();
  // Canonical only: whitespace or spare padding bits would let unsigned bytes ride in a stored bundle.
  const signature = decodeCanonicalBase64(sig);
  const encBytes = decodeCanonicalBase64(enc);
  if (signature === undefined || encBytes === undefined) return fail();
  if (signature.length !== ML_DSA_87_SIGNATURE_LENGTH) return fail();
  const message = utf8(enc);
  for (const keyId of keys.keyIds) {
    if (liveOnly && !keys.isLive(keyId)) continue;
    const publicKey = keys.find(keyId);
    if (publicKey !== undefined && verifyMlDsa87(message, signature, publicKey, SIGNING_CONTEXTS.offlineBundle)) {
      return { enc, sig, encBytes, signature };
    }
  }
  return fail();
}

function requireString(attributes: Record<string, unknown>, name: string): string {
  const value = attributes[name];
  if (typeof value !== "string" || value.length === 0) {
    throw OfflineError.bundleMalformed(`the bundle lacks ${name}`);
  }
  return value;
}

/**
 * Step 3 up to the device checks: decodes the signed `enc` and enforces what a
 * bundle must carry whatever the device (the shape rules the issuer applies,
 * checked again on read). Unknown members are tolerated. Only called on an
 * envelope whose signature verified.
 */
export function decodeBundlePayload(envelope: OfflineBundleEnvelope): OfflineBundlePayload {
  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(envelope.encBytes));
  } catch {
    throw OfflineError.bundleMalformed("the signed payload is not base64 of JSON");
  }
  if (!isRecord(raw) || !isRecord(raw.data) || !isRecord(raw.meta)) {
    throw OfflineError.bundleMalformed("the bundle carries no data and meta");
  }
  const { data, meta } = raw;
  if (data.type !== BUNDLE_TYPE) throw OfflineError.bundleMalformed("the signed resource is not an offline bundle");
  if (!isRecord(data.attributes)) throw OfflineError.bundleMalformed("the bundle carries no attributes");
  const attributes = data.attributes;

  const { iat, exp, jti, kid } = meta;
  if (typeof iat !== "number" || !Number.isSafeInteger(iat) || iat < 0) {
    throw OfflineError.bundleMalformed("the bundle's iat is not a non-negative integer");
  }
  if (exp !== undefined && exp !== null) {
    if (typeof exp !== "number" || !Number.isSafeInteger(exp) || exp <= iat) {
      throw OfflineError.bundleMalformed("the bundle's exp is not after its iat");
    }
  }
  if (typeof jti !== "string" || jti.length === 0) throw OfflineError.bundleMalformed("the bundle lacks a jti");
  if (typeof data.id !== "string" || !constantTimeEqual(data.id, jti)) {
    throw OfflineError.bundleMalformed("the bundle id is not its jti");
  }

  const kind = attributes.kind;
  if (kind !== "activate" && kind !== "renew") {
    throw OfflineError.bundleMalformed("a bundle answers activate or renew");
  }
  const nonce = requireString(attributes, "request_nonce");
  const digest = requireString(attributes, "request_digest");
  if (!isCanonicalNonce(nonce)) throw OfflineError.bundleMalformed("the request nonce is not canonical");
  if (!/^[0-9a-f]{64}$/.test(digest)) throw OfflineError.bundleMalformed("the request digest is not lower-case hex");
  const ids = ["account_id", "product_id", "license_id", "machine_id"] as const;
  for (const name of ids) {
    if (!isCanonicalUuid(requireString(attributes, name))) {
      throw OfflineError.bundleMalformed(`${name} is not a lower-case canonical UUID`);
    }
  }
  return {
    data: {
      type: BUNDLE_TYPE,
      id: data.id,
      attributes: {
        kind,
        account_id: attributes.account_id as string,
        product_id: attributes.product_id as string,
        license_id: attributes.license_id as string,
        machine_id: attributes.machine_id as string,
        fingerprint: requireString(attributes, "fingerprint"),
        request_nonce: nonce,
        request_digest: digest,
        license_file: requireString(attributes, "license_file"),
        machine_file: requireString(attributes, "machine_file"),
      },
    },
    meta: {
      iat,
      ...(typeof exp === "number" ? { exp } : {}),
      jti,
      kid: typeof kid === "string" ? kid : "",
    },
  };
}
