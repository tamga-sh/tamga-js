/**
 * The shared request vectors (`test/fixtures/offline/offline-request-v1.json`).
 *
 * A request built from a vector's `inputs` is byte-equal to its `text` (A13),
 * and the request digest is the vector's `digest`. The invalid vectors are wire
 * texts that a hand-made request could carry; for those whose fault is a
 * member of the payload, building the same members must be refused here too.
 */

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { OfflineError } from "../src/offline/errors.js";
import { base64UrlDecode } from "../src/offline/encoding.js";
import {
  encodeOfflineRequest,
  MAX_OFFLINE_REQUEST_BYTES,
  type OfflineMachineInfo,
  type OfflineRequestFields,
} from "../src/offline/request.js";

interface VectorCase {
  name: string;
  text: string;
  digest?: string;
  inputs?: Record<string, unknown>;
  decoded?: Record<string, unknown>;
  build_exact?: boolean;
  expect: string;
}

/** Parses JSON, keeping an integer beyond 2^53 as a bigint (the vectors carry 2^63 - 1). */
function parseKeepingBigInts(text: string): unknown {
  return JSON.parse(text, (_key, value, context: { source?: string } = {}) =>
    typeof value === "number" && !Number.isSafeInteger(value) && Number.isInteger(value) && context.source !== undefined
      ? BigInt(context.source)
      : value,
  );
}

const file = parseKeepingBigInts(
  readFileSync(fileURLToPath(new URL("./fixtures/offline/offline-request-v1.json", import.meta.url)), "utf8"),
) as { cases: VectorCase[]; max_text_bytes: number };

const ok = file.cases.filter((c) => c.expect === "ok");
const invalid = file.cases.filter((c) => c.expect !== "ok");

/** The builder's fields for a decoded payload, whatever its shape (missing members become `undefined`). */
function fieldsOf(p: Record<string, unknown>): OfflineRequestFields {
  const meta = (p.fingerprint_meta ?? {}) as Record<string, unknown>;
  return {
    kind: p.kind as OfflineRequestFields["kind"],
    accountId: p.account_id as string,
    productId: p.product_id as string,
    licenseId: (p.license_id ?? null) as string | null,
    machineId: (p.machine_id ?? null) as string | null,
    fingerprint: p.fingerprint as string,
    scheme: meta.scheme as string,
    ...(typeof meta.source === "string" ? { source: meta.source } : {}),
    machine: (p.machine ?? {}) as OfflineMachineInfo,
    nonce: p.nonce as string,
    iat: p.iat as number,
    sdk: p.sdk as string,
  };
}

function decodeText(text: string): Record<string, unknown> | undefined {
  if (!text.startsWith("tor1.")) return undefined;
  const bytes = base64UrlDecode(text.slice(5));
  if (bytes === undefined) return undefined;
  try {
    const parsed: unknown = parseKeepingBigInts(new TextDecoder().decode(bytes));
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

describe("the vector file", () => {
  it("is the 1536-byte format and carries both kinds of case", () => {
    expect(file.max_text_bytes).toBe(MAX_OFFLINE_REQUEST_BYTES);
    expect(ok.length).toBeGreaterThanOrEqual(13);
    expect(invalid.length).toBeGreaterThanOrEqual(50);
  });
});

describe("valid request vectors", () => {
  describe.each(ok.filter((c) => c.build_exact === true))("$name", (c) => {
    it("is built byte for byte from its inputs, with the vector's digest", () => {
      const built = encodeOfflineRequest(fieldsOf(c.inputs as Record<string, unknown>));
      expect(built.text).toBe(c.text);
      expect(built.digest).toBe(c.digest);
    });
  });

  describe.each(ok.filter((c) => c.build_exact === false && c.name !== "valid_upper_case_uuid"))("$name", (c) => {
    it("is built to the same members, escaped the server's way rather than the vector's", () => {
      const built = encodeOfflineRequest(fieldsOf(c.inputs as Record<string, unknown>));
      expect(decodeText(built.text)).toEqual(c.decoded ?? c.inputs);
      expect(new TextEncoder().encode(built.text).length).toBeLessThanOrEqual(MAX_OFFLINE_REQUEST_BYTES);
    });
  });

  it("refuses an upper-case id instead of sending it (an SDK emits lower case)", () => {
    const c = ok.find((v) => v.name === "valid_upper_case_uuid");
    expect(() => encodeOfflineRequest(fieldsOf(c?.inputs as Record<string, unknown>))).toThrow(OfflineError);
  });

  it("covers the vector at exactly 1536 bytes", () => {
    const c = ok.find((v) => v.name === "valid_text_of_exactly_1536_bytes");
    expect(c?.text.length).toBe(MAX_OFFLINE_REQUEST_BYTES);
  });

  it("covers a fingerprint of 255 two-byte characters in one build", () => {
    const c = ok.find((v) => v.name === "valid_fingerprint_255_bytes_of_two_byte_characters");
    expect(c).toBeDefined();
    const fields = fieldsOf(c?.inputs as Record<string, unknown>);
    expect(new TextEncoder().encode(fields.fingerprint).length).toBeLessThanOrEqual(255);
    expect(decodeText(encodeOfflineRequest(fields).text)).toEqual(c?.decoded ?? c?.inputs);
  });
});

/**
 * The invalid vectors whose fault is a member of the payload, so building those
 * members must be refused. The rest are about the wire text (prefix, padding,
 * size, JSON shape, duplicate or unknown members, `null`s) and cannot arise from
 * the builder.
 */
const BUILDER_REFUSES: ReadonlyArray<readonly [string, RegExp]> = [
  ["activate_with_machine_id", /activate request carries no machine_id/],
  ["renew_without_machine_id", /needs license_id and machine_id/],
  ["renew_without_license_id", /needs license_id and machine_id/],
  ["empty_fingerprint", /fingerprint must be 1 to 255 bytes/],
  ["fingerprint_256_bytes", /fingerprint must be 1 to 255 bytes/],
  ["fingerprint_256_bytes_of_two_byte_characters", /fingerprint must be 1 to 255 bytes/],
  ["fingerprint_contains_nul", /fingerprint must not contain U\+0000/],
  ["sdk_65_bytes", /sdk must be 1 to 64 bytes/],
  ["sdk_without_version", /sdk must be <name>\/<version>/],
  ["sdk_with_empty_name", /sdk must be <name>\/<version>/],
  ["sdk_with_empty_version", /sdk must be <name>\/<version>/],
  ["sdk_with_blank_name", /sdk must be <name>\/<version>/],
  ["sdk_with_blank_version", /sdk must be <name>\/<version>/],
  ["sdk_with_byte_order_mark", /sdk must not contain control, format or separator/],
  ["machine_name_control_character", /machine\.name must not contain control/],
  ["machine_name_newline", /machine\.name must not contain control/],
  ["machine_hostname_zero_width_space", /machine\.hostname must not contain control/],
  ["machine_platform_bidi_override", /machine\.platform must not contain control/],
  ["machine_name_line_separator", /machine\.name must not contain control/],
  ["machine_name_paragraph_separator", /machine\.name must not contain control/],
  ["machine_name_soft_hyphen", /machine\.name must not contain control/],
  ["machine_name_whitespace_only", /machine\.name must not be whitespace only/],
  ["machine_name_no_break_space_only", /machine\.name must not be whitespace only/],
  ["fingerprint_meta_scheme_zero_width", /fingerprint_meta\.scheme must not contain control/],
  ["nonce_31_bytes", /nonce must be 32 bytes/],
  ["nonce_33_bytes", /nonce must be 32 bytes/],
  ["nonce_padded", /nonce must be 32 bytes/],
  ["nonce_non_zero_trailing_bits", /nonce must be 32 bytes/],
  ["machine_cores_2_pow_31", /machine\.cores is out of range/],
  ["machine_memory_2_pow_63", /machine\.memory is out of range/],
  ["machine_cores_negative", /machine\.cores must be a non-negative integer/],
  ["account_id_braced", /account_id must be a lower-case canonical UUID/],
  ["account_id_without_hyphens", /account_id must be a lower-case canonical UUID/],
  ["account_id_urn", /account_id must be a lower-case canonical UUID/],
];

describe("invalid request vectors", () => {
  it("every one is named in the file", () => {
    const names = new Set(invalid.map((c) => c.name));
    for (const [name] of BUILDER_REFUSES) expect(names.has(name), name).toBe(true);
  });

  it.each(BUILDER_REFUSES)("%s is refused when built from the same members", (name, reason) => {
    const c = invalid.find((v) => v.name === name) as VectorCase;
    const payload = decodeText(c.text);
    expect(payload, "the vector text decodes").toBeDefined();
    const attempt = (): unknown => encodeOfflineRequest(fieldsOf(payload as Record<string, unknown>));
    expect(attempt).toThrow(OfflineError);
    expect(attempt).toThrow(reason);
  });
});
