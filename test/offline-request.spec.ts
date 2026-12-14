import { describe, expect, it } from "vitest";

import { OfflineError } from "../src/offline/errors.js";
import {
  encodeOfflineRequest,
  hasLoneSurrogate,
  isCanonicalNonce,
  newOfflineNonce,
  normalizePageBaseUrl,
  requestFromText,
  type OfflineRequestFields,
} from "../src/offline/request.js";

const BASE: OfflineRequestFields = {
  kind: "activate",
  accountId: "01936f3e-0000-7000-8000-00000000a001",
  productId: "01936f3e-0000-7000-8000-00000000d001",
  licenseId: null,
  machineId: null,
  fingerprint: "fp-0001",
  scheme: "custom",
  nonce: "lYP3uVvmU9al0yT9aa_yUaYwokQp-qQKaDE1QcxuiWA",
  iat: 1_796_000_000,
  sdk: "tamga-js/1.2.3",
};

function decode(text: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(text.slice(5), "base64url").toString("utf8")) as Record<string, unknown>;
}

describe("the request payload", () => {
  it("writes its members in wire order, null ids, and no source for a scheme without one", () => {
    const { text } = encodeOfflineRequest(BASE);
    expect(Object.keys(decode(text))).toEqual([
      "v", "kind", "account_id", "product_id", "license_id", "machine_id", "fingerprint",
      "fingerprint_meta", "machine", "nonce", "iat", "sdk",
    ]);
    const payload = decode(text);
    expect(payload.license_id).toBeNull();
    expect(payload.machine_id).toBeNull();
    expect(payload.fingerprint_meta).toEqual({ scheme: "custom" });
    expect(payload.machine).toEqual({});
  });

  it("writes the source when there is one and never a strength", () => {
    const payload = decode(encodeOfflineRequest({ ...BASE, scheme: "tamga-hw-v1", source: "smbios-system-uuid" }).text);
    expect(payload.fingerprint_meta).toEqual({ scheme: "tamga-hw-v1", source: "smbios-system-uuid" });
  });

  it("orders the machine members name, hostname, platform, cores, memory, disk and omits what is unset", () => {
    const { text } = encodeOfflineRequest({
      ...BASE,
      machine: { disk: 5, cores: 0, name: "n", platform: "linux" },
    });
    expect(Buffer.from(text.slice(5), "base64url").toString()).toContain('"machine":{"name":"n","platform":"linux","cores":0,"disk":5}');
  });

  it("writes U+2028 raw and escapes the quote, the backslash and C0 controls the way serde_json does", () => {
    const { text } = encodeOfflineRequest({ ...BASE, fingerprint: 'a"b\\c\u0001d e\u007f' });
    expect(Buffer.from(text.slice(5), "base64url").toString()).toContain('"fingerprint":"a\\"b\\\\c\\u0001d e\u007f"');
  });

  it("encodes a number beyond 2^53 given as a bigint exactly", () => {
    const { text } = encodeOfflineRequest({ ...BASE, machine: { memory: 9_223_372_036_854_775_807n } });
    expect(Buffer.from(text.slice(5), "base64url").toString()).toContain('"memory":9223372036854775807');
  });

  it("digests the text it returns", () => {
    const { text, digest } = encodeOfflineRequest(BASE);
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
    expect(requestFromText("activate", text, BASE.fingerprint, BASE.accountId, undefined).digest).toBe(digest);
  });
});

describe("refusals", () => {
  const cases: ReadonlyArray<readonly [string, Partial<OfflineRequestFields>, RegExp]> = [
    ["a lone high surrogate in the fingerprint", { fingerprint: "a\ud800b" }, /valid Unicode/],
    ["a lone low surrogate in the machine name", { machine: { name: "a\udc00" } }, /valid Unicode/],
    ["an empty machine name", { machine: { name: "" } }, /1 to 255 bytes/],
    ["a non-integer core count", { machine: { cores: 1.5 } }, /non-negative integer/],
    ["a negative memory", { machine: { memory: -1 } }, /non-negative integer/],
    ["a negative bigint disk", { machine: { disk: -1n } }, /out of range/],
    ["a non-string machine platform", { machine: { platform: 5 as unknown as string } }, /must be a string/],
    ["an unknown kind", { kind: "install" as never }, /unknown request kind/],
    ["an empty scheme", { scheme: "" }, /scheme/],
    ["a source with a zero-width space", { source: "a​b" }, /source/],
    ["a negative iat", { iat: -1 }, /iat/],
    ["a fractional iat", { iat: 1.5 }, /iat/],
    ["a renew without ids", { kind: "renew" }, /needs license_id and machine_id/],
    ["an upper-case licence id", { licenseId: "01936F3E-0000-7000-8000-00000000B001" }, /license_id/],
  ];

  it.each(cases)("refuses %s", (_name, patch, reason) => {
    const attempt = (): unknown => encodeOfflineRequest({ ...BASE, ...patch });
    expect(attempt).toThrow(OfflineError);
    expect(attempt).toThrow(reason);
  });

  it("accepts the fingerprint of exactly 255 bytes and refuses 256", () => {
    expect(() => encodeOfflineRequest({ ...BASE, fingerprint: "a".repeat(255) })).not.toThrow();
    expect(() => encodeOfflineRequest({ ...BASE, fingerprint: "a".repeat(256) })).toThrow(OfflineError);
  });

  it("reports a request over 1536 bytes as OFFLINE_REQUEST_TOO_LARGE", () => {
    const big = { ...BASE, machine: { name: "n".repeat(255), hostname: "h".repeat(255), platform: "p".repeat(255) }, fingerprint: "f".repeat(255) };
    try {
      encodeOfflineRequest(big);
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(OfflineError);
      expect((error as OfflineError).code).toBe("OFFLINE_REQUEST_TOO_LARGE");
    }
  });

  it("never echoes a value in its message", () => {
    try {
      encodeOfflineRequest({ ...BASE, fingerprint: "SECRET-FINGERPRINT\u0000" });
      expect.unreachable();
    } catch (error) {
      expect((error as Error).message).not.toContain("SECRET");
    }
  });
});

describe("hasLoneSurrogate", () => {
  it("passes a valid pair and flags either half alone", () => {
    expect(hasLoneSurrogate("\u{1f600}")).toBe(false);
    expect(hasLoneSurrogate("\ud83d")).toBe(true);
    expect(hasLoneSurrogate("\ude00")).toBe(true);
    expect(hasLoneSurrogate("\ud83dx")).toBe(true);
  });
});

describe("nonces", () => {
  it("are 43 base64url characters of 32 random bytes, different every time", () => {
    const a = newOfflineNonce();
    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(isCanonicalNonce(a)).toBe(true);
    expect(newOfflineNonce()).not.toBe(a);
  });

  it("must have zero trailing bits", () => {
    expect(isCanonicalNonce("lYP3uVvmU9al0yT9aa_yUaYwokQp-qQKaDE1QcxuiWB")).toBe(false);
    expect(isCanonicalNonce(5)).toBe(false);
  });
});

describe("the page URL and file name", () => {
  const { text } = encodeOfflineRequest(BASE);

  it("has no url without a page base URL", () => {
    const request = requestFromText("activate", text, BASE.fingerprint, BASE.accountId, undefined);
    expect(request.url).toBeUndefined();
    expect(request.fileName).toMatch(/^tamga-activate-[0-9a-f]{8}\.req$/);
    expect(new TextDecoder().decode(request.fileBytes)).toBe(`${text}\n`);
  });

  it("puts the request in the fragment, after the account and 'activate'", () => {
    const request = requestFromText("activate", text, BASE.fingerprint, BASE.accountId, "https://console.example.com/");
    expect(request.url).toBe(`https://console.example.com/${BASE.accountId}/activate#r=${text}`);
  });

  it.each(["ftp://x.example", "https://u:p@x.example", "https://x.example/?a=1", "https://x.example/#f", "not a url", "https://x.example#"])(
    "refuses the page base URL %s",
    (raw) => {
      expect(() => normalizePageBaseUrl(raw)).toThrow(OfflineError);
    },
  );

  it("drops a very long run of trailing slashes in linear time", () => {
    const started = performance.now();
    expect(normalizePageBaseUrl(`https://x.example/p${"/".repeat(200_000)}`)).toBe("https://x.example/p");
    expect(performance.now() - started).toBeLessThan(5000);
  });

  it("is also linear when the slashes do not end the text (the input a backtracking pattern chokes on)", () => {
    const started = performance.now();
    const input = `https://x.example/${"/".repeat(100_000)}p`;
    expect(normalizePageBaseUrl(input)).toBe(input);
    expect(performance.now() - started).toBeLessThan(5000);
  });

  it("keeps a path prefix and drops trailing slashes", () => {
    expect(normalizePageBaseUrl("https://x.example/console//")).toBe("https://x.example/console");
  });
});
