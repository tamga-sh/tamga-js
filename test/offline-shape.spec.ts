import { afterEach, describe, expect, it, vi } from "vitest";

import { SigningKeySet } from "../src/checkout/keySet.js";
import { decodeBundlePayload, trimBundleText, verifyBundleEnvelope } from "../src/offline/bundle.js";
import { base64UrlDecode, base64UrlEncode, isCanonicalUuid, toHex } from "../src/offline/encoding.js";
import { OfflineError } from "../src/offline/errors.js";
import { defaultOfflineStateDir, FileStateBackend } from "../src/offline/fileBackend.js";
import { offlineNodeRuntime } from "../src/offline/nodeFs.js";
import { offlineNodeRuntime as browserRuntime } from "../src/offline/nodeFs.browser.js";
import { TestSigningKey } from "../src/testing/key.js";
import { testKeySet } from "../src/testing/keySet.js";
import { buildOfflineBundle, wrapOfflineBundle } from "../src/testing/offline.js";
import { TEST_DEFAULTS } from "../src/testing/payloads.js";
import { base64Encode } from "../src/internal/base64.js";

const key = TestSigningKey.generate();
const keys = testKeySet(key);
const NONCE = "lYP3uVvmU9al0yT9aa_yUaYwokQp-qQKaDE1QcxuiWA";
const DIGEST = "a".repeat(64);
const ID = "01926b3e-0000-7000-8000-0000000000f1";

function payloadOf(overrides: { data?: Record<string, unknown>; attributes?: Record<string, unknown>; meta?: Record<string, unknown> } = {}): object {
  return {
    data: {
      type: "offline-bundles",
      id: ID,
      attributes: {
        kind: "activate",
        account_id: TEST_DEFAULTS.accountId,
        product_id: TEST_DEFAULTS.productId,
        license_id: TEST_DEFAULTS.licenseId,
        machine_id: TEST_DEFAULTS.machineId,
        fingerprint: "fp",
        request_nonce: NONCE,
        request_digest: DIGEST,
        license_file: "l",
        machine_file: "m",
        ...overrides.attributes,
      },
      ...overrides.data,
    },
    meta: { iat: 100, exp: 200, jti: ID, kid: key.kid, ...overrides.meta },
  };
}

async function decodes(payload: unknown): Promise<ReturnType<typeof decodeBundlePayload>> {
  const bundle = await buildOfflineBundle({ signingKey: key, payload: payload as object });
  return decodeBundlePayload(verifyBundleEnvelope(bundle, keys, true));
}

describe("decodeBundlePayload", () => {
  it("reads a well-formed payload, with or without exp", async () => {
    expect((await decodes(payloadOf())).meta).toEqual({ iat: 100, exp: 200, jti: ID, kid: key.kid });
    const { exp: _exp, ...noExp } = (payloadOf() as { meta: Record<string, unknown> }).meta;
    expect((await decodes({ ...payloadOf(), meta: noExp })).meta.exp).toBeUndefined();
    expect((await decodes(payloadOf({ meta: { exp: null } }))).meta.exp).toBeUndefined();
  });

  it.each([
    ["a payload that is a list", []],
    ["no data", { meta: {} }],
    ["no meta", { data: {} }],
    ["data of another type", payloadOf({ data: { type: "licenses" } })],
    ["no attributes", payloadOf({ data: { attributes: 5 } })],
    ["a non-integer iat", payloadOf({ meta: { iat: 1.5 } })],
    ["a negative iat", payloadOf({ meta: { iat: -1 } })],
    ["an iat that is text", payloadOf({ meta: { iat: "1" } })],
    ["an exp that is text", payloadOf({ meta: { exp: "9" } })],
    ["an exp equal to iat", payloadOf({ meta: { exp: 100 } })],
    ["no jti", payloadOf({ meta: { jti: "" } })],
    ["an id that is not the jti", payloadOf({ data: { id: "01926b3e-0000-7000-8000-0000000000f2" } })],
    ["no id", payloadOf({ data: { id: 5 } })],
    ["a kind that is deactivate", payloadOf({ attributes: { kind: "deactivate" } })],
    ["a missing fingerprint", payloadOf({ attributes: { fingerprint: "" } })],
    ["a missing licence file", payloadOf({ attributes: { license_file: undefined } })],
    ["a non-canonical nonce", payloadOf({ attributes: { request_nonce: "AAAA" } })],
    ["a digest in upper case", payloadOf({ attributes: { request_digest: "A".repeat(64) } })],
    ["a short digest", payloadOf({ attributes: { request_digest: "a" } })],
    ["an upper-case id", payloadOf({ attributes: { account_id: TEST_DEFAULTS.accountId.toUpperCase() } })],
    ["a missing machine id", payloadOf({ attributes: { machine_id: undefined } })],
  ])("refuses %s as OFFLINE_BUNDLE_INVALID", async (_name, payload) => {
    await expect(decodes(payload)).rejects.toMatchObject({ code: "OFFLINE_BUNDLE_INVALID" });
  });

  it("a kid that is not text becomes empty", async () => {
    expect((await decodes(payloadOf({ meta: { kid: 5 } }))).meta.kid).toBe("");
  });

  it("refuses an enc that is not UTF-8 JSON", () => {
    const enc = base64Encode(Uint8Array.from([0xff, 0xfe, 0xfd]));
    const signature = key.sign(new TextEncoder().encode(enc), "tamga/offline-bundle/v1");
    const text = wrapOfflineBundle(enc, base64Encode(signature));
    expect(() => decodeBundlePayload(verifyBundleEnvelope(text, keys, true))).toThrow(OfflineError);
  });
});

describe("verifyBundleEnvelope", () => {
  it("refuses a signature that is not base64 and an envelope that is not JSON", () => {
    expect(() => verifyBundleEnvelope(wrapOfflineBundle("AAAA", "!!!"), keys, true)).toThrow(/OFFLINE_BUNDLE_INVALID/);
    const notJson = `-----BEGIN TAMGA OFFLINE BUNDLE-----\n${base64Encode(new TextEncoder().encode("nope"))}\n-----END TAMGA OFFLINE BUNDLE-----`;
    expect(() => verifyBundleEnvelope(notJson, keys, true)).toThrow(/OFFLINE_BUNDLE_INVALID/);
    const notBase64 = "-----BEGIN TAMGA OFFLINE BUNDLE-----\n%%%\n-----END TAMGA OFFLINE BUNDLE-----";
    expect(() => verifyBundleEnvelope(notBase64, keys, true)).toThrow(/OFFLINE_BUNDLE_INVALID/);
  });

  it("refuses a text whose UTF-8 form is over 1 MiB though its length is under", () => {
    const text = `${"€".repeat(400_000)}`;
    expect(text.length).toBeLessThan(1024 * 1024);
    expect(() => verifyBundleEnvelope(text, keys, true)).toThrow(/OFFLINE_BUNDLE_INVALID/);
  });

  it("trims a megabyte of whitespace in linear time", () => {
    const started = performance.now();
    expect(trimBundleText(`${" ".repeat(1_000_000)}x${" ".repeat(1_000_000)}`)).toBe("x");
    expect(trimBundleText(" ".repeat(2_000_000))).toBe("");
    expect(performance.now() - started).toBeLessThan(5000);
  });

  it("trims only the ends", () => {
    expect(trimBundleText(" \n\tabc d\r\n")).toBe("abc d");
  });

  it("ignores a key that is not in the set's index", () => {
    expect(() => verifyBundleEnvelope("x", SigningKeySet.fromPublicKeys([]), false)).toThrow(OfflineError);
  });
});

describe("encoding helpers", () => {
  it("round-trips base64url and refuses the standard alphabet, padding and stray bits", () => {
    const bytes = Uint8Array.from([251, 255, 190, 1]);
    expect(base64UrlEncode(bytes)).toBe("-_--AQ");
    expect(base64UrlDecode("-_--AQ")).toEqual(bytes);
    for (const bad of ["+/++AQ", "-_--AQ==", "A", "AB", "-_--AR", "a b"]) expect(base64UrlDecode(bad), bad).toBeUndefined();
    expect(toHex(Uint8Array.from([0, 255]))).toBe("00ff");
    expect(isCanonicalUuid(5)).toBe(false);
  });
});

describe("the Node runtime glue", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("hands out the host in Node.js and nothing in a browser build", () => {
    const runtime = offlineNodeRuntime();
    expect(runtime?.platform).toBe(process.platform);
    expect(typeof runtime?.fs.readFileSync).toBe("function");
    expect(browserRuntime()).toBeUndefined();
  });

  it("hands out nothing on Bun, Deno or a Node without getBuiltinModule", () => {
    const base = { platform: "linux", env: {}, versions: { node: "22.12.0" } };
    vi.stubGlobal("process", { ...base, versions: { ...base.versions, bun: "1.2.0" }, getBuiltinModule: () => ({}) });
    expect(offlineNodeRuntime()).toBeUndefined();
    vi.stubGlobal("process", { ...base, versions: { ...base.versions, deno: "2.0.0" }, getBuiltinModule: () => ({}) });
    expect(offlineNodeRuntime()).toBeUndefined();
    vi.stubGlobal("process", base);
    expect(offlineNodeRuntime()).toBeUndefined();
    vi.stubGlobal("process", { ...base, versions: {} });
    expect(offlineNodeRuntime()).toBeUndefined();
  });

  it("makes FileStateBackend and the default directory configuration errors there", () => {
    vi.stubGlobal("process", undefined);
    expect(() => new FileStateBackend("/x")).toThrow(/needs Node\.js/);
    expect(() => defaultOfflineStateDir(TEST_DEFAULTS.accountId, TEST_DEFAULTS.productId)).toThrow(/no default state directory/);
  });

  it("resolves the default directory from the real host", () => {
    const dir = defaultOfflineStateDir(TEST_DEFAULTS.accountId, TEST_DEFAULTS.productId);
    expect(dir).toContain(TEST_DEFAULTS.accountId);
    expect(dir.endsWith(TEST_DEFAULTS.productId)).toBe(true);
  });
});

describe("canonical base64 in the envelope (A33)", () => {
  async function envelopeOf(): Promise<{ enc: string; sig: string; alg: string }> {
    const bundle = await buildOfflineBundle({ signingKey: key });
    const body = bundle.split("\n").filter((line) => !line.startsWith("-----")).join("");
    return JSON.parse(Buffer.from(body, "base64").toString("utf8")) as { enc: string; sig: string; alg: string };
  }
  const rewrap = (envelope: object): string =>
    `-----BEGIN TAMGA OFFLINE BUNDLE-----\n${base64Encode(new TextEncoder().encode(JSON.stringify(envelope)))}\n-----END TAMGA OFFLINE BUNDLE-----\n`;
  const refused = (text: string): void => {
    expect(() => verifyBundleEnvelope(text, keys, true)).toThrow(OfflineError);
  };

  it("accepts the canonical form and returns it unchanged", async () => {
    const envelope = await envelopeOf();
    const result = verifyBundleEnvelope(rewrap(envelope), keys, true);
    expect(result.sig).toBe(envelope.sig);
    expect(result.enc).toBe(envelope.enc);
  });

  it("refuses a signature with whitespace around or inside it", async () => {
    const envelope = await envelopeOf();
    refused(rewrap({ ...envelope, sig: `${envelope.sig}\n` }));
    refused(rewrap({ ...envelope, sig: ` ${envelope.sig}` }));
    refused(rewrap({ ...envelope, sig: `${envelope.sig.slice(0, 40)}\n${envelope.sig.slice(40)}` }));
  });

  it("refuses a signature whose final character carries non-zero padding bits", async () => {
    const envelope = await envelopeOf();
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const lastIndex = envelope.sig.length - 3; // a 4627-byte signature ends in two padding characters
    const last = alphabet.indexOf(envelope.sig[lastIndex] as string);
    const twisted = alphabet[last ^ 1] as string; // same bytes under a lenient decoder, different text
    const sig = `${envelope.sig.slice(0, lastIndex)}${twisted}${envelope.sig.slice(lastIndex + 1)}`;
    expect(Buffer.from(sig, "base64").equals(Buffer.from(envelope.sig, "base64"))).toBe(true);
    refused(rewrap({ ...envelope, sig }));
  });

  it("refuses a signed payload text that is not canonical base64", async () => {
    const envelope = await envelopeOf();
    refused(rewrap({ ...envelope, enc: `${envelope.enc}\n` }));
  });
});

describe("the signed payload is decoded once (R2-JTS-L8)", () => {
  it("reads the bytes the envelope check already decoded instead of decoding enc again", async () => {
    const bundle = await buildOfflineBundle({ signingKey: key, payload: payloadOf() });
    const envelope = verifyBundleEnvelope(bundle, keys, true);
    expect(envelope.encBytes).toBeInstanceOf(Uint8Array);
    // `enc` here is not base64 at all: only the carried bytes can explain a successful decode.
    const decoded = decodeBundlePayload({ ...envelope, enc: "***" });
    expect(decoded.meta.jti).toBe(ID);
  });
});
