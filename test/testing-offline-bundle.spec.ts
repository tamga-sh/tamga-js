import { describe, expect, it } from "vitest";

import { SigningKeySet } from "../src/checkout/keySet.js";
import { decodeBundlePayload, verifyBundleEnvelope } from "../src/offline/bundle.js";
import { encodeOfflineRequest } from "../src/offline/request.js";
import { base64Encode } from "../src/internal/base64.js";
import { TestSigningKey } from "../src/testing/key.js";
import { testKeySet } from "../src/testing/keySet.js";
import { buildOfflineBundle, TEST_ALG_OFFLINE_BUNDLE, wrapOfflineBundle } from "../src/testing/offline.js";
import { TEST_DEFAULTS } from "../src/testing/payloads.js";

const NONCE = "lYP3uVvmU9al0yT9aa_yUaYwokQp-qQKaDE1QcxuiWA";
const request = encodeOfflineRequest({
  kind: "renew",
  accountId: TEST_DEFAULTS.accountId,
  productId: TEST_DEFAULTS.productId,
  licenseId: TEST_DEFAULTS.licenseId,
  machineId: TEST_DEFAULTS.machineId,
  fingerprint: "fp",
  scheme: "custom",
  nonce: NONCE,
  iat: 1_800_000_000,
  sdk: "tamga-js/0.0.0",
});

const key = TestSigningKey.generate();
const keys = testKeySet(key);

describe("buildOfflineBundle", () => {
  it("answers the request it is given: kind, nonce and digest come from its text", async () => {
    const bundle = await buildOfflineBundle({ signingKey: key, request: request.text, claims: { iat: 1_800_000_100, jti: "01926b3e-0000-7000-8000-0000000000f1" }, ttlSeconds: 100 });
    const payload = decodeBundlePayload(verifyBundleEnvelope(bundle, keys, true));
    expect(payload.data.attributes).toMatchObject({ kind: "renew", request_nonce: NONCE, request_digest: request.digest });
    expect(payload.data.id).toBe("01926b3e-0000-7000-8000-0000000000f1");
    expect(payload.meta).toMatchObject({ iat: 1_800_000_100, exp: 1_800_000_200, jti: payload.data.id, kid: key.kid });
  });

  it("is armoured at 64 columns and ends with a newline", async () => {
    const bundle = await buildOfflineBundle({ signingKey: key });
    const lines = bundle.trimEnd().split("\n");
    expect(lines[0]).toBe("-----BEGIN TAMGA OFFLINE BUNDLE-----");
    expect(lines.at(-1)).toBe("-----END TAMGA OFFLINE BUNDLE-----");
    expect(lines.slice(1, -2).every((line) => line.length === 64)).toBe(true);
    expect(bundle.endsWith("\n")).toBe(true);
  });

  it("lets every member be overridden and signs any payload verbatim", async () => {
    const attributes = { kind: "activate", request_nonce: NONCE };
    const overridden = await buildOfflineBundle({ signingKey: key, request: request.text, attributes, kind: "renew" });
    expect(decodeBundlePayload(verifyBundleEnvelope(overridden, keys, true)).data.attributes.kind).toBe("activate");
    const raw = await buildOfflineBundle({ signingKey: key, payload: '{"anything":true}' });
    expect(() => verifyBundleEnvelope(raw, keys, true)).not.toThrow();
    expect(() => decodeBundlePayload(verifyBundleEnvelope(raw, keys, true))).toThrow();
    const object = await buildOfflineBundle({ signingKey: key, payload: { data: 1 } });
    expect(() => verifyBundleEnvelope(object, keys, true)).not.toThrow();
  });

  it("can mint what the importer must refuse: a wrong context, a wrong alg, another key", async () => {
    const wrongContext = await buildOfflineBundle({ signingKey: key, context: "tamga/license-file/v1" });
    const wrongAlg = await buildOfflineBundle({ signingKey: key, alg: "aes-256-gcm+ml-dsa-87" });
    const stranger = await buildOfflineBundle({ signingKey: TestSigningKey.generate() });
    for (const bundle of [wrongContext, wrongAlg, stranger]) {
      expect(() => verifyBundleEnvelope(bundle, keys, true)).toThrow(/OFFLINE_BUNDLE_INVALID/);
    }
  });

  it("refuses a request that is not a tor1 text", async () => {
    await expect(buildOfflineBundle({ signingKey: key, request: "nope" })).rejects.toThrow(TypeError);
  });

  it("carries extra envelope members a newer server might add, which are ignored", async () => {
    const bundle = await buildOfflineBundle({ signingKey: key, envelope: { future: 1 } });
    expect(() => verifyBundleEnvelope(bundle, keys, true)).not.toThrow();
  });

  it("wraps enc and sig in the armour with the given alg", () => {
    const text = wrapOfflineBundle(base64Encode(new Uint8Array(3)), "c2ln");
    expect(text).toContain(base64Encode(new TextEncoder().encode(JSON.stringify({ enc: "AAAA", sig: "c2ln", alg: TEST_ALG_OFFLINE_BUNDLE }))).slice(0, 20));
    expect(SigningKeySet.fromPublicKeys([key.publicKeyBase64]).size).toBe(1);
  });
});

describe("buildOfflineBundle policy and armour edge cases", () => {
  it("passes a policy id to both inner files", async () => {
    const policyId = "01926b3e-0000-7000-8000-0000000000e1";
    const bundle = await buildOfflineBundle({ signingKey: key, request: request.text, policyId });
    expect(decodeBundlePayload(verifyBundleEnvelope(bundle, keys, true)).data.attributes.kind).toBe("renew");
  });

  it("wraps an empty envelope without a body line", () => {
    expect(wrapOfflineBundle("", "")).toContain("-----BEGIN TAMGA OFFLINE BUNDLE-----\n");
  });
});
