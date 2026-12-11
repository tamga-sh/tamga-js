/**
 * The `@tamga/sdk/testing` signer and builders, from source: every builder
 * round-trips through the SDK's public verifiers, and the negatives (wrong
 * context, tampered byte, other key) are refused.
 *
 * The signer is cross-checked against `node:crypto` (OpenSSL), which the
 * builders never use, so a bug shared by signer and verifier cannot pass.
 */

import { createPublicKey, verify as nodeVerify } from "node:crypto";
import { inspect } from "node:util";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  CheckoutError,
  ProofError,
  ResponseSignatureError,
  SigningKeySet,
  TamgaClient,
  SIGNING_CONTEXTS,
  isMlDsa87Spki,
  verifyAndDecryptLicenseFile,
  verifyAndDecryptMachineFile,
  verifyLicenseAndMachine,
  verifyLicenseFileWithClaims,
  verifyLicenseFileWithKeySet,
  verifyMachineFileWithClaims,
  verifyMachineFileWithKeySet,
  verifyMlDsa87,
  verifyOfflineProofV3,
  ML_DSA_87_SIGNATURE_LENGTH,
  ML_DSA_87_SPKI_LENGTH,
} from "../src/index.js";
import { verifyMlDsa87WithNoble } from "../src/crypto/mlDsa.js";
import {
  TEST_ALG_ENCRYPTED,
  TEST_ALG_PLAIN,
  TEST_DEFAULTS,
  TEST_KEY_SEED_LENGTH,
  TestSigningKey,
  buildLicenseFile,
  buildMachineFile,
  buildOfflineProofV3,
  buildSignedValidationResponse,
  licensePayload,
  machinePayload,
  testKeySet,
  validationResponseBody,
} from "../src/testing/index.js";
import { keyFromSecret, kidOfSpki, vectorKey } from "./helpers/mlDsa.js";

const ENCODER = new TextEncoder();
const NOW = 1_800_000_000;
const NONCE = "q3JpX0dLm9wT2fV8aZcE1uYbN4sRhK7d";

const SEED = Uint8Array.from({ length: 32 }, (_, i) => i + 1);

/** Flips one bit of the signature inside the PEM's envelope, leaving everything else well-formed. */
function flipInnerSignature(pem: string): string {
  const lines = pem.split("\n");
  const [header, body, footer] = lines as [string, string, string];
  const inner = JSON.parse(Buffer.from(body, "base64").toString("utf8")) as { enc: string; sig: string; alg: string };
  const raw = Buffer.from(inner.sig, "base64");
  raw[100] = (raw[100] ?? 0) ^ 0x01;
  inner.sig = raw.toString("base64");
  return [header, Buffer.from(JSON.stringify(inner)).toString("base64"), footer].join("\n");
}

describe("TestSigningKey", () => {
  it("generates a key whose SPKI, base64 and kid match an independent computation", () => {
    const key = TestSigningKey.generate();
    expect(key.publicKeySpki).toHaveLength(ML_DSA_87_SPKI_LENGTH);
    expect(isMlDsa87Spki(key.publicKeySpki)).toBe(true);
    expect(key.publicKeyBase64).toBe(Buffer.from(key.publicKeySpki).toString("base64"));
    expect(key.kid).toMatch(/^[0-9a-f]{16}$/);
    expect(key.kid).toBe(kidOfSpki(key.publicKeySpki));
  });

  it("generates a different key each time", () => {
    expect(TestSigningKey.generate().kid).not.toBe(TestSigningKey.generate().kid);
  });

  it("derives from a seed exactly as OpenSSL does", () => {
    const key = TestSigningKey.fromSeed(SEED);
    expect(Buffer.from(key.publicKeySpki).equals(Buffer.from(keyFromSecret(SEED).spki))).toBe(true);
    expect(TestSigningKey.fromSeed(SEED).kid).toBe(key.kid);
  });

  it("derives the committed conformance vector's public key and kid from its seed", () => {
    const vector = vectorKey();
    const key = TestSigningKey.fromSeed(vector.secretKey);
    expect(key.publicKeyBase64).toBe(vector.spkiBase64);
    expect(key.kid).toBe(vector.kid);
  });

  it("copies the seed and hands out copies of the public key", () => {
    const seed = new Uint8Array(SEED);
    const key = TestSigningKey.fromSeed(seed);
    const kid = key.kid;
    seed.fill(0);
    expect(TestSigningKey.fromSeed(SEED).kid).toBe(kid);
    const spki = key.publicKeySpki;
    spki.fill(0);
    expect(key.publicKeySpki[0]).toBe(0x30);
  });

  it.each([0, 31, 33, 64])("refuses a seed of %i bytes", (length) => {
    expect(() => TestSigningKey.fromSeed(new Uint8Array(length))).toThrow(RangeError);
  });

  it("refuses a seed that is not a Uint8Array", () => {
    expect(() => TestSigningKey.fromSeed("seed" as unknown as Uint8Array)).toThrow(RangeError);
    expect(TEST_KEY_SEED_LENGTH).toBe(32);
  });

  describe.each(Object.entries(SIGNING_CONTEXTS))("signing under %s", (_name, context) => {
    const key = TestSigningKey.fromSeed(SEED);
    const message = ENCODER.encode("a message");
    const signature = key.sign(message, context);

    it("makes a 4627-byte signature that OpenSSL verifies with that context", () => {
      expect(signature).toHaveLength(ML_DSA_87_SIGNATURE_LENGTH);
      const publicKey = createPublicKey({ key: Buffer.from(key.publicKeySpki), format: "der", type: "spki" });
      expect(nodeVerify(null, message, { key: publicKey, context: Buffer.from(context) }, signature)).toBe(true);
    });

    it("verifies through both of the SDK's implementations", () => {
      expect(verifyMlDsa87(message, signature, key.publicKeySpki, context)).toBe(true);
      expect(verifyMlDsa87WithNoble(message, signature, key.publicKeySpki, context)).toBe(true);
    });

    it("does not verify under any other context", () => {
      for (const other of Object.values(SIGNING_CONTEXTS).filter((c) => c !== context)) {
        expect(verifyMlDsa87(message, signature, key.publicKeySpki, other)).toBe(false);
      }
    });

    it("does not verify after a flipped byte, over another message, or under another key", () => {
      const tampered = new Uint8Array(signature);
      tampered[7] = (tampered[7] ?? 0) ^ 1;
      expect(verifyMlDsa87(message, tampered, key.publicKeySpki, context)).toBe(false);
      expect(verifyMlDsa87(ENCODER.encode("another"), signature, key.publicKeySpki, context)).toBe(false);
      expect(verifyMlDsa87(message, signature, TestSigningKey.generate().publicKeySpki, context)).toBe(false);
    });
  });

  it("randomises signatures, so two over the same input differ", () => {
    const key = TestSigningKey.generate();
    const message = ENCODER.encode("m");
    expect(Buffer.from(key.sign(message, SIGNING_CONTEXTS.licenseFile)).equals(Buffer.from(key.sign(message, SIGNING_CONTEXTS.licenseFile)))).toBe(false);
  });

  it("refuses a context that is not one of SIGNING_CONTEXTS, and points at the raw overload", () => {
    const key = TestSigningKey.generate();
    expect(() => key.sign(ENCODER.encode("m"), "tamga/other/v1" as never)).toThrow(/signWithRawContext/);
    expect(() => key.sign(ENCODER.encode("m"), undefined as never)).toThrow(TypeError);
  });

  it("signs under raw contexts for negative tests, and a verifier refuses them", () => {
    const key = TestSigningKey.generate();
    const message = ENCODER.encode("m");
    for (const context of [new Uint8Array(), ENCODER.encode("tamga/license-file/v2")]) {
      const signature = key.signWithRawContext(message, context);
      expect(signature).toHaveLength(ML_DSA_87_SIGNATURE_LENGTH);
      for (const known of Object.values(SIGNING_CONTEXTS)) {
        expect(verifyMlDsa87(message, signature, key.publicKeySpki, known)).toBe(false);
      }
    }
    expect(() => key.signWithRawContext(message, new Uint8Array(256))).toThrow(RangeError);
  });

  it("exposes only the kid when serialised or inspected", () => {
    const key = TestSigningKey.fromSeed(SEED);
    expect(JSON.parse(JSON.stringify(key))).toEqual({ kid: key.kid });
    const shown = `${inspect(key, { depth: 5, showHidden: true })} ${String(JSON.stringify({ key }))}`;
    expect(shown).not.toContain(key.publicKeyBase64.slice(40, 80));
    expect(Object.keys(key)).toEqual([]);
  });
});

describe("licensePayload / machinePayload", () => {
  it("builds the verifier's required fields with the documented defaults", () => {
    const payload = licensePayload();
    expect(payload.data).toMatchObject({ type: "licenses", id: TEST_DEFAULTS.licenseId });
    expect(payload.data.attributes).toMatchObject({
      policy_id: TEST_DEFAULTS.policyId,
      product_id: TEST_DEFAULTS.productId,
      key: TEST_DEFAULTS.licenseKey,
      status: "ACTIVE",
      suspended: false,
      expiry: null,
      entitlements: [],
    });
    expect(payload.meta).toMatchObject({ kid: TEST_DEFAULTS.placeholderKeyId });
    expect(payload.meta.exp).toBeUndefined();
    expect(Math.abs(payload.meta.iat - Date.now() / 1000)).toBeLessThan(5);
    expect(payload.meta.jti).toMatch(/^[0-9a-f]{32}$/);
  });

  it("lets every field be overridden, attributes last", () => {
    const key = TestSigningKey.generate();
    const payload = licensePayload({
      id: "L",
      policyId: "P",
      productId: "R",
      licenseKey: "K",
      status: "EXPIRED",
      expiry: "2030-01-01T00:00:00Z",
      suspended: true,
      entitlements: ["a", "b"],
      attributes: { status: "OVERRIDDEN", extra: 1 },
      claims: { iat: 10, jti: "J" },
      ttlSeconds: 5,
      signingKey: key,
    });
    expect(payload.data.id).toBe("L");
    expect(payload.data.attributes).toMatchObject({
      policy_id: "P",
      product_id: "R",
      key: "K",
      status: "OVERRIDDEN",
      extra: 1,
      expiry: "2030-01-01T00:00:00Z",
      suspended: true,
      entitlements: ["a", "b"],
    });
    expect(payload.meta).toEqual({ iat: 10, exp: 15, jti: "J", kid: key.kid });
  });

  it("prefers an explicit exp over ttlSeconds and an explicit kid over the key's", () => {
    const payload = licensePayload({
      claims: { iat: 100, exp: 120, kid: "aaaaaaaaaaaaaaaa" },
      ttlSeconds: 1,
      signingKey: TestSigningKey.generate(),
    });
    expect(payload.meta).toMatchObject({ iat: 100, exp: 120, kid: "aaaaaaaaaaaaaaaa" });
  });

  it("builds a machine payload with the licence and policy it belongs to", () => {
    const payload = machinePayload({ id: "M", licenseId: "L", policyId: "P", fingerprint: "F", attributes: { cores: 8 } });
    expect(payload.data).toMatchObject({ type: "machines", id: "M" });
    expect(payload.data.attributes).toMatchObject({ license_id: "L", policy_id: "P", fingerprint: "F", cores: 8 });
    expect(machinePayload().data.attributes).toMatchObject({
      license_id: TEST_DEFAULTS.licenseId,
      fingerprint: TEST_DEFAULTS.fingerprint,
    });
  });
});

describe("licence files", () => {
  const key = TestSigningKey.generate();

  it("builds a PEM with the server's labels and the plain alg", async () => {
    const pem = await buildLicenseFile({ signingKey: key });
    expect(pem.startsWith("-----BEGIN LICENSE FILE-----\n")).toBe(true);
    expect(pem.endsWith("\n-----END LICENSE FILE-----")).toBe(true);
    const inner = JSON.parse(Buffer.from(pem.split("\n")[1] as string, "base64").toString("utf8")) as Record<string, string>;
    expect(Object.keys(inner).sort()).toEqual(["alg", "enc", "sig"]);
    expect(inner.alg).toBe(TEST_ALG_PLAIN);
    expect(Buffer.from(inner.sig as string, "base64")).toHaveLength(ML_DSA_87_SIGNATURE_LENGTH);
  });

  it("verifies a plain file against the bare public key, with claims", async () => {
    const pem = await buildLicenseFile({ signingKey: key, entitlements: ["PRO"], claims: { iat: NOW, jti: "jti-1" } });
    const verified = await verifyLicenseFileWithClaims(pem, key.publicKeySpki, undefined, NOW);
    expect(verified.license.id).toBe(TEST_DEFAULTS.licenseId);
    expect(verified.license.attributes.entitlements).toEqual(["PRO"]);
    expect(verified.claims).toMatchObject({ iat: NOW, jti: "jti-1", kid: key.kid });
    expect((await verifyAndDecryptLicenseFile(pem, key.publicKeySpki, TEST_DEFAULTS.licenseKey, NOW)).id).toBe(
      TEST_DEFAULTS.licenseId,
    );
  });

  it("verifies an encrypted file with its licence key, and only with it", async () => {
    const pem = await buildLicenseFile({ signingKey: key, encrypt: true, licenseKey: "MY-KEY" });
    const inner = JSON.parse(Buffer.from(pem.split("\n")[1] as string, "base64").toString("utf8")) as { alg: string };
    expect(inner.alg).toBe(TEST_ALG_ENCRYPTED);
    const license = await verifyAndDecryptLicenseFile(pem, key.publicKeySpki, "MY-KEY");
    expect(license.attributes.key).toBe("MY-KEY");
    await expect(verifyAndDecryptLicenseFile(pem, key.publicKeySpki, "WRONG")).rejects.toMatchObject({
      kind: "crypto",
      reason: "decryption",
    });
    await expect(verifyAndDecryptLicenseFile(pem, key.publicKeySpki)).rejects.toBeInstanceOf(CheckoutError);
  });

  it("derives the encryption key from the default licence key when none is given", async () => {
    const pem = await buildLicenseFile({ signingKey: key, encrypt: true });
    await expect(
      verifyLicenseFileWithKeySet(pem, testKeySet(key), TEST_DEFAULTS.licenseKey, undefined, { requireEncrypted: true }),
    ).resolves.toMatchObject({ license: { id: TEST_DEFAULTS.licenseId } });
  });

  it("is refused as plain when the verifier requires encryption", async () => {
    const pem = await buildLicenseFile({ signingKey: key });
    await expect(
      verifyLicenseFileWithKeySet(pem, testKeySet(key), undefined, undefined, { requireEncrypted: true }),
    ).rejects.toMatchObject({ code: "ENCRYPTION_REQUIRED" });
  });

  it("honours expiry, suspension, product, policy and entitlement checks through the options", async () => {
    const expired = await buildLicenseFile({ signingKey: key, claims: { iat: NOW - 1000 }, ttlSeconds: 100 });
    await expect(verifyAndDecryptLicenseFile(expired, key.publicKeySpki, undefined, NOW)).rejects.toMatchObject({
      kind: "expired",
    });
    const suspended = await buildLicenseFile({ signingKey: key, suspended: true });
    await expect(verifyAndDecryptLicenseFile(suspended, key.publicKeySpki)).rejects.toMatchObject({
      code: "LICENSE_SUSPENDED",
    });
    const ok = await buildLicenseFile({ signingKey: key, productId: "prod-a", policyId: "pol-a", entitlements: ["X"] });
    await expect(
      verifyAndDecryptLicenseFile(ok, key.publicKeySpki, undefined, undefined, { expectedProductId: "prod-b" }),
    ).rejects.toMatchObject({ code: "PRODUCT_MISMATCH" });
    await expect(
      verifyAndDecryptLicenseFile(ok, key.publicKeySpki, undefined, undefined, { requiredEntitlements: ["X", "Y"] }),
    ).rejects.toMatchObject({ code: "ENTITLEMENTS_MISSING" });
    await expect(
      verifyAndDecryptLicenseFile(ok, key.publicKeySpki, undefined, undefined, {
        expectedProductId: "prod-a",
        expectedPolicyIds: ["pol-a"],
        requiredEntitlements: ["X"],
      }),
    ).resolves.toMatchObject({ id: TEST_DEFAULTS.licenseId });
  });

  it("verifies against a key set with a retired key, and not once that key is dropped", async () => {
    const retired = TestSigningKey.generate();
    const current = TestSigningKey.generate();
    const set = testKeySet(current, { retired: [retired] });
    expect(set.keyIds).toEqual([retired.kid, current.kid]);
    expect(set.isLive(current.kid)).toBe(true);
    expect(set.isLive(retired.kid)).toBe(false);

    const oldFile = await buildLicenseFile({ signingKey: retired });
    const newFile = await buildLicenseFile({ signingKey: current });
    await expect(verifyLicenseFileWithKeySet(oldFile, set)).resolves.toBeDefined();
    await expect(verifyLicenseFileWithKeySet(newFile, set)).resolves.toBeDefined();
    await expect(verifyLicenseFileWithKeySet(oldFile, testKeySet(current))).rejects.toMatchObject({
      kind: "crypto",
      reason: "signature",
    });
  });

  it("builds a key set from several current keys", () => {
    const a = TestSigningKey.generate();
    const b = TestSigningKey.generate();
    const set = testKeySet([a, b]);
    expect(set).toBeInstanceOf(SigningKeySet);
    expect(set.keyIds).toEqual([a.kid, b.kid]);
    expect(set.isLive(a.kid) && set.isLive(b.kid)).toBe(true);
  });

  describe("negatives", () => {
    it("refuses a file signed by another key", async () => {
      const pem = await buildLicenseFile({ signingKey: TestSigningKey.generate() });
      await expect(verifyAndDecryptLicenseFile(pem, key.publicKeySpki)).rejects.toMatchObject({
        kind: "crypto",
        reason: "signature",
      });
    });

    it("refuses a file with a tampered signature byte", async () => {
      const pem = flipInnerSignature(await buildLicenseFile({ signingKey: key }));
      await expect(verifyAndDecryptLicenseFile(pem, key.publicKeySpki)).rejects.toMatchObject({ reason: "signature" });
    });

    it("refuses a file signed under the machine-file context", async () => {
      const pem = await buildLicenseFile({ signingKey: key, context: SIGNING_CONTEXTS.machineFile });
      await expect(verifyAndDecryptLicenseFile(pem, key.publicKeySpki)).rejects.toMatchObject({ reason: "signature" });
    });

    it("refuses a licence file relabelled as a machine file", async () => {
      const pem = (await buildLicenseFile({ signingKey: key }))
        .replace("BEGIN LICENSE FILE", "BEGIN MACHINE FILE")
        .replace("END LICENSE FILE", "END MACHINE FILE");
      await expect(verifyAndDecryptMachineFile(pem, key.publicKeySpki)).rejects.toMatchObject({ reason: "signature" });
    });
  });

  describe("raw payloads", () => {
    it("signs a string payload verbatim", async () => {
      const payload = licensePayload({ claims: { iat: NOW, kid: key.kid } });
      const text = JSON.stringify(payload);
      const verified = await verifyLicenseFileWithClaims(
        await buildLicenseFile({ signingKey: key, payload: text }),
        key.publicKeySpki,
        undefined,
        NOW,
      );
      expect(verified.raw).toBe(text);
    });

    it("stringifies an object payload, so a payload the server never mints can be tested", async () => {
      const pem = await buildLicenseFile({ signingKey: key, payload: { data: licensePayload().data } });
      await expect(verifyAndDecryptLicenseFile(pem, key.publicKeySpki)).rejects.toMatchObject({ kind: "invalid-json" });
    });

    it("encrypts a raw payload under the given licence key", async () => {
      const payload = licensePayload({ licenseKey: "RAW-KEY", signingKey: key });
      const pem = await buildLicenseFile({ signingKey: key, payload, encrypt: true, licenseKey: "RAW-KEY" });
      await expect(verifyAndDecryptLicenseFile(pem, key.publicKeySpki, "RAW-KEY")).resolves.toMatchObject({
        attributes: { key: "RAW-KEY" },
      });
    });

    it("lets the key-set path refuse a payload with no kid", async () => {
      const payload = licensePayload();
      const meta: Record<string, unknown> = { ...payload.meta };
      delete meta.kid;
      const pem = await buildLicenseFile({ signingKey: key, payload: { data: payload.data, meta } });
      await expect(verifyLicenseFileWithKeySet(pem, testKeySet(key))).rejects.toMatchObject({ kind: "invalid-json" });
    });
  });
});

describe("machine files", () => {
  const key = TestSigningKey.generate();

  it("verifies a plain file, and checks the fingerprint it carries", async () => {
    const pem = await buildMachineFile({ signingKey: key, fingerprint: "fp-1", claims: { iat: NOW } });
    expect(pem.startsWith("-----BEGIN MACHINE FILE-----\n")).toBe(true);
    const verified = await verifyMachineFileWithClaims(pem, key.publicKeySpki, { fingerprint: "fp-1" }, NOW);
    expect(verified.machine.attributes.fingerprint).toBe("fp-1");
    expect(verified.claims.kid).toBe(key.kid);
    await expect(
      verifyAndDecryptMachineFile(pem, key.publicKeySpki, { fingerprint: "other" }, NOW),
    ).rejects.toMatchObject({ code: "FINGERPRINT_MISMATCH" });
  });

  it("verifies an encrypted file only with both the licence key and the fingerprint", async () => {
    const pem = await buildMachineFile({ signingKey: key, encrypt: true, licenseKey: "LK", fingerprint: "fp-2" });
    const inner = JSON.parse(Buffer.from(pem.split("\n")[1] as string, "base64").toString("utf8")) as {
      enc: string;
      alg: string;
    };
    expect(inner.alg).toBe(TEST_ALG_ENCRYPTED);
    expect(inner.enc.split(".")).toHaveLength(2);

    const machine = await verifyAndDecryptMachineFile(pem, key.publicKeySpki, { licenseKey: "LK", fingerprint: "fp-2" });
    expect(machine.attributes.fingerprint).toBe("fp-2");
    for (const wrong of [
      { licenseKey: "LK2", fingerprint: "fp-2" },
      { licenseKey: "LK", fingerprint: "fp-3" },
    ]) {
      await expect(verifyAndDecryptMachineFile(pem, key.publicKeySpki, wrong)).rejects.toMatchObject({
        reason: "decryption",
      });
    }
  });

  it("verifies through a key set, including a file signed by a retired key", async () => {
    const retired = TestSigningKey.generate();
    const set = testKeySet(key, { retired: [retired] });
    const pem = await buildMachineFile({ signingKey: retired, encrypt: true });
    await expect(
      verifyMachineFileWithKeySet(pem, set, { licenseKey: TEST_DEFAULTS.licenseKey, fingerprint: TEST_DEFAULTS.fingerprint }),
    ).resolves.toMatchObject({ machine: { id: TEST_DEFAULTS.machineId } });
    await expect(
      verifyMachineFileWithKeySet(pem, testKeySet(key), {
        licenseKey: TEST_DEFAULTS.licenseKey,
        fingerprint: TEST_DEFAULTS.fingerprint,
      }),
    ).rejects.toMatchObject({ reason: "signature" });
  });

  it("enforces the signed expiry and the licence and policy it names", async () => {
    const pem = await buildMachineFile({ signingKey: key, claims: { iat: NOW - 1000 }, ttlSeconds: 100 });
    await expect(verifyAndDecryptMachineFile(pem, key.publicKeySpki, undefined, NOW)).rejects.toMatchObject({
      kind: "expired",
    });
    const named = await buildMachineFile({ signingKey: key, licenseId: "lic-a", policyId: "pol-a" });
    await expect(
      verifyAndDecryptMachineFile(named, key.publicKeySpki, undefined, undefined, { expectedLicenseId: "lic-b" }),
    ).rejects.toMatchObject({ code: "LICENSE_MISMATCH" });
    await expect(
      verifyAndDecryptMachineFile(named, key.publicKeySpki, undefined, undefined, {
        expectedLicenseId: "lic-a",
        expectedPolicyIds: ["pol-a"],
      }),
    ).resolves.toMatchObject({ id: TEST_DEFAULTS.machineId });
  });

  describe("negatives", () => {
    it("refuses another key, a tampered signature and the licence-file context", async () => {
      const other = await buildMachineFile({ signingKey: TestSigningKey.generate() });
      await expect(verifyAndDecryptMachineFile(other, key.publicKeySpki)).rejects.toMatchObject({ reason: "signature" });
      const tampered = flipInnerSignature(await buildMachineFile({ signingKey: key }));
      await expect(verifyAndDecryptMachineFile(tampered, key.publicKeySpki)).rejects.toMatchObject({ reason: "signature" });
      const wrongContext = await buildMachineFile({ signingKey: key, context: SIGNING_CONTEXTS.licenseFile });
      await expect(verifyAndDecryptMachineFile(wrongContext, key.publicKeySpki)).rejects.toMatchObject({
        reason: "signature",
      });
    });

    it("refuses a machine file relabelled as a licence file", async () => {
      const pem = (await buildMachineFile({ signingKey: key }))
        .replace("BEGIN MACHINE FILE", "BEGIN LICENSE FILE")
        .replace("END MACHINE FILE", "END LICENSE FILE");
      await expect(verifyAndDecryptLicenseFile(pem, key.publicKeySpki)).rejects.toMatchObject({ reason: "signature" });
    });

    it("signs raw payloads as is", async () => {
      const pem = await buildMachineFile({ signingKey: key, payload: '{"data":{"id":"m","attributes":{}}}' });
      await expect(verifyAndDecryptMachineFile(pem, key.publicKeySpki)).rejects.toMatchObject({ kind: "invalid-json" });
    });
  });
});

describe("a licence file and its machine file as a pair", () => {
  const key = TestSigningKey.generate();
  const set = testKeySet(key);

  it("verifies encrypted files that name each other", async () => {
    const lic = await buildLicenseFile({ signingKey: key, encrypt: true, licenseKey: "PAIR" });
    const mach = await buildMachineFile({ signingKey: key, encrypt: true, licenseKey: "PAIR", fingerprint: "fp" });
    const pair = await verifyLicenseAndMachine(lic, mach, "PAIR", "fp", set, { requireEncrypted: true });
    expect(pair.license.license.id).toBe(pair.machine.machine.attributes.license_id);
  });

  it("verifies plain files too", async () => {
    const lic = await buildLicenseFile({ signingKey: key, licenseKey: "PAIR" });
    const mach = await buildMachineFile({ signingKey: key, fingerprint: "fp" });
    await expect(verifyLicenseAndMachine(lic, mach, "PAIR", "fp", set)).resolves.toBeDefined();
  });

  it("refuses a machine file of another licence, and of another fingerprint", async () => {
    const lic = await buildLicenseFile({ signingKey: key, licenseKey: "PAIR" });
    const foreign = await buildMachineFile({ signingKey: key, fingerprint: "fp", licenseId: "another-license" });
    await expect(verifyLicenseAndMachine(lic, foreign, "PAIR", "fp", set)).rejects.toMatchObject({
      code: "LICENSE_MISMATCH",
    });
    const mach = await buildMachineFile({ signingKey: key, fingerprint: "fp" });
    await expect(verifyLicenseAndMachine(lic, mach, "PAIR", "different", set)).rejects.toMatchObject({
      code: "FINGERPRINT_MISMATCH",
    });
  });
});

describe("offline proofs v3", () => {
  const key = TestSigningKey.generate();
  const set = testKeySet(key);
  const expected = {
    accountId: TEST_DEFAULTS.accountId,
    machineId: TEST_DEFAULTS.machineId,
    fingerprint: TEST_DEFAULTS.fingerprint,
    maxAge: 3600,
    now: NOW,
  };

  it("verifies with the defaults and exposes the payload", () => {
    const proof = buildOfflineProofV3({ signingKey: key, issuedAt: NOW });
    expect(proof.startsWith("v3.")).toBe(true);
    expect(proof.split(".")).toHaveLength(3);
    expect(proof).not.toMatch(/[+/=]/);
    const verified = verifyOfflineProofV3(proof, set, {
      ...expected,
      licenseId: TEST_DEFAULTS.licenseId,
      productId: TEST_DEFAULTS.productId,
      dataset: {},
    });
    expect(verified.payload).toMatchObject({ v: 3, iat: NOW, kid: key.kid });
    expect(verified.payload.license).toMatchObject({ status: "ACTIVE", expiry: null, suspended: false });
  });

  it("carries every overridden field, and the dataset a verifier nonce rides in", () => {
    const dataset = { nonce: "n-1", nested: { b: 1, a: 2 } };
    const proof = buildOfflineProofV3({
      signingKey: key,
      issuedAt: NOW,
      kid: "bbbbbbbbbbbbbbbb",
      accountId: "acct",
      license: { id: "L", policyId: "P", productId: "R", status: "EXPIRED", expiry: "2030-01-01T00:00:00Z" },
      machine: { id: "M", fingerprint: "F" },
      dataset,
    });
    const verified = verifyOfflineProofV3(proof, set, {
      accountId: "acct",
      machineId: "M",
      fingerprint: "F",
      maxAge: "unlimited",
      licenseId: "L",
      productId: "R",
      dataset: { nested: { a: 2, b: 1 }, nonce: "n-1" },
      now: NOW,
    });
    expect(verified.payload).toMatchObject({
      kid: "bbbbbbbbbbbbbbbb",
      license: { id: "L", policy_id: "P", product_id: "R", status: "EXPIRED", expiry: "2030-01-01T00:00:00Z" },
    });
  });

  it("verifies against a set where the signing key is retired", () => {
    const retired = TestSigningKey.generate();
    const proof = buildOfflineProofV3({ signingKey: retired, issuedAt: NOW });
    expect(() => verifyOfflineProofV3(proof, testKeySet(key, { retired: [retired] }), expected)).not.toThrow();
    expect(() => verifyOfflineProofV3(proof, set, expected)).toThrow(ProofError);
  });

  it("is refused when stale, suspended, or about another machine", () => {
    const stale = buildOfflineProofV3({ signingKey: key, issuedAt: NOW - 7200 });
    expect(() => verifyOfflineProofV3(stale, set, expected)).toThrowError(expect.objectContaining({ code: "PROOF_TOO_OLD" }));
    const suspended = buildOfflineProofV3({ signingKey: key, issuedAt: NOW, license: { suspended: true } });
    expect(() => verifyOfflineProofV3(suspended, set, expected)).toThrowError(
      expect.objectContaining({ code: "LICENSE_SUSPENDED" }),
    );
    const other = buildOfflineProofV3({ signingKey: key, issuedAt: NOW, machine: { id: "elsewhere" } });
    expect(() => verifyOfflineProofV3(other, set, expected)).toThrow(ProofError);
  });

  describe("negatives", () => {
    it("refuses another key, a tampered signature and every other context", () => {
      const run = (proof: string) => () => verifyOfflineProofV3(proof, set, expected);
      expect(run(buildOfflineProofV3({ signingKey: TestSigningKey.generate(), issuedAt: NOW }))).toThrowError(
        expect.objectContaining({ kind: "signature-invalid" }),
      );
      const proof = buildOfflineProofV3({ signingKey: key, issuedAt: NOW });
      const [prefix, payload, signature] = proof.split(".") as [string, string, string];
      const raw = Buffer.from(signature, "base64url");
      raw[50] = (raw[50] ?? 0) ^ 1;
      expect(run(`${prefix}.${payload}.${raw.toString("base64url")}`)).toThrowError(
        expect.objectContaining({ kind: "signature-invalid" }),
      );
      for (const context of [
        SIGNING_CONTEXTS.licenseFile,
        SIGNING_CONTEXTS.machineFile,
        SIGNING_CONTEXTS.validationResponse,
      ]) {
        expect(run(buildOfflineProofV3({ signingKey: key, issuedAt: NOW, context }))).toThrow(ProofError);
      }
    });

    it("signs a raw payload as is", () => {
      const proof = buildOfflineProofV3({ signingKey: key, payload: { v: 2 } });
      expect(() => verifyOfflineProofV3(proof, set, expected)).toThrowError(
        expect.objectContaining({ kind: "invalid-payload" }),
      );
      const text = JSON.stringify({ v: 3 });
      const fromString = buildOfflineProofV3({ signingKey: key, payload: text });
      expect(Buffer.from(fromString.split(".")[1] as string, "base64url").toString("utf8")).toBe(text);
    });
  });
});

describe("signed validation responses", () => {
  const key = TestSigningKey.generate();
  const PATH = "/v1/accounts/acct/licenses/actions/validate-key";
  const BODY = JSON.stringify({ key: "K" });
  const options = { signingKey: key, nonce: NONCE, path: PATH, requestBody: BODY };

  /** Hands a built envelope to the client's own verifier through a stubbed `fetch`. */
  async function validateWith(
    responseText: string | ((nonce: string, path: string, body: string) => string),
    keySet: SigningKeySet = testKeySet(key),
  ) {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: URL | string, init: RequestInit) => {
        const accept = new Headers(init.headers).get("Tamga-Accept-Signature") as string;
        const nonce = /nonce="([^"]+)"/.exec(accept)?.[1] as string;
        const text =
          typeof responseText === "string"
            ? responseText
            : responseText(nonce, new URL(String(url)).pathname, init.body as string);
        return new Response(text, { status: 200, headers: { "Content-Type": "application/vnd.api+json" } });
      }),
    );
    const client = new TamgaClient({
      accountId: "acct",
      baseUrl: "https://api.example.test",
      auth: { kind: "license", key: "K" },
      responseSigning: { keySet, require: true, generateNonce: () => NONCE },
    });
    return client.validateByKey("K");
  }

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("has exactly the envelope shape, with an ML-DSA-87 five-component signature input", () => {
    const text = buildSignedValidationResponse(options);
    const envelope = JSON.parse(text) as { meta: { signed: Record<string, string> } };
    expect(Object.keys(envelope)).toEqual(["meta"]);
    expect(Object.keys(envelope.meta)).toEqual(["signed"]);
    const signed = envelope.meta.signed as Record<string, string>;
    expect(Object.keys(signed).sort()).toEqual(["body", "content_digest", "signature", "signature_input"]);
    expect(signed.signature_input).toMatch(
      new RegExp(
        `^sig1=\\("@status" "content-digest" "@method";req "@path";req "content-digest";req\\);created=\\d+;keyid="${key.kid}";alg="ml-dsa-87";nonce="${NONCE}"$`,
      ),
    );
    expect(signed.content_digest).toMatch(/^sha-512=:[A-Za-z0-9+/]{86}==:$/);
    expect(signed.signature).toMatch(/^sig1=:[A-Za-z0-9+/]+={0,2}:$/);
    expect(JSON.parse(Buffer.from(signed.body as string, "base64").toString("utf8"))).toMatchObject({
      meta: { valid: true, code: "VALID" },
    });
  });

  it("uses the four-component form when the request had no body", () => {
    const text = buildSignedValidationResponse({ signingKey: key, nonce: NONCE, path: PATH, method: "get" });
    const signed = (JSON.parse(text) as { meta: { signed: Record<string, string> } }).meta.signed;
    expect(signed.signature_input).not.toContain('"content-digest";req');
    expect(buildSignedValidationResponse({ ...options, requestBody: "" })).toContain("sig1=(");
  });

  it("is accepted by the client, which returns the decoded inner body", async () => {
    const result = await validateWith((nonce, path, body) =>
      buildSignedValidationResponse({
        signingKey: key,
        nonce,
        path,
        requestBody: body,
        body: validationResponseBody({ licenseId: "lic-1", valid: false, code: "SUSPENDED", detail: "is suspended" }),
      }),
    );
    expect(result.license.id).toBe("lic-1");
    expect(result.meta).toMatchObject({ valid: false, code: "SUSPENDED", detail: "is suspended" });
  });

  it("signs a flat quick-validate body that carries its own timestamp", () => {
    const body = JSON.stringify({ ts: "2026-01-01T00:00:00.000Z", valid: true, detail: "is valid", code: "VALID" });
    const signedInput = (
      JSON.parse(buildSignedValidationResponse({ signingKey: key, nonce: NONCE, path: PATH, body })) as {
        meta: { signed: { signature_input: string } };
      }
    ).meta.signed.signature_input;
    expect(signedInput).toContain(`created=${Date.parse("2026-01-01T00:00:00.000Z") / 1000};`);
  });

  it("falls back to now for a body with no readable timestamp, and honours createdAt", () => {
    const inputOf = (extra: object, body?: string) =>
      (
        JSON.parse(buildSignedValidationResponse({ signingKey: key, nonce: NONCE, path: PATH, ...(body === undefined ? {} : { body }), ...extra })) as {
          meta: { signed: { signature_input: string } };
        }
      ).meta.signed.signature_input;
    for (const body of ["not json", "[1]", "null", '{"meta":{"ts":"yesterday"}}']) {
      expect(Number(/created=(\d+)/.exec(inputOf({}, body))?.[1])).toBeGreaterThan(Date.now() / 1000 - 5);
    }
    expect(inputOf({ createdAt: 42 })).toContain("created=42;");
  });

  describe("negatives", () => {
    it("is refused when signed under another key, or by a key the set holds only as retired", async () => {
      const other = TestSigningKey.generate();
      await expect(
        validateWith((nonce, path, body) => buildSignedValidationResponse({ signingKey: other, nonce, path, requestBody: body })),
      ).rejects.toBeInstanceOf(ResponseSignatureError);
      const retired = TestSigningKey.generate();
      await expect(
        validateWith(
          (nonce, path, body) => buildSignedValidationResponse({ signingKey: retired, nonce, path, requestBody: body }),
          testKeySet(key, { retired: [retired] }),
        ),
      ).rejects.toThrow(/not live/);
    });

    it("is refused under every other context", async () => {
      for (const context of [SIGNING_CONTEXTS.licenseFile, SIGNING_CONTEXTS.machineFile, SIGNING_CONTEXTS.offlineProof]) {
        await expect(
          validateWith((nonce, path, body) =>
            buildSignedValidationResponse({ signingKey: key, nonce, path, requestBody: body, context }),
          ),
        ).rejects.toThrow(/does not verify/);
      }
    });

    it("is refused for another nonce, another path and a different request body", async () => {
      await expect(
        validateWith((_nonce, path, body) =>
          buildSignedValidationResponse({ signingKey: key, nonce: "another-nonce-1234567890", path, requestBody: body }),
        ),
      ).rejects.toThrow(/nonce does not match/);
      await expect(
        validateWith((nonce, _path, body) =>
          buildSignedValidationResponse({ signingKey: key, nonce, path: "/v1/accounts/acct/other", requestBody: body }),
        ),
      ).rejects.toThrow(/does not verify/);
      await expect(
        validateWith((nonce, path) =>
          buildSignedValidationResponse({ signingKey: key, nonce, path, requestBody: '{"key":"other"}' }),
        ),
      ).rejects.toThrow(/does not verify/);
    });

    it("is refused when a byte of the envelope's signature or body changes", async () => {
      const tamperSignature = (text: string) => {
        const envelope = JSON.parse(text) as { meta: { signed: Record<string, string> } };
        const raw = Buffer.from(/sig1=:(.+):/.exec(envelope.meta.signed.signature as string)?.[1] as string, "base64");
        raw[20] = (raw[20] ?? 0) ^ 1;
        envelope.meta.signed.signature = `sig1=:${raw.toString("base64")}:`;
        return JSON.stringify(envelope);
      };
      await expect(
        validateWith((nonce, path, body) =>
          tamperSignature(buildSignedValidationResponse({ signingKey: key, nonce, path, requestBody: body })),
        ),
      ).rejects.toThrow(/does not verify/);
      await expect(
        validateWith((nonce, path, body) => {
          const envelope = JSON.parse(
            buildSignedValidationResponse({ signingKey: key, nonce, path, requestBody: body }),
          ) as { meta: { signed: Record<string, string> } };
          envelope.meta.signed.body = Buffer.from(
            JSON.stringify(validationResponseBody({ code: "FORGED" })),
          ).toString("base64");
          return JSON.stringify(envelope);
        }),
      ).rejects.toThrow(/content_digest does not match/);
    });

    it("refuses to build a response that could never verify", () => {
      expect(() => buildSignedValidationResponse({ ...options, nonce: "short" })).toThrow(RangeError);
      expect(() => buildSignedValidationResponse({ ...options, nonce: `${NONCE}!` })).toThrow(RangeError);
      expect(() => buildSignedValidationResponse({ ...options, keyId: "ABCDEF0123456789" })).toThrow(RangeError);
    });

    it("names a different keyid on request, so an unknown kid is refused", async () => {
      await expect(
        validateWith((nonce, path, body) =>
          buildSignedValidationResponse({ signingKey: key, nonce, path, requestBody: body, keyId: "0123456789abcdef" }),
        ),
      ).rejects.toThrow(/holds no key with kid/);
    });
  });

  describe("validationResponseBody", () => {
    it("defaults to a valid verdict stamped now, and flips to INVALID with valid: false", () => {
      const valid = validationResponseBody() as { meta: Record<string, unknown>; data: { id: string } };
      expect(valid.meta).toMatchObject({ valid: true, code: "VALID", detail: "is valid" });
      expect(Math.abs(Date.parse(valid.meta.ts as string) - Date.now())).toBeLessThan(5000);
      expect(valid.data.id).toBe(TEST_DEFAULTS.licenseId);
      expect(validationResponseBody({ valid: false }).meta).toMatchObject({ valid: false, code: "INVALID" });
    });
  });
});
