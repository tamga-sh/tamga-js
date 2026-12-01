/**
 * 2026-11 hardening, B1 + B3: the verified license exposes every signed field
 * and the raw payload, and each verify option passes and fails as specified.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { describe, expect, it } from "vitest";

import { verifyAndDecryptLicenseFile, verifyLicenseFileWithClaims, verifyLicenseFileWithKeySet } from "../src/checkout/licenseFile.js";
import { SigningKeySet } from "../src/checkout/keySet.js";
import { deriveLicenseFileKey } from "../src/crypto/hkdf.js";
import { base64Encode } from "../src/internal/base64.js";
import { CheckoutError } from "../src/errors.js";
import {
  FIXTURE_LICENSE_ID,
  FIXTURE_POLICY_ID,
  FIXTURE_PRODUCT_ID,
  buildLicensePem,
  licensePayloadJsonWithAttributes,
  payloadJsonWithMeta,
  representativeLicensePayloadJson,
} from "./helpers/checkoutFixtures.js";

const IAT = 1_767_225_600;
const NOW = IAT + 3600;
const KEY = "lic-abc123";

async function pemFor(payloadJson: string, encrypted = false) {
  const { secretKey, publicKey } = ed25519.keygen();
  const pem = await buildLicensePem(
    payloadJson,
    secretKey,
    encrypted ? deriveLicenseFileKey(KEY) : undefined,
  );
  return { pem, publicKey };
}

async function rejection(promise: Promise<unknown>): Promise<CheckoutError> {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(CheckoutError);
  return error as CheckoutError;
}

describe("B1: lossless verified license", () => {
  it("exposes the signed ids and limits, and round-trips the raw payload", async () => {
    const payload = licensePayloadJsonWithAttributes({
      owner_id: "owner-1",
      max_cores: 8,
      max_memory: 16384,
      max_disk: 512000,
      max_processes: 4,
      entitlements: ["export", "pro"],
      a_future_field: { nested: true },
    });
    const { pem, publicKey } = await pemFor(payload);

    const verified = await verifyLicenseFileWithClaims(pem, publicKey, KEY, NOW);

    expect(verified.raw).toBe(payload);
    const attributes = verified.license.attributes;
    expect(attributes.policy_id).toBe(FIXTURE_POLICY_ID);
    expect(attributes.product_id).toBe(FIXTURE_PRODUCT_ID);
    expect(attributes.owner_id).toBe("owner-1");
    expect(attributes.max_cores).toBe(8);
    expect(attributes.max_memory).toBe(16384);
    expect(attributes.max_disk).toBe(512000);
    expect(attributes.max_processes).toBe(4);
    expect(attributes.entitlements).toEqual(["export", "pro"]);
    expect((JSON.parse(verified.raw) as { data: { attributes: Record<string, unknown> } }).data.attributes.a_future_field).toEqual({ nested: true });
  });

  it.each(["policy_id", "product_id"])("refuses a verified payload without the signed %s", async (field) => {
    const payload = licensePayloadJsonWithAttributes({ [field]: undefined });
    const { pem, publicKey } = await pemFor(payload);

    const error = await rejection(verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW));
    expect(error.kind).toBe("invalid-json");
    expect(error.message).toContain(field);
    expect(error.result).toBeUndefined();
  });
});

describe("B3: expectedProductId / expectedPolicyIds", () => {
  it("accepts the expected product and policy", async () => {
    const { pem, publicKey } = await pemFor(representativeLicensePayloadJson());
    await expect(
      verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW, {
        expectedProductId: FIXTURE_PRODUCT_ID,
        expectedPolicyIds: ["other", FIXTURE_POLICY_ID],
      }),
    ).resolves.toBeDefined();
  });

  it("refuses another product with PRODUCT_MISMATCH", async () => {
    const { pem, publicKey } = await pemFor(representativeLicensePayloadJson());
    const error = await rejection(
      verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW, { expectedProductId: "product-b" }),
    );
    expect(error.kind).toBe("product-mismatch");
    expect(error.code).toBe("PRODUCT_MISMATCH");
  });

  it("refuses a policy outside the set with POLICY_MISMATCH", async () => {
    const { pem, publicKey } = await pemFor(representativeLicensePayloadJson());
    const error = await rejection(
      verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW, { expectedPolicyIds: ["p-1", "p-2"] }),
    );
    expect(error.code).toBe("POLICY_MISMATCH");
  });
});

describe("B3: requireEncrypted / requireExpiry", () => {
  it("refuses a plain file with ENCRYPTION_REQUIRED, but not an encrypted one", async () => {
    const plain = await pemFor(representativeLicensePayloadJson());
    const encrypted = await pemFor(representativeLicensePayloadJson(), true);

    const error = await rejection(
      verifyAndDecryptLicenseFile(plain.pem, plain.publicKey, KEY, NOW, { requireEncrypted: true }),
    );
    expect(error.code).toBe("ENCRYPTION_REQUIRED");
    await expect(
      verifyAndDecryptLicenseFile(encrypted.pem, encrypted.publicKey, KEY, NOW, {
        requireEncrypted: true,
      }),
    ).resolves.toBeDefined();
  });

  it("checks the encryption requirement after the signature, so a forged file is still a forgery", async () => {
    const { pem } = await pemFor(representativeLicensePayloadJson());
    const other = ed25519.keygen().publicKey;
    const error = await rejection(
      verifyAndDecryptLicenseFile(pem, other, KEY, NOW, { requireEncrypted: true }),
    );
    expect(error.kind).toBe("crypto");
    expect(error.reason).toBe("signature");
  });

  it("refuses a file with no exp when requireExpiry is set (EXPIRY_REQUIRED)", async () => {
    const { pem, publicKey } = await pemFor(representativeLicensePayloadJson());
    const error = await rejection(
      verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW, { requireExpiry: true }),
    );
    expect(error.code).toBe("EXPIRY_REQUIRED");
  });

  it("accepts a file with exp when requireExpiry is set", async () => {
    const payload = payloadJsonWithMeta(representativeLicensePayloadJson(), { exp: NOW + 600 });
    const { pem, publicKey } = await pemFor(payload);
    await expect(
      verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW, { requireExpiry: true }),
    ).resolves.toBeDefined();
  });
});

describe("B3: enforceLicenseState (default on)", () => {
  it("refuses a suspended license with LICENSE_SUSPENDED, carrying the verified result", async () => {
    const payload = licensePayloadJsonWithAttributes({ suspended: true, name: "Grace Corp" });
    const { pem, publicKey } = await pemFor(payload);

    const error = await rejection(verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW));
    expect(error.code).toBe("LICENSE_SUSPENDED");
    expect(error.result?.raw).toBe(payload);
    expect((error.result?.license as { attributes: { name: string } }).attributes.name).toBe("Grace Corp");
  });

  it("refuses an expired license with LICENSE_EXPIRED, carrying the verified result", async () => {
    const expiry = new Date((NOW - 3600) * 1000).toISOString();
    const payload = licensePayloadJsonWithAttributes({ expiry, max_machines: 7 });
    const { pem, publicKey } = await pemFor(payload);

    const error = await rejection(verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW));
    expect(error.code).toBe("LICENSE_EXPIRED");
    expect((error.result?.license as { attributes: { max_machines: number } }).attributes.max_machines).toBe(7);
  });

  it("tolerates 60 s of skew past the license expiry, not more", async () => {
    const expiry = new Date((NOW - 30) * 1000).toISOString();
    const { pem, publicKey } = await pemFor(licensePayloadJsonWithAttributes({ expiry }));
    await expect(verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW)).resolves.toBeDefined();
    const error = await rejection(verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW + 120));
    expect(error.code).toBe("LICENSE_EXPIRED");
  });

  it("returns a suspended or expired license unchecked when enforceLicenseState is false", async () => {
    const payload = licensePayloadJsonWithAttributes({
      suspended: true,
      expiry: new Date((NOW - 86400) * 1000).toISOString(),
    });
    const { pem, publicKey } = await pemFor(payload);
    const license = await verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW, {
      enforceLicenseState: false,
    });
    expect(license.attributes.suspended).toBe(true);
  });

  it("carries the verified file on the signed exp error too", async () => {
    const payload = payloadJsonWithMeta(representativeLicensePayloadJson(), { exp: NOW - 3600 });
    const { pem, publicKey } = await pemFor(payload);
    const error = await rejection(verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW));
    expect(error.kind).toBe("expired");
    expect(error.result?.raw).toBe(payload);
  });
});

describe("B3: product and policy are checked before time and state", () => {
  const OTHER_PRODUCT = { expectedProductId: "product-b" } as const;

  it("an expired file of another product is PRODUCT_MISMATCH, not LICENSE_EXPIRED, and exposes nothing", async () => {
    const payload = licensePayloadJsonWithAttributes({
      expiry: new Date((NOW - 86400) * 1000).toISOString(),
    });
    const { pem, publicKey } = await pemFor(payload);
    const error = await rejection(verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW, OTHER_PRODUCT));
    expect(error.code).toBe("PRODUCT_MISMATCH");
    expect(error.result).toBeUndefined();
  });

  it("a suspended file of another product is PRODUCT_MISMATCH, not LICENSE_SUSPENDED", async () => {
    const { pem, publicKey } = await pemFor(licensePayloadJsonWithAttributes({ suspended: true }));
    const error = await rejection(verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW, OTHER_PRODUCT));
    expect(error.code).toBe("PRODUCT_MISMATCH");
    expect(error.result).toBeUndefined();
  });

  it("a file past its signed exp, of another policy, is POLICY_MISMATCH, not the exp error", async () => {
    const payload = payloadJsonWithMeta(representativeLicensePayloadJson(), { exp: NOW - 3600 });
    const { pem, publicKey } = await pemFor(payload);
    const error = await rejection(
      verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW, { expectedPolicyIds: ["policy-x"] }),
    );
    expect(error.code).toBe("POLICY_MISMATCH");
    expect(error.result).toBeUndefined();
  });

  it("an iat in the future on another product is PRODUCT_MISMATCH, not FILE_NOT_YET_VALID", async () => {
    const { pem, publicKey } = await pemFor(representativeLicensePayloadJson());
    const error = await rejection(
      verifyAndDecryptLicenseFile(pem, publicKey, KEY, IAT - 600, OTHER_PRODUCT),
    );
    expect(error.code).toBe("PRODUCT_MISMATCH");
  });

  it("the expected product with an expired file still reaches the state error, carrying the file", async () => {
    const payload = licensePayloadJsonWithAttributes({ suspended: true });
    const { pem, publicKey } = await pemFor(payload);
    const error = await rejection(
      verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW, { expectedProductId: FIXTURE_PRODUCT_ID }),
    );
    expect(error.code).toBe("LICENSE_SUSPENDED");
    expect(error.result?.raw).toBe(payload);
  });
});

describe("B3: requiredEntitlements", () => {
  it("is exact and case-sensitive: \"Pro\" required, \"pro\" signed is ENTITLEMENTS_MISSING", async () => {
    const { pem, publicKey } = await pemFor(licensePayloadJsonWithAttributes({ entitlements: ["pro"] }));
    const error = await rejection(
      verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW, { requiredEntitlements: ["Pro"] }),
    );
    expect(error.code).toBe("ENTITLEMENTS_MISSING");
  });

  it("passes when every code is held", async () => {
    const { pem, publicKey } = await pemFor(
      licensePayloadJsonWithAttributes({ entitlements: ["export", "pro"] }),
    );
    await expect(
      verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW, { requiredEntitlements: ["pro"] }),
    ).resolves.toBeDefined();
  });

  it("names the missing codes with ENTITLEMENTS_MISSING", async () => {
    const { pem, publicKey } = await pemFor(licensePayloadJsonWithAttributes({ entitlements: ["pro"] }));
    const error = await rejection(
      verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW, { requiredEntitlements: ["pro", "export"] }),
    );
    expect(error.code).toBe("ENTITLEMENTS_MISSING");
    expect(error.message).toContain("export");
  });

  it("fails closed with ENTITLEMENTS_UNAVAILABLE when the file has no signed list", async () => {
    const { pem, publicKey } = await pemFor(representativeLicensePayloadJson());
    const error = await rejection(
      verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW, { requiredEntitlements: ["pro"] }),
    );
    expect(error.code).toBe("ENTITLEMENTS_UNAVAILABLE");
  });
});

describe("always-on checks", () => {
  it("compares the key of a plain file in the payload: LICENSE_KEY_MISMATCH", async () => {
    const { pem, publicKey } = await pemFor(representativeLicensePayloadJson());
    const error = await rejection(verifyAndDecryptLicenseFile(pem, publicKey, "lic-WRONG", NOW));
    expect(error.code).toBe("LICENSE_KEY_MISMATCH");
    expect(error.result).toBeUndefined();
  });

  it("does not compare when the file carries no key or the caller passed none", async () => {
    const noKey = await pemFor(licensePayloadJsonWithAttributes({ key: null }));
    await expect(verifyAndDecryptLicenseFile(noKey.pem, noKey.publicKey, "anything", NOW)).resolves.toBeDefined();
    const plain = await pemFor(representativeLicensePayloadJson());
    await expect(verifyAndDecryptLicenseFile(plain.pem, plain.publicKey, undefined, NOW)).resolves.toBeDefined();
  });

  it("refuses an iat in the future with FILE_NOT_YET_VALID (a rolled-back clock)", async () => {
    const { pem, publicKey } = await pemFor(representativeLicensePayloadJson());
    const error = await rejection(verifyAndDecryptLicenseFile(pem, publicKey, KEY, IAT - 600));
    expect(error.code).toBe("FILE_NOT_YET_VALID");
    await expect(verifyAndDecryptLicenseFile(pem, publicKey, KEY, IAT - 30)).resolves.toBeDefined();
  });

  it("takes the trusted clock from options.now over the positional argument", async () => {
    const payload = payloadJsonWithMeta(representativeLicensePayloadJson(), { exp: NOW + 100 });
    const { pem, publicKey } = await pemFor(payload);
    const error = await rejection(
      verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW, { now: NOW + 10_000 }),
    );
    expect(error.kind).toBe("expired");
  });
});

describe("the same options through a key set", () => {
  it("applies them on verifyLicenseFileWithKeySet", async () => {
    const { secretKey, publicKey } = ed25519.keygen();
    const pem = await buildLicensePem(representativeLicensePayloadJson(), secretKey);
    const keySet = SigningKeySet.fromPublicKeys([base64Encode(publicKey)]);

    await expect(
      verifyLicenseFileWithKeySet(pem, keySet, KEY, NOW, { expectedProductId: FIXTURE_PRODUCT_ID }),
    ).resolves.toMatchObject({ license: { id: FIXTURE_LICENSE_ID } });
    const error = await rejection(
      verifyLicenseFileWithKeySet(pem, keySet, KEY, NOW, { requireEncrypted: true }),
    );
    expect(error.code).toBe("ENCRYPTION_REQUIRED");
  });
});

describe("B6: the license key is not printed", () => {
  it("hides attributes.key from JSON.stringify, spread and util.inspect, but keeps it readable", async () => {
    const { pem, publicKey } = await pemFor(representativeLicensePayloadJson());
    const license = await verifyAndDecryptLicenseFile(pem, publicKey, KEY, NOW);

    expect(license.attributes.key).toBe("lic-abc123");
    expect(JSON.stringify(license)).not.toContain("lic-abc123");
    expect(JSON.stringify(license)).toContain("***");
    expect(Object.keys(license.attributes)).not.toContain("key");
    const { inspect } = await import("node:util");
    expect(inspect(license, { depth: 5 })).not.toContain("lic-abc123");
  });
});
