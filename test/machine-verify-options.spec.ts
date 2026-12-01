/**
 * 2026-11 hardening, B1 + B4: the verified machine exposes every signed field
 * and the raw payload, a plain `.mach` is bound to its fingerprint, the machine
 * options work, and `verifyLicenseAndMachine` cross-checks the pair.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { describe, expect, it } from "vitest";

import { SigningKeySet } from "../src/checkout/keySet.js";
import {
  verifyAndDecryptMachineFile,
  verifyMachineFileWithClaims,
  verifyMachineFileWithKeySet,
} from "../src/checkout/machineFile.js";
import { verifyLicenseAndMachine } from "../src/checkout/pair.js";
import { deriveHkdfKey, deriveLicenseFileKey, MACHINE_FILE_KEY_SALT } from "../src/crypto/hkdf.js";
import { base64Encode } from "../src/internal/base64.js";
import { CheckoutError } from "../src/errors.js";
import {
  FIXTURE_LICENSE_ID,
  FIXTURE_POLICY_ID,
  buildEd25519MachinePemWithKey,
  buildLicensePem,
  buildMachinePem,
  licensePayloadJsonWithAttributes,
  machinePayloadJsonWithAttributes,
  payloadJsonWithMeta,
  representativeLicensePayloadJson,
  representativeMachinePayloadJson,
} from "./helpers/checkoutFixtures.js";

const IAT = 1_767_225_600;
const NOW = IAT + 3600;
const KEY = "lic-abc123";
const FINGERPRINT = "fp-abc123";

function machineKey(): Uint8Array {
  const enc = new TextEncoder();
  return deriveHkdfKey(enc.encode(KEY), MACHINE_FILE_KEY_SALT, enc.encode(FINGERPRINT));
}

async function rejection(promise: Promise<unknown>): Promise<CheckoutError> {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(CheckoutError);
  return error as CheckoutError;
}

describe("B1: lossless verified machine", () => {
  it("exposes license_id, policy_id and the optional ids, and round-trips the raw payload", async () => {
    const payload = machinePayloadJsonWithAttributes({ owner_id: "o-1", group_id: "g-1", environment_id: "e-1" });
    const { pem, publicKey } = await buildMachinePem("ED25519_SIGN", payload);

    const { machine, raw } = await verifyMachineFileWithClaims(pem, "ED25519_SIGN", publicKey, undefined, NOW);

    expect(raw).toBe(payload);
    expect(machine.attributes.license_id).toBe(FIXTURE_LICENSE_ID);
    expect(machine.attributes.policy_id).toBe(FIXTURE_POLICY_ID);
    expect(machine.attributes.owner_id).toBe("o-1");
    expect(machine.attributes.group_id).toBe("g-1");
    expect(machine.attributes.environment_id).toBe("e-1");
  });

  // `license_id` and `policy_id` are signed by the server since 2026-09-06
  // (tamga-api 748edba) and are required on EVERY verified `.mach`, at every
  // entry point. Machine files issued earlier lack them and are refused:
  // check them out again.
  describe.each(["license_id", "policy_id"] as const)("a payload lacking the signed %s", (field) => {
    const payload = () => machinePayloadJsonWithAttributes({ [field]: undefined });

    it("is refused by verifyAndDecryptMachineFile, with no expectations set", async () => {
      const { pem, publicKey } = await buildMachinePem("ED25519_SIGN", payload());
      const error = await rejection(verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, undefined, NOW));
      expect(error.kind).toBe("invalid-json");
      expect(error.message).toContain(field);
    });

    it("is refused by verifyMachineFileWithClaims", async () => {
      const { pem, publicKey } = await buildMachinePem("ED25519_SIGN", payload());
      const error = await rejection(verifyMachineFileWithClaims(pem, "ED25519_SIGN", publicKey, undefined, NOW));
      expect(error.message).toContain(field);
    });

    it("is refused by verifyMachineFileWithKeySet", async () => {
      const { secretKey, publicKey } = ed25519.keygen();
      const pem = await buildEd25519MachinePemWithKey(payload(), secretKey);
      const keySet = SigningKeySet.fromPublicKeys([base64Encode(publicKey)]);
      const error = await rejection(verifyMachineFileWithKeySet(pem, keySet, undefined, NOW));
      expect(error.kind).toBe("invalid-json");
      expect(error.message).toContain(field);
    });

    it("is refused through an encrypted file too", async () => {
      const { pem, publicKey } = await buildMachinePem("ED25519_SIGN", payload(), machineKey());
      const error = await rejection(
        verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, { licenseKey: KEY, fingerprint: FINGERPRINT }, NOW),
      );
      expect(error.message).toContain(field);
    });

    it("is refused by the pair helper", async () => {
      const { secretKey, publicKey } = ed25519.keygen();
      const lic = await buildLicensePem(representativeLicensePayloadJson(), secretKey);
      const mach = await buildEd25519MachinePemWithKey(payload(), secretKey);
      const keySet = SigningKeySet.fromPublicKeys([base64Encode(publicKey)]);
      const error = await rejection(verifyLicenseAndMachine(lic, mach, KEY, FINGERPRINT, keySet, { now: NOW }));
      expect(error.kind).toBe("invalid-json");
      expect(error.message).toContain(field);
    });
  });

  it("accepts a fully formed machine payload at every entry point", async () => {
    const payload = machinePayloadJsonWithAttributes({ owner_id: "o-1", group_id: "g-1", environment_id: "e-1" });
    const { pem, publicKey } = await buildMachinePem("ED25519_SIGN", payload);
    await expect(verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, undefined, NOW)).resolves.toBeDefined();
    const { secretKey, publicKey: keySetKey } = ed25519.keygen();
    const keySetPem = await buildEd25519MachinePemWithKey(payload, secretKey);
    const keySet = SigningKeySet.fromPublicKeys([base64Encode(keySetKey)]);
    await expect(verifyMachineFileWithKeySet(keySetPem, keySet, undefined, NOW)).resolves.toMatchObject({
      machine: { attributes: { license_id: FIXTURE_LICENSE_ID, policy_id: FIXTURE_POLICY_ID } },
    });
  });

  it("a present id of the wrong type is a payload error even without expectations", async () => {
    const { pem, publicKey } = await buildMachinePem(
      "ED25519_SIGN",
      machinePayloadJsonWithAttributes({ license_id: 42 }),
    );
    const error = await rejection(verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, undefined, NOW));
    expect(error.kind).toBe("invalid-json");
  });
});

describe("B4: a plain .mach is bound to its fingerprint", () => {
  it("accepts the right fingerprint without a license key", async () => {
    const { pem, publicKey } = await buildMachinePem("ED25519_SIGN", representativeMachinePayloadJson());
    await expect(
      verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, { fingerprint: FINGERPRINT }, NOW),
    ).resolves.toBeDefined();
  });

  it("refuses another machine's fingerprint with FINGERPRINT_MISMATCH", async () => {
    const { pem, publicKey } = await buildMachinePem("ED25519_SIGN", representativeMachinePayloadJson());
    const error = await rejection(
      verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, { fingerprint: "fp-other" }, NOW),
    );
    expect(error.code).toBe("FINGERPRINT_MISMATCH");
  });

  it("does not compare when the caller passes no fingerprint", async () => {
    const { pem, publicKey } = await buildMachinePem("ED25519_SIGN", representativeMachinePayloadJson());
    await expect(verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, undefined, NOW)).resolves.toBeDefined();
  });

  it("still opens an encrypted file with both key parts", async () => {
    const { pem, publicKey } = await buildMachinePem("ED25519_SIGN", representativeMachinePayloadJson(), machineKey());
    await expect(
      verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, { licenseKey: KEY, fingerprint: FINGERPRINT }, NOW),
    ).resolves.toBeDefined();
    const error = await rejection(
      verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, { licenseKey: KEY }, NOW),
    );
    expect(error.kind).toBe("fingerprint-missing");
  });
});

describe("B4: machine options", () => {
  it("requireEncrypted refuses a plain file with ENCRYPTION_REQUIRED", async () => {
    const plain = await buildMachinePem("ED25519_SIGN", representativeMachinePayloadJson());
    const error = await rejection(
      verifyAndDecryptMachineFile(plain.pem, "ED25519_SIGN", plain.publicKey, undefined, NOW, {
        requireEncrypted: true,
      }),
    );
    expect(error.code).toBe("ENCRYPTION_REQUIRED");

    const encrypted = await buildMachinePem("ED25519_SIGN", representativeMachinePayloadJson(), machineKey());
    await expect(
      verifyAndDecryptMachineFile(
        encrypted.pem,
        "ED25519_SIGN",
        encrypted.publicKey,
        { licenseKey: KEY, fingerprint: FINGERPRINT },
        NOW,
        { requireEncrypted: true },
      ),
    ).resolves.toBeDefined();
  });

  it("requireExpiry refuses a file without exp with EXPIRY_REQUIRED", async () => {
    const { pem, publicKey } = await buildMachinePem("ED25519_SIGN", representativeMachinePayloadJson());
    const error = await rejection(
      verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, undefined, NOW, { requireExpiry: true }),
    );
    expect(error.code).toBe("EXPIRY_REQUIRED");
  });

  it("expectedLicenseId and expectedPolicyIds refuse a foreign machine file", async () => {
    const { pem, publicKey } = await buildMachinePem("ED25519_SIGN", representativeMachinePayloadJson());
    const wrongLicense = await rejection(
      verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, undefined, NOW, { expectedLicenseId: "lic-x" }),
    );
    expect(wrongLicense.code).toBe("LICENSE_MISMATCH");
    const wrongPolicy = await rejection(
      verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, undefined, NOW, { expectedPolicyIds: ["p-x"] }),
    );
    expect(wrongPolicy.code).toBe("POLICY_MISMATCH");
    await expect(
      verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, undefined, NOW, {
        expectedLicenseId: FIXTURE_LICENSE_ID,
        expectedPolicyIds: [FIXTURE_POLICY_ID],
      }),
    ).resolves.toBeDefined();
  });

  it("refuses an iat in the future with FILE_NOT_YET_VALID", async () => {
    const { pem, publicKey } = await buildMachinePem("ED25519_SIGN", representativeMachinePayloadJson());
    const error = await rejection(
      verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, undefined, IAT - 600),
    );
    expect(error.code).toBe("FILE_NOT_YET_VALID");
  });

  it("carries the verified machine on the exp error", async () => {
    const payload = payloadJsonWithMeta(representativeMachinePayloadJson(), { exp: NOW - 3600 });
    const { pem, publicKey } = await buildMachinePem("ED25519_SIGN", payload);
    const error = await rejection(verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, undefined, NOW));
    expect(error.kind).toBe("expired");
    expect(error.result?.raw).toBe(payload);
  });
});

describe("B4: verifyLicenseAndMachine", () => {
  async function pair(
    licensePayload = representativeLicensePayloadJson(),
    machinePayload = representativeMachinePayloadJson(),
    opts: { encrypted?: boolean } = {},
  ) {
    const { secretKey, publicKey } = ed25519.keygen();
    const lic = await buildLicensePem(licensePayload, secretKey, opts.encrypted ? deriveLicenseFileKey(KEY) : undefined);
    const mach = await buildEd25519MachinePemWithKey(machinePayload, secretKey, opts.encrypted ? machineKey() : undefined);
    return { lic, mach, keySet: SigningKeySet.fromPublicKeys([base64Encode(publicKey)]) };
  }

  it("works with no options at all, on the system clock", async () => {
    const { lic, mach, keySet } = await pair();
    const result = await verifyLicenseAndMachine(lic, mach, KEY, FINGERPRINT, keySet);
    expect(result.machine.machine.attributes.fingerprint).toBe(FINGERPRINT);
  });

  it("returns both verified results for a matching pair", async () => {
    const { lic, mach, keySet } = await pair();
    const result = await verifyLicenseAndMachine(lic, mach, KEY, FINGERPRINT, keySet, {
      expectedProductId: "01926b3e-0000-7000-8000-0000000000d1",
      now: NOW,
    });
    expect(result.license.license.id).toBe(FIXTURE_LICENSE_ID);
    expect(result.machine.machine.attributes.license_id).toBe(FIXTURE_LICENSE_ID);
  });

  it.each(["license_id", "policy_id"])("refuses a machine file without %s as a payload error, not a pass", async (field) => {
    const { lic, mach, keySet } = await pair(
      representativeLicensePayloadJson(),
      machinePayloadJsonWithAttributes({ [field]: undefined }),
    );
    const error = await rejection(verifyLicenseAndMachine(lic, mach, KEY, FINGERPRINT, keySet, { now: NOW }));
    expect(error.kind).toBe("invalid-json");
    expect(error.message).toContain(field);
  });

  it("refuses a machine file of another license with LICENSE_MISMATCH", async () => {
    const { lic, mach, keySet } = await pair(
      representativeLicensePayloadJson(),
      machinePayloadJsonWithAttributes({ license_id: "01926b3e-9999-7000-8000-000000000000" }),
    );
    const error = await rejection(verifyLicenseAndMachine(lic, mach, KEY, FINGERPRINT, keySet, { now: NOW }));
    expect(error.code).toBe("LICENSE_MISMATCH");
  });

  it("refuses a machine file of another policy with POLICY_MISMATCH", async () => {
    const { lic, mach, keySet } = await pair(
      representativeLicensePayloadJson(),
      machinePayloadJsonWithAttributes({ policy_id: "policy-other" }),
    );
    const error = await rejection(verifyLicenseAndMachine(lic, mach, KEY, FINGERPRINT, keySet, { now: NOW }));
    expect(error.code).toBe("POLICY_MISMATCH");
  });

  it("refuses another machine's fingerprint with FINGERPRINT_MISMATCH", async () => {
    const { lic, mach, keySet } = await pair();
    const error = await rejection(verifyLicenseAndMachine(lic, mach, KEY, "fp-copy", keySet, { now: NOW }));
    expect(error.code).toBe("FINGERPRINT_MISMATCH");
  });

  it("requireEncrypted applies to both files", async () => {
    const plain = await pair();
    expect(
      (await rejection(verifyLicenseAndMachine(plain.lic, plain.mach, KEY, FINGERPRINT, plain.keySet, { now: NOW, requireEncrypted: true }))).code,
    ).toBe("ENCRYPTION_REQUIRED");

    // An encrypted license with a plain machine file.
    const { secretKey, publicKey } = ed25519.keygen();
    const lic = await buildLicensePem(representativeLicensePayloadJson(), secretKey, deriveLicenseFileKey(KEY));
    const mach = await buildEd25519MachinePemWithKey(representativeMachinePayloadJson(), secretKey);
    const keySet = SigningKeySet.fromPublicKeys([base64Encode(publicKey)]);
    expect(
      (await rejection(verifyLicenseAndMachine(lic, mach, KEY, FINGERPRINT, keySet, { now: NOW, requireEncrypted: true }))).code,
    ).toBe("ENCRYPTION_REQUIRED");

    const both = await pair(undefined, undefined, { encrypted: true });
    await expect(
      verifyLicenseAndMachine(both.lic, both.mach, KEY, FINGERPRINT, both.keySet, { now: NOW, requireEncrypted: true }),
    ).resolves.toBeDefined();
  });

  it("applies the license state check to the license half", async () => {
    const { lic, mach, keySet } = await pair(licensePayloadJsonWithAttributes({ suspended: true }));
    const error = await rejection(verifyLicenseAndMachine(lic, mach, KEY, FINGERPRINT, keySet, { now: NOW }));
    expect(error.code).toBe("LICENSE_SUSPENDED");
  });

  it("passes requireExpiry and now through to the machine file", async () => {
    const { secretKey, publicKey } = ed25519.keygen();
    const withExp = (json: string) => payloadJsonWithMeta(json, { exp: NOW + 600 });
    const lic = await buildLicensePem(withExp(representativeLicensePayloadJson()), secretKey);
    const keySet = SigningKeySet.fromPublicKeys([base64Encode(publicKey)]);

    const machineWithoutExp = await buildEd25519MachinePemWithKey(representativeMachinePayloadJson(), secretKey);
    expect(
      (await rejection(verifyLicenseAndMachine(lic, machineWithoutExp, KEY, FINGERPRINT, keySet, { now: NOW, requireExpiry: true }))).code,
    ).toBe("EXPIRY_REQUIRED");

    const machineWithExp = await buildEd25519MachinePemWithKey(withExp(representativeMachinePayloadJson()), secretKey);
    await expect(
      verifyLicenseAndMachine(lic, machineWithExp, KEY, FINGERPRINT, keySet, { now: NOW, requireExpiry: true }),
    ).resolves.toBeDefined();
    // The same files are past their exp at a later trusted clock.
    expect(
      (await rejection(verifyLicenseAndMachine(lic, machineWithExp, KEY, FINGERPRINT, keySet, { now: NOW + 10_000 }))).kind,
    ).toBe("expired");
  });
});
