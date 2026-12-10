/**
 * A caller-supplied clock that is not a finite number must throw, never be
 * used: `NaN` makes every comparison false and `-Infinity` makes every file
 * look fresh, so either would silently switch the expiry and age checks off.
 */

import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { checkTimeClaims, referenceTime } from "../src/checkout/claims.js";
import { SigningKeySet } from "../src/checkout/keySet.js";
import { verifyLicenseFileWithClaims, verifyLicenseFileWithKeySet } from "../src/checkout/licenseFile.js";
import { verifyMachineFileWithClaims } from "../src/checkout/machineFile.js";
import { verifyOfflineProofV3 } from "../src/proof.js";
import {
  buildLicensePem,
  buildMachinePem,
  licensePayloadJsonExpiringAt,
  newSigningKey,
  payloadJsonWithMeta,
  representativeMachinePayloadJson,
} from "./helpers/checkoutFixtures.js";
import { toB64 } from "./helpers/mlDsa.js";

const NON_FINITE = [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY] as const;
const EXPIRED_AT = 1_700_000_000;

describe("referenceTime and checkTimeClaims", () => {
  it.each(NON_FINITE)("throw RangeError for now = %s", (now) => {
    expect(() => referenceTime(now)).toThrow(RangeError);
    expect(() => checkTimeClaims({ exp: EXPIRED_AT }, now, false, (e) => e)).toThrow(RangeError);
  });

  it("still default to the system clock when now is absent", () => {
    expect(Math.abs(referenceTime(undefined) - Date.now() / 1000)).toBeLessThan(5);
  });
});

describe("licence files", () => {
  async function expiredLicence() {
    const { secretKey, publicKey } = newSigningKey();
    const pem = await buildLicensePem(licensePayloadJsonExpiringAt(EXPIRED_AT), secretKey);
    return { pem, publicKey };
  }

  it.each(NON_FINITE)("refuse a positional now of %s instead of skipping expiry", async (now) => {
    const { pem, publicKey } = await expiredLicence();
    await expect(verifyLicenseFileWithClaims(pem, publicKey, undefined, now)).rejects.toThrow(RangeError);
  });

  it.each(NON_FINITE)("refuse options.now = %s, through a key set too", async (now) => {
    const { pem, publicKey } = await expiredLicence();
    await expect(verifyLicenseFileWithClaims(pem, publicKey, undefined, undefined, { now })).rejects.toThrow(
      RangeError,
    );
    const keySet = SigningKeySet.fromPublicKeys([toB64(publicKey)]);
    await expect(verifyLicenseFileWithKeySet(pem, keySet, undefined, now)).rejects.toThrow(RangeError);
  });
});

describe("machine files", () => {
  it.each(NON_FINITE)("refuse now = %s instead of skipping expiry", async (now) => {
    const payload = payloadJsonWithMeta(representativeMachinePayloadJson(), { exp: EXPIRED_AT });
    const { pem, publicKey } = await buildMachinePem(payload);
    await expect(verifyMachineFileWithClaims(pem, publicKey, undefined, now)).rejects.toThrow(RangeError);
    await expect(verifyMachineFileWithClaims(pem, publicKey, undefined, undefined, { now })).rejects.toThrow(
      RangeError,
    );
  });
});

describe("offline proofs", () => {
  const vectors = JSON.parse(
    readFileSync(new URL("./fixtures/ml-dsa/offline-proof-v3.json", import.meta.url), "utf8"),
  ) as {
    public_key_b64: string;
    expected: { account_id: string; machine_id: string; fingerprint: string };
    cases: Array<{ name: string; proof: string }>;
  };
  const keySet = SigningKeySet.fromPublicKeys([vectors.public_key_b64]);
  const proof = vectors.cases.find((c) => c.name === "valid")?.proof ?? "";
  const base = {
    accountId: vectors.expected.account_id,
    machineId: vectors.expected.machine_id,
    fingerprint: vectors.expected.fingerprint,
  };

  it.each(NON_FINITE)("refuse now = %s", (now) => {
    expect(() => verifyOfflineProofV3(proof, keySet, { ...base, maxAge: 60, now })).toThrow(RangeError);
  });

  it.each(NON_FINITE)("refuse maxAge = %s (use \"unlimited\")", (maxAge) => {
    expect(() => verifyOfflineProofV3(proof, keySet, { ...base, maxAge })).toThrow(RangeError);
  });

  it("still accept maxAge \"unlimited\" with no now", () => {
    expect(verifyOfflineProofV3(proof, keySet, { ...base, maxAge: "unlimited" }).payload.v).toBe(3);
  });
});
