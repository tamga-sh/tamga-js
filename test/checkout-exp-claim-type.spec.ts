import { describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";

import { verifyAndDecryptLicenseFile } from "../src/checkout/licenseFile.js";
import { verifyAndDecryptMachineFile } from "../src/checkout/machineFile.js";
import {
  buildLicensePem,
  buildMachinePem,
  representativeLicensePayloadJson,
  representativeMachinePayloadJson,
} from "./helpers/checkoutFixtures.js";

function withExp(payloadJson: string, exp: unknown): string {
  const parsed = JSON.parse(payloadJson) as { meta: Record<string, unknown> };
  parsed.meta.exp = exp;
  return JSON.stringify(parsed);
}

// A signed `exp` that is present but not a number must not be read as "no
// expiry": that would turn a malformed claim into a file that never expires.
const MALFORMED_EXP: ReadonlyArray<[string, unknown]> = [
  ["a numeric string", "1"],
  ["a boolean", false],
  ["an object", {}],
  ["an array", [1]],
];

describe("malformed exp claim", () => {
  it.each(MALFORMED_EXP)("rejects a license file whose exp is %s", async (_label, exp) => {
    const { secretKey, publicKey } = ed25519.keygen();
    const pem = await buildLicensePem(withExp(representativeLicensePayloadJson(), exp), secretKey);

    await expect(verifyAndDecryptLicenseFile(pem, publicKey)).rejects.toMatchObject({
      kind: "invalid-json",
    });
  });

  it.each(MALFORMED_EXP)("rejects a machine file whose exp is %s", async (_label, exp) => {
    const { pem, publicKey } = await buildMachinePem(
      "ED25519_SIGN",
      withExp(representativeMachinePayloadJson(), exp),
    );

    await expect(
      verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey),
    ).rejects.toMatchObject({ kind: "invalid-json" });
  });

  it("still treats a null exp like an absent one", async () => {
    const { secretKey, publicKey } = ed25519.keygen();
    const pem = await buildLicensePem(withExp(representativeLicensePayloadJson(), null), secretKey);

    await expect(verifyAndDecryptLicenseFile(pem, publicKey)).resolves.toBeDefined();
  });
});
