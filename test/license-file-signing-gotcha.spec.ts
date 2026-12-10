import { describe, expect, it } from "vitest";
import { SIGNING_CONTEXTS, verifyMlDsa87 } from "../src/crypto/mlDsa.js";
import { verifyAndDecryptLicenseFile } from "../src/checkout/licenseFile.js";
import { base64Encode, base64Decode } from "../src/internal/base64.js";
import { representativeLicensePayloadJson, newSigningKey } from "./helpers/checkoutFixtures.js";
import { CONTEXT, sign } from "./helpers/mlDsa.js";

/**
 * ⚠️ Regression test pinning the single highest-risk interop bug in a
 * from-scratch reimplementation of the `.lic`/`.mach` format: the
 * signature covers `enc`'s base64 **string** bytes, never its decoded
 * bytes. See `src/checkout/licenseFile.ts`'s module doc comment.
 */
describe("license file signing gotcha — string bytes, not decoded bytes", () => {
  it("a signature computed over enc's DECODED bytes does not verify against enc's STRING bytes", () => {
    const { secretKey, publicKey } = newSigningKey();
    const payload = representativeLicensePayloadJson();
    const encString = base64Encode(new TextEncoder().encode(payload));
    const decodedEncBytes = base64Decode(encString);

    // Sign over the DECODED bytes — the wrong way to do it.
    const wrongSignature = sign(decodedEncBytes, secretKey, CONTEXT.licenseFile);

    // verifyMlDsa87 (used by verifyAndDecryptLicenseFile) always verifies
    // against the base64 STRING bytes, so this signature must NOT verify.
    const stringBytes = new TextEncoder().encode(encString);
    expect(verifyMlDsa87(stringBytes, wrongSignature, publicKey, SIGNING_CONTEXTS.licenseFile)).toBe(false);
  });

  it("verifyAndDecryptLicenseFile rejects a full .lic file signed over decoded bytes instead of the base64 string", async () => {
    const { secretKey, publicKey } = newSigningKey();
    const payload = representativeLicensePayloadJson();
    const encString = base64Encode(new TextEncoder().encode(payload));
    const decodedEncBytes = base64Decode(encString);

    // Build a PEM the WRONG way: sign over decoded bytes.
    const wrongSignature = sign(decodedEncBytes, secretKey, CONTEXT.licenseFile);
    const certJson = JSON.stringify({
      enc: encString,
      sig: base64Encode(wrongSignature),
      alg: "base64+ml-dsa-87",
    });
    const pemBody = base64Encode(new TextEncoder().encode(certJson));
    const pem = `-----BEGIN LICENSE FILE-----\n${pemBody}\n-----END LICENSE FILE-----`;

    await expect(verifyAndDecryptLicenseFile(pem, publicKey)).rejects.toThrow();
  });

  it("verifyAndDecryptLicenseFile accepts the same payload signed correctly over the base64 STRING bytes", async () => {
    const { secretKey, publicKey } = newSigningKey();
    const payload = representativeLicensePayloadJson();
    const encString = base64Encode(new TextEncoder().encode(payload));

    const correctSignature = sign(new TextEncoder().encode(encString), secretKey, CONTEXT.licenseFile);
    const certJson = JSON.stringify({
      enc: encString,
      sig: base64Encode(correctSignature),
      alg: "base64+ml-dsa-87",
    });
    const pemBody = base64Encode(new TextEncoder().encode(certJson));
    const pem = `-----BEGIN LICENSE FILE-----\n${pemBody}\n-----END LICENSE FILE-----`;

    const license = await verifyAndDecryptLicenseFile(pem, publicKey);
    expect(license.attributes.key).toBe("lic-abc123");
  });
});
