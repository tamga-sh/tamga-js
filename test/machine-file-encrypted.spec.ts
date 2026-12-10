import { describe, expect, it } from "vitest";
import { verifyAndDecryptMachineFile } from "../src/checkout/machineFile.js";
import { deriveHkdfKey } from "../src/crypto/hkdf.js";
import { CheckoutError } from "../src/errors.js";
import {
  buildMachinePem,
  buildSignedMachinePemFromEnc,
  representativeMachinePayloadJson,
} from "./helpers/checkoutFixtures.js";

const LICENSE_KEY = "lic-abc123";
const FINGERPRINT = "fp-abc123";
const HKDF_SALT = new TextEncoder().encode("tamga:machine-file-key-v1");

function hkdfKeyFor(licenseKey: string, fingerprint: string): Uint8Array {
  const enc = new TextEncoder();
  return deriveHkdfKey(enc.encode(licenseKey), HKDF_SALT, enc.encode(fingerprint));
}

describe("verifyAndDecryptMachineFile — encrypted, HKDF key derivation", () => {
  it("decrypts with the correct license key and fingerprint", async () => {
    const key = hkdfKeyFor(LICENSE_KEY, FINGERPRINT);
    const { publicKey, pem } = await buildMachinePem(representativeMachinePayloadJson(),
      key,
    );
    const machine = await verifyAndDecryptMachineFile(pem, publicKey, {
      licenseKey: LICENSE_KEY,
      fingerprint: FINGERPRINT,
    });
    expect(machine.attributes.fingerprint).toBe("fp-abc123");
  });

  it("fails cleanly with the wrong fingerprint (wrong derived key -> AEAD tag mismatch)", async () => {
    const key = hkdfKeyFor(LICENSE_KEY, FINGERPRINT);
    const { publicKey, pem } = await buildMachinePem(representativeMachinePayloadJson(),
      key,
    );
    await expect(
      verifyAndDecryptMachineFile(pem, publicKey, {
        licenseKey: LICENSE_KEY,
        fingerprint: "wrong-fingerprint",
      }),
    ).rejects.toThrow(CheckoutError);
  });

  it("throws fingerprintMissing-style licenseKeyMissing when no key material is supplied", async () => {
    const key = hkdfKeyFor(LICENSE_KEY, FINGERPRINT);
    const { publicKey, pem } = await buildMachinePem(representativeMachinePayloadJson(),
      key,
    );
    await expect(verifyAndDecryptMachineFile(pem, publicKey)).rejects.toMatchObject({
      kind: "license-key-missing",
    });
  });

  it("rejects an alg from an older format before attempting verification", async () => {
    // A file that would verify under its key, with an `alg` that is not one of
    // the two ML-DSA-87 strings: the exact-match gate must stop it first.
    const { publicKey, pem } = await buildSignedMachinePemFromEnc(
      Buffer.from(representativeMachinePayloadJson(), "utf8").toString("base64"),
      "base64+ecdsa-p256+v2",
    );
    await expect(verifyAndDecryptMachineFile(pem, publicKey)).rejects.toMatchObject({
      kind: "unsupported-algorithm",
    });
  });
});

/**
 * Structural failures inside an already-authenticated encrypted payload.
 *
 * These have to be built here rather than taken from
 * `test/fixtures/ml-dsa/`: the server cannot be asked to mint a
 * malformed certificate, and the fixture set ships no signing key, so a
 * hand-edited fixture would fail at the signature and never reach the code
 * under test. The signature on each file below is genuine.
 */
describe("verifyAndDecryptMachineFile — malformed encrypted payload", () => {
  const ALG = "aes-256-gcm+ml-dsa-87";
  const KEY_MATERIAL = { licenseKey: LICENSE_KEY, fingerprint: FINGERPRINT };
  const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64");

  it("refuses a payload with no . separator instead of slicing a nonce off the front", async () => {
    // The pre-fix reading of this format: one base64 blob, nonce = first 12
    // decoded bytes. A file shaped that way is not something the server emits.
    const oneBlob = b64(new Uint8Array(64));
    const { publicKey, pem } = await buildSignedMachinePemFromEnc(oneBlob, ALG);
    await expect(
      verifyAndDecryptMachineFile(pem, publicKey, KEY_MATERIAL),
    ).rejects.toMatchObject({ kind: "crypto" });
  });

  it("refuses a nonce that is not 12 bytes", async () => {
    const enc = `${b64(new Uint8Array(11))}.${b64(new Uint8Array(32))}`;
    const { publicKey, pem } = await buildSignedMachinePemFromEnc(enc, ALG);
    await expect(
      verifyAndDecryptMachineFile(pem, publicKey, KEY_MATERIAL),
    ).rejects.toMatchObject({ kind: "crypto" });
  });

  it("refuses a ciphertext too short to hold a GCM tag", async () => {
    const enc = `${b64(new Uint8Array(12))}.${b64(new Uint8Array(15))}`;
    const { publicKey, pem } = await buildSignedMachinePemFromEnc(enc, ALG);
    await expect(
      verifyAndDecryptMachineFile(pem, publicKey, KEY_MATERIAL),
    ).rejects.toMatchObject({ kind: "crypto" });
  });

  it("reports invalid base64 when either half is not base64", async () => {
    const { publicKey, pem } = await buildSignedMachinePemFromEnc("not-base64!.also-not-base64!",
      ALG,
    );
    await expect(
      verifyAndDecryptMachineFile(pem, publicKey, KEY_MATERIAL),
    ).rejects.toMatchObject({ kind: "invalid-base64" });
  });

  it("refuses an alg whose signing suffix is empty", async () => {
    const { publicKey, pem } = await buildSignedMachinePemFromEnc(b64(new Uint8Array(32)),
      "base64++v2",
    );
    await expect(
      verifyAndDecryptMachineFile(pem, publicKey),
    ).rejects.toMatchObject({ kind: "unsupported-algorithm" });
  });

  it("refuses an unknown encoding prefix before any crypto is attempted", async () => {
    const { publicKey, pem } = await buildSignedMachinePemFromEnc(b64(new Uint8Array(32)),
      "rot13+ml-dsa-87",
    );
    await expect(
      verifyAndDecryptMachineFile(pem, publicKey),
    ).rejects.toMatchObject({ kind: "unsupported-algorithm" });
  });
});

describe("verifyAndDecryptMachineFile — enc separator handling", () => {
  const ALG = "aes-256-gcm+ml-dsa-87";
  const KEY_MATERIAL = { licenseKey: LICENSE_KEY, fingerprint: FINGERPRINT };
  const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64");

  it("refuses a second . separator instead of decoding past it", async () => {
    const enc = `${b64(new Uint8Array(12))}.${b64(new Uint8Array(32))}.${b64(new Uint8Array(8))}`;
    const { publicKey, pem } = await buildSignedMachinePemFromEnc(enc, ALG);
    await expect(
      verifyAndDecryptMachineFile(pem, publicKey, KEY_MATERIAL),
    ).rejects.toMatchObject({ kind: "invalid-base64" });
  });

  it("refuses junk characters inside either half", async () => {
    const enc = `${b64(new Uint8Array(12))}.${b64(new Uint8Array(32))}!!`;
    const { publicKey, pem } = await buildSignedMachinePemFromEnc(enc, ALG);
    await expect(
      verifyAndDecryptMachineFile(pem, publicKey, KEY_MATERIAL),
    ).rejects.toMatchObject({ kind: "invalid-base64" });
  });

  it("round-trips the real layout, proving the halves are decoded independently", async () => {
    // The positive control for the two refusals above: same builder, same
    // scheme, correct `"<nonce_b64>.<cipher_b64>"` shape.
    const key = hkdfKeyFor(LICENSE_KEY, FINGERPRINT);
    const { publicKey, pem } = await buildMachinePem(representativeMachinePayloadJson(),
      key,
    );
    const cert = JSON.parse(
      Buffer.from(
        pem.trim().split("\n")[1] as string,
        "base64",
      ).toString("utf8"),
    ) as { enc: string };
    expect(cert.enc.split(".")).toHaveLength(2);
    await expect(
      verifyAndDecryptMachineFile(pem, publicKey, KEY_MATERIAL),
    ).resolves.toBeDefined();
  });
});

describe("verifyAndDecryptMachineFile — malformed signed meta", () => {
  const ALG = "base64+ml-dsa-87";
  const b64 = (s: string): string => Buffer.from(s, "utf8").toString("base64");

  /** Every one of these must fail loud rather than skip the expiry check. */
  it.each([
    ["null", "null"],
    ["an array", "[]"],
    ["a string", '"nope"'],
    ["a number", "1767225600"],
    ["absent", undefined],
  ])("refuses a payload whose meta is %s", async (_label, metaJson) => {
    const payload =
      metaJson === undefined
        ? '{"data":{"type":"machines","id":"x","attributes":{}}}'
        : `{"data":{"type":"machines","id":"x","attributes":{}},"meta":${metaJson}}`;
    const { publicKey, pem } = await buildSignedMachinePemFromEnc(b64(payload),
      ALG,
    );
    await expect(
      verifyAndDecryptMachineFile(pem, publicKey),
    ).rejects.toMatchObject({ kind: "invalid-json" });
  });
});
