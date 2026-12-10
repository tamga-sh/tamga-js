/**
 * The defect this change exists to fix: an offline file signed **before** a
 * signing-key rotation must still verify. When no key in the set verifies a
 * file, it is a signature failure listing the set's kids, and the unverified
 * payload is never opened to say more.
 *
 * ⚠️ These files are built by this repository (`test/helpers/checkoutFixtures.ts`)
 * and are therefore **not** evidence of interop — see that file's header and
 * `test/fixtures/ml-dsa/PROVENANCE.md`. They are used here for the
 * negative and structural space the server will not mint on demand: a file
 * naming a key nobody holds, and a file naming a key held by someone who did
 * not sign it. The wire-format claims they rest on are pinned elsewhere, by
 * server-minted certificates; the `kid` rule itself is pinned by independent
 * vectors in `test/signing-key-id.spec.ts`.
 */

import { describe, expect, it } from "vitest";

import { SigningKeySet } from "../src/checkout/keySet.js";
import { verifyLicenseFileWithKeySet } from "../src/checkout/licenseFile.js";
import { verifyMachineFileWithKeySet } from "../src/checkout/machineFile.js";
import { signingKeyId } from "../src/crypto/keyId.js";
import { deriveLicenseFileKey, deriveHkdfKey, MACHINE_FILE_KEY_SALT } from "../src/crypto/hkdf.js";
import { CheckoutError } from "../src/errors.js";
import { base64Decode, base64Encode } from "../src/internal/base64.js";
import {
  buildLicensePem,
  buildMachinePemWithKey,
  licensePayloadJsonWithKid,
  machinePayloadJsonWithKid,
  licensePayloadJsonExpiringAt,
  newSigningKey,
} from "./helpers/checkoutFixtures.js";

const ISSUED_AT = 1767225600;
const LICENSE_KEY = "TEST-KEY-0000-1111";
const FINGERPRINT = "fp-abc123";

/**
 * Rewrites a machine file's `alg` field in place, leaving the signature over
 * `enc` intact — `alg` is not covered by the signature, so this produces a file
 * the signature gate would happily pass.
 */
function rewriteAlg(pem: string, alg: string): string {
  const body = pem
    .replace("-----BEGIN MACHINE FILE-----", "")
    .replace("-----END MACHINE FILE-----", "")
    .trim();
  const cert = JSON.parse(new TextDecoder().decode(base64Decode(body))) as Record<string, unknown>;
  cert.alg = alg;
  const rebuilt = base64Encode(new TextEncoder().encode(JSON.stringify(cert)));
  return `-----BEGIN MACHINE FILE-----\n${rebuilt}\n-----END MACHINE FILE-----`;
}

/**
 * Asserts a signature failure whose message names exactly the set's kids — and
 * not `fileKid`, the claim inside the unverified payload, unless the set holds it.
 */
async function expectNoVerifyingKey(promise: Promise<unknown>, keySet: SigningKeySet, fileKid?: string): Promise<void> {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(CheckoutError);
  expect(error).toMatchObject({ kind: "crypto", reason: "signature" });
  const message = (error as CheckoutError).message;
  for (const kid of keySet.keyIds) expect(message).toContain(kid);
  if (fileKid !== undefined && !keySet.has(fileKid)) expect(message).not.toContain(fileKid);
  expect(message).not.toMatch(/[\r\n]/);
}

/** A keypair plus the base64 public key and the `kid` the server would name it by. */
function signingKeypair(): { secretKey: Uint8Array; publicKeyB64: string; kid: string } {
  const { secretKey, publicKey } = newSigningKey();
  const publicKeyB64 = base64Encode(publicKey);
  return { secretKey, publicKeyB64, kid: signingKeyId(publicKeyB64) };
}

describe("a license file signed before a key rotation still verifies", () => {
  it("verifies against the retired key its kid names, not the current one", async () => {
    const oldKey = signingKeypair();
    const newKey = signingKeypair();
    const pem = await buildLicensePem(licensePayloadJsonWithKid(oldKey.kid), oldKey.secretKey);

    // The account has rotated: the new key is active, the old one retired but
    // still published. Both are in the set.
    const keySet = SigningKeySet.fromPublicKeys([newKey.publicKeyB64, oldKey.publicKeyB64]);

    const verified = await verifyLicenseFileWithKeySet(pem, keySet, undefined, ISSUED_AT);

    expect(verified.claims.kid).toBe(oldKey.kid);
    expect(verified.license.id).toBe("01926b3e-0000-7000-8000-000000000000");
  });

  it("is exactly the case a single-key set gets wrong", async () => {
    // The regression this whole change is about, stated as a test: with only
    // the post-rotation key on hand, the authentic file is refused.
    const oldKey = signingKeypair();
    const newKey = signingKeypair();
    const pem = await buildLicensePem(licensePayloadJsonWithKid(oldKey.kid), oldKey.secretKey);

    const staleSet = SigningKeySet.fromPublicKeys([newKey.publicKeyB64]);

    await expectNoVerifyingKey(verifyLicenseFileWithKeySet(pem, staleSet, undefined, ISSUED_AT), staleSet, oldKey.kid);
    // ...and adding the retired key is all it takes to fix it.
    const fullSet = SigningKeySet.fromPublicKeys([newKey.publicKeyB64, oldKey.publicKeyB64]);
    await expect(
      verifyLicenseFileWithKeySet(pem, fullSet, undefined, ISSUED_AT),
    ).resolves.toBeDefined();
  });

  it("verifies with a key the published set marks retired", async () => {
    // Only signed validation responses skip retired keys; a file can predate
    // the rotation.
    const oldKey = signingKeypair();
    const newKey = signingKeypair();
    const pem = await buildLicensePem(licensePayloadJsonWithKid(oldKey.kid), oldKey.secretKey);
    const row = (key: typeof oldKey, status: string) => ({
      id: key.kid,
      type: "signing-keys" as const,
      attributes: { algorithm: "ml_dsa_87", publicKey: key.publicKeyB64, status, created: "2026-01-01T00:00:00Z" },
    });
    const keySet = SigningKeySet.fromResources([row(newKey, "active"), row(oldKey, "retired")]);
    expect(keySet.isRetired(oldKey.kid)).toBe(true);

    await expect(verifyLicenseFileWithKeySet(pem, keySet, undefined, ISSUED_AT)).resolves.toBeDefined();
    const machine = await buildMachinePemWithKey(machinePayloadJsonWithKid(oldKey.kid), oldKey.secretKey);
    await expect(verifyMachineFileWithKeySet(machine, keySet, undefined, ISSUED_AT)).resolves.toBeDefined();
  });

  it("verifies an encrypted file signed before the rotation", async () => {
    const oldKey = signingKeypair();
    const pem = await buildLicensePem(
      licensePayloadJsonWithKid(oldKey.kid),
      oldKey.secretKey,
      deriveLicenseFileKey(LICENSE_KEY),
    );
    const keySet = SigningKeySet.fromPublicKeys([signingKeypair().publicKeyB64, oldKey.publicKeyB64]);

    const verified = await verifyLicenseFileWithKeySet(pem, keySet, LICENSE_KEY, ISSUED_AT);

    expect(verified.claims.kid).toBe(oldKey.kid);
  });

  it("still enforces the signed exp claim", async () => {
    // Selecting the right key must not become a way round expiry.
    const key = signingKeypair();
    const payload = JSON.parse(licensePayloadJsonExpiringAt(ISSUED_AT - 3600)) as {
      meta: Record<string, unknown>;
    };
    payload.meta.kid = key.kid;
    const pem = await buildLicensePem(JSON.stringify(payload), key.secretKey);
    const keySet = SigningKeySet.fromPublicKeys([key.publicKeyB64]);

    await expect(verifyLicenseFileWithKeySet(pem, keySet, undefined, ISSUED_AT)).rejects.toThrow(
      /expired/,
    );
  });
});

describe("no key in the set verifies the file", () => {
  it("names a key nobody holds → a signature failure listing the set's kids", async () => {
    const key = signingKeypair();
    const pem = await buildLicensePem(licensePayloadJsonWithKid("0f0f0f0f0f0f0f0f"), key.secretKey);
    const keySet = SigningKeySet.fromPublicKeys([signingKeypair().publicKeyB64, signingKeypair().publicKeyB64]);

    await expectNoVerifyingKey(verifyLicenseFileWithKeySet(pem, keySet, undefined, ISSUED_AT), keySet, "0f0f0f0f0f0f0f0f");
  });

  it("never echoes the unverified kid, so a crafted one cannot inject a log line", async () => {
    const key = signingKeypair();
    const crafted = "0f0f\nERROR forged entry";
    const pem = await buildLicensePem(licensePayloadJsonWithKid(crafted), key.secretKey);
    const keySet = SigningKeySet.fromPublicKeys([signingKeypair().publicKeyB64]);

    await expectNoVerifyingKey(verifyLicenseFileWithKeySet(pem, keySet, undefined, ISSUED_AT), keySet, crafted);
  });

  it("caps the kids it lists", async () => {
    const pem = await buildLicensePem(licensePayloadJsonWithKid("0f0f0f0f0f0f0f0f"), signingKeypair().secretKey);
    const keys = Array.from({ length: 10 }, () => signingKeypair());
    const keySet = SigningKeySet.fromPublicKeys(keys.map((k) => k.publicKeyB64));

    const error = await verifyLicenseFileWithKeySet(pem, keySet, undefined, ISSUED_AT).catch((e: unknown) => e);
    const message = (error as CheckoutError).message;
    for (const key of keys.slice(0, 8)) expect(message).toContain(key.kid);
    for (const key of keys.slice(8)) expect(message).not.toContain(key.kid);
    expect(message).toContain("and 2 more");
  });

  it("says the set is empty when it is", async () => {
    const pem = await buildLicensePem(licensePayloadJsonWithKid("0f0f0f0f0f0f0f0f"), signingKeypair().secretKey);
    await expect(
      verifyLicenseFileWithKeySet(pem, SigningKeySet.fromPublicKeys([]), undefined, ISSUED_AT),
    ).rejects.toThrow(/holds no keys/);
  });

  it("names a key the set holds, but a different key signed it → CheckoutError crypto", async () => {
    // A real forgery, reported exactly like a file from an unknown key: the
    // claim inside an unverified payload decides nothing.
    const trusted = signingKeypair();
    const attacker = signingKeypair();
    const pem = await buildLicensePem(
      licensePayloadJsonWithKid(trusted.kid),
      attacker.secretKey,
    );
    const keySet = SigningKeySet.fromPublicKeys([trusted.publicKeyB64]);

    await expectNoVerifyingKey(verifyLicenseFileWithKeySet(pem, keySet, undefined, ISSUED_AT), keySet);
  });

  it("verifies through whichever held key signed it, whatever kid it names", async () => {
    // The signature decides, not the kid. A file signed by a held key verifies
    // even when its kid names another held key.
    const signer = signingKeypair();
    const other = signingKeypair();
    const pem = await buildLicensePem(licensePayloadJsonWithKid(other.kid), signer.secretKey);
    const keySet = SigningKeySet.fromPublicKeys([other.publicKeyB64, signer.publicKeyB64]);

    await expect(
      verifyLicenseFileWithKeySet(pem, keySet, undefined, ISSUED_AT),
    ).resolves.toBeDefined();
  });
});

describe("an old SHA-256 kid, as a pre-0.6.0 server stamped it", () => {
  it("is a signature failure like any other — no special case survives", async () => {
    const key = signingKeypair();
    const pem = await buildLicensePem(licensePayloadJsonWithKid("e3b0c44298fc1c14"), key.secretKey);
    const keySet = SigningKeySet.fromPublicKeys([signingKeypair().publicKeyB64]);

    await expectNoVerifyingKey(verifyLicenseFileWithKeySet(pem, keySet, undefined, ISSUED_AT), keySet, "e3b0c44298fc1c14");
  });
});

describe("a payload with no usable kid claim", () => {
  it("reports invalid JSON rather than selecting a key", async () => {
    const key = signingKeypair();
    const payload = JSON.parse(licensePayloadJsonWithKid("x")) as { meta: Record<string, unknown> };
    delete payload.meta.kid;
    const pem = await buildLicensePem(JSON.stringify(payload), key.secretKey);
    const keySet = SigningKeySet.fromPublicKeys([key.publicKeyB64]);

    await expect(verifyLicenseFileWithKeySet(pem, keySet, undefined, ISSUED_AT)).rejects.toThrow(
      /no 'kid'/,
    );
  });

  it("rejects a non-string kid rather than coercing it", async () => {
    const key = signingKeypair();
    const payload = JSON.parse(licensePayloadJsonWithKid("x")) as { meta: Record<string, unknown> };
    payload.meta.kid = 12345;
    const pem = await buildLicensePem(JSON.stringify(payload), key.secretKey);
    const keySet = SigningKeySet.fromPublicKeys([key.publicKeyB64]);

    await expect(verifyLicenseFileWithKeySet(pem, keySet, undefined, ISSUED_AT)).rejects.toThrow(
      CheckoutError,
    );
  });

  it("reports invalid JSON when the payload is not JSON at all", async () => {
    const key = signingKeypair();
    const pem = await buildLicensePem("this is not JSON", key.secretKey);
    const keySet = SigningKeySet.fromPublicKeys([key.publicKeyB64]);

    try {
      await verifyLicenseFileWithKeySet(pem, keySet, undefined, ISSUED_AT);
      expect.unreachable("a non-JSON payload must not verify");
    } catch (error) {
      expect(error).toBeInstanceOf(CheckoutError);
      expect((error as CheckoutError).kind).toBe("invalid-json");
    }
  });

  it("rejects a payload that is valid JSON but not an object", async () => {
    // `typeof null === "object"` and so is an array, so a scalar, a null and an
    // array all have to be turned away before anything reads `meta.kid` off
    // them.
    const key = signingKeypair();
    const keySet = SigningKeySet.fromPublicKeys([key.publicKeyB64]);

    for (const payload of ["12345", '"a string"', "null", "[1,2,3]"]) {
      const pem = await buildLicensePem(payload, key.secretKey);
      try {
        await verifyLicenseFileWithKeySet(pem, keySet, undefined, ISSUED_AT);
        expect.unreachable(`payload ${payload} must not verify`);
      } catch (error) {
        expect(error).toBeInstanceOf(CheckoutError);
        expect((error as CheckoutError).kind).toBe("invalid-json");
      }
    }
  });

  it("rejects an older-format payload with no signed meta at all", async () => {
    const key = signingKeypair();
    const pem = await buildLicensePem(JSON.stringify({ data: { id: "x" } }), key.secretKey);
    const keySet = SigningKeySet.fromPublicKeys([key.publicKeyB64]);

    await expect(verifyLicenseFileWithKeySet(pem, keySet, undefined, ISSUED_AT)).rejects.toThrow(
      /older format/,
    );
  });

  it("no usable kid AND no held key verifying it → the signature failure, payload unread", async () => {
    // Every case above signs with a key that IS in the set, so the signature
    // verifies and the kid check runs on verified bytes. This one signs with a
    // key the set does NOT hold, so the payload is never read at all.
    const signer = signingKeypair();
    const untrusted = signingKeypair();
    const payload = JSON.parse(licensePayloadJsonWithKid("x")) as { meta: Record<string, unknown> };
    delete payload.meta.kid;
    const pem = await buildLicensePem(JSON.stringify(payload), signer.secretKey);
    const keySet = SigningKeySet.fromPublicKeys([untrusted.publicKeyB64]);

    await expect(verifyLicenseFileWithKeySet(pem, keySet, undefined, ISSUED_AT)).rejects.toMatchObject({
      kind: "crypto",
      reason: "signature",
    });
  });
});

describe("machine files through a key set", () => {
  it("verifies one signed before the rotation", async () => {
    const oldKey = signingKeypair();
    const newKey = signingKeypair();
    const pem = await buildMachinePemWithKey(
      machinePayloadJsonWithKid(oldKey.kid),
      oldKey.secretKey,
    );
    const keySet = SigningKeySet.fromPublicKeys([newKey.publicKeyB64, oldKey.publicKeyB64]);

    const verified = await verifyMachineFileWithKeySet(pem, keySet, undefined, ISSUED_AT);

    expect(verified.claims.kid).toBe(oldKey.kid);
    expect(verified.machine.attributes.fingerprint).toBe(FINGERPRINT);
  });

  it("handles the dot-separated encrypted enc", async () => {
    // The signature is checked against every held key before either half is
    // decoded; both the license key and the fingerprint are then needed to
    // open it.
    const key = signingKeypair();
    const encryptionKey = deriveHkdfKey(
      new TextEncoder().encode(LICENSE_KEY),
      MACHINE_FILE_KEY_SALT,
      new TextEncoder().encode(FINGERPRINT),
    );
    const pem = await buildMachinePemWithKey(
      machinePayloadJsonWithKid(key.kid),
      key.secretKey,
      encryptionKey,
    );
    const keySet = SigningKeySet.fromPublicKeys([key.publicKeyB64]);

    const verified = await verifyMachineFileWithKeySet(
      pem,
      keySet,
      { licenseKey: LICENSE_KEY, fingerprint: FINGERPRINT },
      ISSUED_AT,
    );

    expect(verified.claims.kid).toBe(key.kid);
  });

  it("reports an unknown kid and a forged signature alike", async () => {
    const trusted = signingKeypair();
    const attacker = signingKeypair();
    const keySet = SigningKeySet.fromPublicKeys([trusted.publicKeyB64]);

    const unknown = await buildMachinePemWithKey(
      machinePayloadJsonWithKid("0f0f0f0f0f0f0f0f"),
      signingKeypair().secretKey,
    );
    await expectNoVerifyingKey(verifyMachineFileWithKeySet(unknown, keySet, undefined, ISSUED_AT), keySet, "0f0f0f0f0f0f0f0f");

    const forged = await buildMachinePemWithKey(
      machinePayloadJsonWithKid(trusted.kid),
      attacker.secretKey,
    );
    await expectNoVerifyingKey(verifyMachineFileWithKeySet(forged, keySet, undefined, ISSUED_AT), keySet);
  });

  it("refuses a file in an older format rather than matching its kid", async () => {
    // A pre-0.6.0 file names a SHA-256 kid of a key that is no longer in any
    // set; the exact alg gate must stop it before a key is even selected.
    const { buildMachinePem } = await import("./helpers/checkoutFixtures.js");
    const { pem } = await buildMachinePem(machinePayloadJsonWithKid("00"));
    const keySet = SigningKeySet.fromPublicKeys([signingKeypair().publicKeyB64]);

    for (const oldAlg of ["base64+ecdsa-p256+v2", "base64+ed25519+v2", "base64+rsa-pss+v2"]) {
      try {
        await verifyMachineFileWithKeySet(rewriteAlg(pem, oldAlg), keySet, undefined, ISSUED_AT);
        expect.unreachable(`alg "${oldAlg}" must be refused`);
      } catch (error) {
        expect(error).toBeInstanceOf(CheckoutError);
        expect((error as CheckoutError).kind).toBe("unsupported-algorithm");
      }
    }
  });

  it("still rejects an unknown alg, before any key is selected", async () => {
    // `alg` is not covered by the signature, so this gate cannot lean on
    // signature validity — and the key-set path must not become a way round it.
    const key = signingKeypair();
    const pem = await buildMachinePemWithKey(
      machinePayloadJsonWithKid(key.kid),
      key.secretKey,
    );
    const keySet = SigningKeySet.fromPublicKeys([key.publicKeyB64]);

    for (const badAlg of ["base64+ml-dsa-87+v2", "base64+ecdsa-p384-sha256", "base64+ed25519", "ecdsa-p384-sha384"]) {
      const downgraded = rewriteAlg(pem, badAlg);
      try {
        await verifyMachineFileWithKeySet(downgraded, keySet, undefined, ISSUED_AT);
        expect.unreachable(`alg "${badAlg}" must be refused`);
      } catch (error) {
        expect(error).toBeInstanceOf(CheckoutError);
        expect((error as CheckoutError).kind).toBe("unsupported-algorithm");
      }
    }
  });
});

describe("a key set verifies before it decrypts", () => {
  it("license file: a stale set plus the wrong key is a signature failure; a held signer plus the wrong key is a decryption failure", async () => {
    const signer = signingKeypair();
    const pem = await buildLicensePem(
      licensePayloadJsonWithKid(signer.kid),
      signer.secretKey,
      deriveLicenseFileKey(LICENSE_KEY),
    );
    const stale = SigningKeySet.fromPublicKeys([signingKeypair().publicKeyB64]);
    const held = SigningKeySet.fromPublicKeys([signer.publicKeyB64]);

    // Nothing held signed it, so the ciphertext is never opened.
    await expect(verifyLicenseFileWithKeySet(pem, stale, "wrong-key", ISSUED_AT)).rejects.toMatchObject({
      kind: "crypto",
      reason: "signature",
    });
    // The signature verified, so `enc` is authentic and only the key is wrong.
    await expect(verifyLicenseFileWithKeySet(pem, held, "wrong-key", ISSUED_AT)).rejects.toMatchObject({
      kind: "crypto",
      reason: "decryption",
    });
    await expect(
      verifyLicenseFileWithKeySet(pem, held, LICENSE_KEY, ISSUED_AT),
    ).resolves.toBeDefined();
  });

  it("license file: a stale set is a signature failure with or without the license key", async () => {
    const signer = signingKeypair();
    const pem = await buildLicensePem(
      licensePayloadJsonWithKid(signer.kid),
      signer.secretKey,
      deriveLicenseFileKey(LICENSE_KEY),
    );
    const stale = SigningKeySet.fromPublicKeys([signingKeypair().publicKeyB64]);

    await expectNoVerifyingKey(verifyLicenseFileWithKeySet(pem, stale, LICENSE_KEY, ISSUED_AT), stale, signer.kid);
    // A missing license key would only matter for opening a file no trusted
    // key signed, which is never done.
    await expectNoVerifyingKey(verifyLicenseFileWithKeySet(pem, stale, undefined, ISSUED_AT), stale, signer.kid);
  });

  it("machine file: a stale set is a signature failure even with no key material", async () => {
    const signer = signingKeypair();
    const encryptionKey = deriveHkdfKey(
      new TextEncoder().encode(LICENSE_KEY),
      MACHINE_FILE_KEY_SALT,
      new TextEncoder().encode(FINGERPRINT),
    );
    const pem = await buildMachinePemWithKey(machinePayloadJsonWithKid(signer.kid), signer.secretKey, encryptionKey);
    const stale = SigningKeySet.fromPublicKeys([signingKeypair().publicKeyB64]);

    await expectNoVerifyingKey(verifyMachineFileWithKeySet(pem, stale, undefined, ISSUED_AT), stale, signer.kid);
    await expectNoVerifyingKey(
      verifyMachineFileWithKeySet(pem, stale, { licenseKey: LICENSE_KEY }, ISSUED_AT),
      stale,
      signer.kid,
    );
  });

  it("machine file: the wrong fingerprint after a verified signature is a decryption failure too", async () => {
    const signer = signingKeypair();
    const encryptionKey = deriveHkdfKey(
      new TextEncoder().encode(LICENSE_KEY),
      MACHINE_FILE_KEY_SALT,
      new TextEncoder().encode(FINGERPRINT),
    );
    const pem = await buildMachinePemWithKey(
      machinePayloadJsonWithKid(signer.kid),
      signer.secretKey,
      encryptionKey,
    );
    const stale = SigningKeySet.fromPublicKeys([signingKeypair().publicKeyB64]);
    const held = SigningKeySet.fromPublicKeys([signer.publicKeyB64]);

    await expect(
      verifyMachineFileWithKeySet(pem, stale, { licenseKey: "wrong-key", fingerprint: FINGERPRINT }, ISSUED_AT),
    ).rejects.toMatchObject({ kind: "crypto", reason: "signature" });
    await expect(
      verifyMachineFileWithKeySet(pem, held, { licenseKey: "wrong-key", fingerprint: FINGERPRINT }, ISSUED_AT),
    ).rejects.toMatchObject({ kind: "crypto", reason: "decryption" });
    await expect(
      verifyMachineFileWithKeySet(pem, held, { licenseKey: LICENSE_KEY, fingerprint: "fp-other" }, ISSUED_AT),
    ).rejects.toMatchObject({ kind: "crypto", reason: "decryption" });
    await expect(
      verifyMachineFileWithKeySet(pem, held, { licenseKey: LICENSE_KEY, fingerprint: FINGERPRINT }, ISSUED_AT),
    ).resolves.toBeDefined();
  });
});
