/**
 * The shared bundle vectors (`test/fixtures/offline/offline-bundle-v1.json`):
 * every valid bundle verifies and decodes to the vector's payload, and every
 * invalid one is the single opaque OFFLINE_BUNDLE_INVALID, whatever its fault.
 */

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { SigningKeySet } from "../src/checkout/keySet.js";
import { OfflineActivator } from "../src/offline/activator.js";
import { decodeBundlePayload, MAX_OFFLINE_BUNDLE_BYTES, verifyBundleEnvelope } from "../src/offline/bundle.js";
import { OfflineError } from "../src/offline/errors.js";
import { MemoryStateBackend, StateSealer, emptyState } from "../src/offline/state.js";

interface Case {
  name: string;
  note: string;
  bundle: string;
  expect: string;
  trusted_keys: string[];
  payload?: unknown;
}

const file = JSON.parse(
  readFileSync(fileURLToPath(new URL("./fixtures/offline/offline-bundle-v1.json", import.meta.url)), "utf8"),
) as {
  cases: Case[];
  key: { kid: string };
  other_public_key_spki_b64: string;
  licence_key: string;
  fingerprint: string;
};

/**
 * Vectors whose payload fails a cross-check the importer makes between the
 * signed envelope and the two files inside it, so the whole-bundle verification
 * below refuses them. Each entry is a defect of the vector file, not of this
 * SDK, and the test that pins it FAILS once the vector is fixed upstream: then
 * delete the entry. (Never skip it.)
 */
const KNOWN_VECTOR_DEFECTS: ReadonlyMap<string, string> = new Map([
  [
    "valid_renew_without_exp",
    "its machine file carries an exp while meta.exp is absent (docs/plans/21 A8 cross-check)",
  ],
]);

const valid = file.cases.filter((c) => c.expect === "ok");
/** An empty key set is a configuration error here, so the activator never reaches the bundle. */
const CONFIG_REFUSED = new Set(["empty_trusted_set"]);
const invalid = file.cases.filter((c) => c.expect !== "ok" && !CONFIG_REFUSED.has(c.name));

/** The decode the importer does, as one call. */
function open(c: Case, liveOnly = true): ReturnType<typeof decodeBundlePayload> {
  const keys = SigningKeySet.fromPublicKeys(c.trusted_keys);
  return decodeBundlePayload(verifyBundleEnvelope(c.bundle, keys, liveOnly));
}

describe("bundle vectors", () => {
  it("has the expected shape", () => {
    expect(valid.length).toBeGreaterThanOrEqual(5);
    expect(invalid.length).toBeGreaterThanOrEqual(20);
    expect(invalid.every((c) => c.expect === "OFFLINE_BUNDLE_INVALID")).toBe(true);
  });

  describe.each(valid)("$name", (c) => {
    it("verifies and decodes to the vector's payload", () => {
      const payload = open(c);
      const expected = c.payload as { data: { id: string; attributes: Record<string, unknown> }; meta: Record<string, unknown> };
      expect(payload.data.id).toBe(expected.data.id);
      expect(payload.data.attributes).toMatchObject(expected.data.attributes);
      expect(payload.meta).toMatchObject(expected.meta);
      expect(payload.meta.kid).toBe(file.key.kid);
    });
  });

  describe.each(invalid)("$name", (c) => {
    it("is refused as the one opaque OFFLINE_BUNDLE_INVALID", () => {
      let thrown: unknown;
      try {
        open(c);
      } catch (error) {
        thrown = error;
      }
      expect(thrown).toBeInstanceOf(OfflineError);
      expect((thrown as OfflineError).code).toBe("OFFLINE_BUNDLE_INVALID");
    });
  });

  /** Faults in what the signature covers: only a holder of a trusted key could have produced them. */
  const SIGNED_SHAPE_FAULTS = new Set([
    "data_id_differs_from_jti",
    "wrong_data_type",
    "signed_enc_is_not_base64",
    "signed_negative_iat",
    "signed_exp_not_after_iat",
    "signed_nonce_not_canonical",
    "signed_digest_not_lower_hex",
  ]);

  it("rejects an empty trusted key set in the configuration (A10), so no bundle is ever checked against it", () => {
    const c = file.cases.find((v) => v.name === "empty_trusted_set") as Case;
    expect(c.trusted_keys).toEqual([]);
    const payload = decodeBundlePayload(verifyBundleEnvelope(file.cases[0]?.bundle, SigningKeySet.fromPublicKeys(file.cases[0]?.trusted_keys ?? []), true));
    const attributes = payload.data.attributes;
    let error: unknown;
    try {
      new OfflineActivator({
        accountId: attributes.account_id,
        productId: attributes.product_id,
        licenseKey: file.licence_key,
        trustedKeys: SigningKeySet.fromPublicKeys(c.trusted_keys),
        fingerprint: file.fingerprint,
        state: new MemoryStateBackend(),
      });
    } catch (caughtError) {
      error = caughtError;
    }
    expect(error).toBeInstanceOf(OfflineError);
    expect((error as OfflineError).kind).toBe("config");
  });

  it("gives every refusal up to and including the signature check the same fixed message (A9)", () => {
    const messages = new Set<string>();
    for (const c of invalid.filter((v) => !SIGNED_SHAPE_FAULTS.has(v.name))) {
      try {
        open(c);
      } catch (error) {
        messages.add((error as Error).message);
      }
    }
    expect([...messages]).toHaveLength(1);
  });

  it("gives a signed-but-malformed payload the same code with a message that quotes no value", () => {
    for (const c of invalid.filter((v) => SIGNED_SHAPE_FAULTS.has(v.name))) {
      let message = "";
      try {
        open(c);
      } catch (error) {
        message = (error as Error).message;
      }
      expect(message, c.name).not.toBe("");
      expect(message, c.name).not.toMatch(/[0-9a-f]{8}-[0-9a-f]{4}|[0-9a-f]{32}/);
    }
  });

  it("refuses by size alone, before decoding, a text over 1 MiB of whitespace-padded valid bundle", () => {
    const c = invalid.find((v) => v.name === "over_1_mib_text") as Case;
    expect(c.bundle.length).toBe(MAX_OFFLINE_BUNDLE_BYTES + 1);
    const exactlyAtTheLimit = (valid[0] as Case).bundle.trimEnd() + " ".repeat(MAX_OFFLINE_BUNDLE_BYTES);
    expect(exactlyAtTheLimit.length).toBeGreaterThan(MAX_OFFLINE_BUNDLE_BYTES);
    expect(() => verifyBundleEnvelope(exactlyAtTheLimit, SigningKeySet.fromPublicKeys((valid[0] as Case).trusted_keys), true)).toThrow(
      OfflineError,
    );
  });

  it("accepts any ASCII whitespace wrapping, and surrounding blank lines", () => {
    const c = valid[0] as Case;
    const keys = SigningKeySet.fromPublicKeys(c.trusted_keys);
    const wrapped = `\n\n  ${c.bundle.replaceAll("\n", "\r\n\t ")}\n\n`;
    expect(() => verifyBundleEnvelope(wrapped, keys, true)).not.toThrow();
  });

  it("does not trust a key that is no longer live at import, but still verifies an installed bundle with it", () => {
    const c = valid[0] as Case;
    const retired = SigningKeySet.fromPublicKeys([file.other_public_key_spki_b64], { retired: c.trusted_keys });
    expect(() => verifyBundleEnvelope(c.bundle, retired, true)).toThrow(OfflineError);
    expect(() => verifyBundleEnvelope(c.bundle, retired, false)).not.toThrow();
  });

  it.each([undefined, null, 5, {}, ""])("refuses a non-text or empty input (%s)", (input) => {
    const keys = SigningKeySet.fromPublicKeys((valid[0] as Case).trusted_keys);
    expect(() => verifyBundleEnvelope(input, keys, true)).toThrow(OfflineError);
  });
});

describe("whole-bundle verification of the valid vectors", () => {
  /** Installs the vector's bundle into a fresh state and runs `verifyInstalled` inside its validity window. */
  async function verifyInstalledFromVector(c: Case): Promise<unknown> {
    const payload = decodeBundlePayload(verifyBundleEnvelope(c.bundle, SigningKeySet.fromPublicKeys(c.trusted_keys), true));
    const at = payload.data.attributes;
    const backend = new MemoryStateBackend();
    await backend.store(
      await new StateSealer(file.licence_key, at.account_id, at.product_id, file.fingerprint).seal({
        ...emptyState(),
        installed: {
          bundle: c.bundle,
          jti: payload.meta.jti,
          license_id: at.license_id,
          machine_id: at.machine_id,
          iat: payload.meta.iat,
          exp: payload.meta.exp ?? 0,
        },
      }),
    );
    const activator = new OfflineActivator({
      accountId: at.account_id,
      productId: at.product_id,
      licenseKey: file.licence_key,
      trustedKeys: SigningKeySet.fromPublicKeys(c.trusted_keys),
      fingerprint: file.fingerprint,
      state: backend,
      clock: () => payload.meta.iat + 1000,
    });
    return activator.verifyInstalled();
  }

  const sound = valid.filter((c) => !KNOWN_VECTOR_DEFECTS.has(c.name));

  it.each(sound.map((c) => [c.name, c] as const))("%s verifies end to end with the vector's licence key and fingerprint", async (_name, c) => {
    await expect(verifyInstalledFromVector(c)).resolves.toMatchObject({ bundle: { jti: expect.any(String) } });
  });

  it.each([...KNOWN_VECTOR_DEFECTS])("pins the known defect of %s: still refused (%s)", async (name) => {
    const c = valid.find((v) => v.name === name) as Case;
    // Fails when the vector is regenerated correctly: remove its KNOWN_VECTOR_DEFECTS entry then.
    await expect(verifyInstalledFromVector(c)).rejects.toMatchObject({ code: "OFFLINE_BUNDLE_INVALID", message: expect.stringContaining("expiry is not its machine file") });
  });
});
