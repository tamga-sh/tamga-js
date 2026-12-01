/**
 * Machine file v2 — verified against certificates the **server** produced.
 *
 * Every case here is driven off `test/fixtures/machine-file-v2/manifest.json`,
 * so a fixture added to that directory is exercised with no edit to this file.
 * Nothing in this suite builds a certificate; see that directory's
 * `PROVENANCE.md` for why that rule exists.
 *
 * What these prove that `test/helpers/checkoutFixtures.ts` could not:
 *
 * - `alg` carries a mandatory `+v2` marker (`base64+ed25519+v2`), and the
 *   signing suffix sits between the first and last `+`. Encoding prefixes
 *   (`aes-256-gcm`) and signing suffixes (`rsa-pss-sha256`, `ecdsa-p256`) both
 *   contain hyphens, so a parser that splits once and compares the remainder —
 *   what this SDK did — rejects every file the server emits.
 * - An encrypted `enc` is `"<nonce_b64>.<cipher_b64>"`: two separately
 *   base64-encoded halves, not one blob with a 12-byte nonce prefix.
 * - The signed payload carries `meta` claims, and `meta.exp` is enforced.
 * - The signing scheme comes from the caller, never from `alg`: the server
 *   emits the identical `rsa-sha256` suffix for `RSA_2048_PKCS1_SIGN` and
 *   `RSA_2048_JWT_RS256`, so the file cannot name its own algorithm.
 */

import { describe, expect, it } from "vitest";

import {
  parseMachineFile,
  verifyAndDecryptMachineFile,
  verifyMachineFileWithClaims,
} from "../src/checkout/machineFile.js";
import type { LicenseFileClaims } from "../src/checkout/licenseFile.js";
import type { Machine } from "../src/models/machine.js";
import {
  type MachineFixtureEntry,
  keyMaterialFor,
  loadMachineFixtureManifest,
  publicKeyFor,
  readMachineCert,
  readMachineFixturePem,
  rewrapMachinePem,
  schemeFromManifest,
  signedClaimsOf,
} from "./helpers/machineFileFixtures.js";

const FIXTURES = loadMachineFixtureManifest();

/**
 * The reference clock for a fixture: its own signed `meta.iat`, never the wall
 * clock. `exp` is `iat ± 3600`, so at `iat` the valid fixtures are inside their
 * ttl and the expired ones are expired, on any machine at any date — and the
 * always-on `iat` sanity check is satisfied (a file issued in the future is
 * refused).
 */
const issuedAt = async (entry: MachineFixtureEntry): Promise<number> => (await signedClaimsOf(entry)).iat;

describe.each(FIXTURES)("%s", (_name, entry) => {
  const scheme = schemeFromManifest(entry.scheme);
  const pem = () => readMachineFixturePem(entry);
  const publicKey = () => publicKeyFor(entry);

  it("declares the alg the manifest records, ending in the mandatory +v2 marker", () => {
    const cert = parseMachineFile(pem());
    expect(cert.alg).toBe(entry.alg);
    expect(cert.alg.endsWith("+v2")).toBe(true);
  });

  it("encodes enc the way the manifest records", () => {
    const cert = readMachineCert(entry);
    expect(cert.enc.includes(".")).toBe(entry.enc_is_dot_separated);
    expect(cert.enc.includes(".")).toBe(entry.encrypted);
  });

  it("carries the ids the manifest records, signed by the server", async () => {
    const { machine } = await verifiedResult();
    expect(machine.id).toBe(entry.machine_id);
    expect(machine.attributes.license_id).toBe(entry.license_id);
    expect(machine.attributes.policy_id).toBe(entry.policy_id);
    // The regenerated files come from the real serializer: a machine that has
    // not heartbeated yet.
    expect(machine.attributes.heartbeat_status).toBe("NOT_STARTED");
    expect(machine.attributes.last_heartbeat_at).toBeNull();
    expect(machine.attributes.next_heartbeat_at).toBeNull();
  });

  // The expiry check precedes the license/policy expectations, so an expired
  // fixture can only show the expiry; the valid ones show the expectations.
  if (!entry.expired) {
    it("is refused when the caller expects another license or policy", async () => {
      const attempt = async (options: { expectedLicenseId?: string; expectedPolicyIds?: string[] }) =>
        verifyMachineFileWithClaims(
          pem(),
          scheme,
          publicKey(),
          keyMaterialFor(entry),
          await issuedAt(entry),
          options,
        );
      await expect(attempt({ expectedLicenseId: entry.license_id })).resolves.toBeDefined();
      await expect(attempt({ expectedLicenseId: "other" })).rejects.toMatchObject({ code: "LICENSE_MISMATCH" });
      await expect(attempt({ expectedPolicyIds: [entry.policy_id] })).resolves.toBeDefined();
      await expect(attempt({ expectedPolicyIds: ["other"] })).rejects.toMatchObject({ code: "POLICY_MISMATCH" });
    });
  }

  /**
   * The verified result: returned for a valid fixture, and carried on the
   * `expired` error for an expired one (an authentic file that ran out still
   * hands its signed contents to a caller with a grace period).
   */
  const verifiedResult = async () => {
    const attempt = verifyMachineFileWithClaims(
      pem(),
      scheme,
      publicKey(),
      keyMaterialFor(entry),
      await issuedAt(entry),
    );
    if (!entry.expired) return attempt;
    const error = (await attempt.catch((e: unknown) => e)) as {
      kind?: string;
      result?: { machine: Machine; claims: LicenseFileClaims };
    };
    expect(error.kind).toBe("expired");
    expect(error.result).toBeDefined();
    return error.result as { machine: Machine; claims: LicenseFileClaims };
  };

  it("verifies, decrypts and yields the machine resource", async () => {
    const { machine } = await verifiedResult();
    expect(machine.type).toBe("machines");
    expect(machine.attributes.fingerprint).toBe(entry.fingerprint);
  });

  it("exposes the signed claims, including the key id the manifest records", async () => {
    const { claims } = await verifiedResult();
    expect(claims.kid).toBe(entry.kid);
    expect(claims.jti).toBeTruthy();
    expect(typeof claims.iat).toBe("number");
  });

  it(
    entry.expired
      ? "is refused as expired — distinctly from a forgery — at its own issue time"
      : "is still inside its ttl at its own issue time",
    async () => {
      // Anchored to the file's own signed `iat`, never the wall clock: `exp` is
      // `iat ± 3600`, so a wall-clock comparison would pass for one hour after
      // the fixtures were minted and fail every day after that.
      const { iat } = await signedClaimsOf(entry);
      const attempt = verifyAndDecryptMachineFile(
        pem(),
        scheme,
        publicKey(),
        keyMaterialFor(entry),
        iat,
      );
      if (entry.expired) {
        await expect(attempt).rejects.toMatchObject({ kind: "expired" });
      } else {
        await expect(attempt).resolves.toBeDefined();
      }
    },
  );

  it("rejects a tampered enc on the signature, before decoding or decrypting it", async () => {
    // `enc` is replaced with something that is not base64 at all. A verifier
    // that decodes before it verifies answers "invalid base64"; the signature
    // has to be the thing that fails, because attacker-controlled bytes must
    // not reach a decoder.
    const tampered = rewrapMachinePem(pem(), { enc: "!!! not base64 at all !!!" });
    await expect(
      verifyAndDecryptMachineFile(
        tampered,
        scheme,
        publicKey(),
        keyMaterialFor(entry),
        await issuedAt(entry),
      ),
    ).rejects.toMatchObject({ kind: "crypto" });
  });

  it("rejects a single flipped character inside enc", async () => {
    const cert = readMachineCert(entry);
    const flipped = cert.enc.startsWith("A")
      ? `B${cert.enc.slice(1)}`
      : `A${cert.enc.slice(1)}`;
    await expect(
      verifyAndDecryptMachineFile(
        rewrapMachinePem(pem(), { enc: flipped }),
        scheme,
        publicKey(),
        keyMaterialFor(entry),
        await issuedAt(entry),
      ),
    ).rejects.toMatchObject({ kind: "crypto" });
  });

  it("rejects the same file with the +v2 marker stripped", async () => {
    // `alg` is not covered by the signature — only `enc`'s string bytes are —
    // so this file is otherwise byte-for-byte authentic. The v2 gate has to
    // hold on its own: a v1 file carried no `meta.exp` in the signed payload
    // and derived its AES key by zero-padding the license key.
    const v1 = rewrapMachinePem(pem(), { alg: entry.alg.replace("+v2", "") });
    await expect(
      verifyAndDecryptMachineFile(
        v1,
        scheme,
        publicKey(),
        keyMaterialFor(entry),
        await issuedAt(entry),
      ),
    ).rejects.toMatchObject({ kind: "unsupported-algorithm" });
  });

  it.each([
    ["a later format marker", (alg: string) => alg.replace("+v2", "+v3")],
    ["a marker with trailing junk", (alg: string) => `${alg}junk`],
    ["a prefixed encoding name", (alg: string) => `x${alg}`],
    ["a doubled marker", (alg: string) => `${alg}+v2`],
  ])("rejects %s — a substring check would let this through", async (_label, mutate) => {
    await expect(
      verifyAndDecryptMachineFile(
        rewrapMachinePem(pem(), { alg: mutate(entry.alg) }),
        scheme,
        publicKey(),
        keyMaterialFor(entry),
        await issuedAt(entry),
      ),
    ).rejects.toMatchObject({ kind: "unsupported-algorithm" });
  });

  it("refuses RSA_2048_JWT_RS256 up front, whatever the file says", async () => {
    await expect(
      verifyAndDecryptMachineFile(
        pem(),
        "RSA_2048_JWT_RS256",
        publicKey(),
        keyMaterialFor(entry),
        await issuedAt(entry),
      ),
    ).rejects.toMatchObject({ kind: "scheme-not-supported" });
  });

  if (entry.encrypted) {
    it("fails to decrypt under the wrong fingerprint", async () => {
      // The fingerprint is HKDF `info`, so a machine file cannot be opened
      // anywhere but on the machine it was issued for.
      await expect(
        verifyAndDecryptMachineFile(
          pem(),
          scheme,
          publicKey(),
          { licenseKey: entry.license_key ?? "", fingerprint: "not-this-machine" },
          await issuedAt(entry),
        ),
      ).rejects.toMatchObject({ kind: "crypto" });
    });

    it("fails to decrypt under the wrong license key", async () => {
      await expect(
        verifyAndDecryptMachineFile(
          pem(),
          scheme,
          publicKey(),
          { licenseKey: "TAMGA-WRONG-KEY", fingerprint: entry.fingerprint },
          await issuedAt(entry),
        ),
      ).rejects.toMatchObject({ kind: "crypto" });
    });

    it("asks for key material rather than guessing when none is supplied", async () => {
      await expect(
        verifyAndDecryptMachineFile(
          pem(),
          scheme,
          publicKey(),
          undefined,
          await issuedAt(entry),
        ),
      ).rejects.toMatchObject({ kind: "license-key-missing" });
    });
  }
});

describe("the signing scheme comes from the caller, not from alg", () => {
  const byName = new Map(FIXTURES);

  it("accepts rsa-sha256 as PKCS#1 and refuses the same bytes as JWT RS256", async () => {
    // The server emits `rsa-sha256` for both `RSA_2048_PKCS1_SIGN` and
    // `RSA_2048_JWT_RS256`, so the suffix cannot identify the scheme. Same
    // file, same suffix, two outcomes — decided entirely by the caller's
    // `scheme` argument.
    const entry = byName.get("rsa_pkcs1_plain_valid");
    expect(entry).toBeDefined();
    if (entry === undefined) return;

    expect(entry.alg).toContain("rsa-sha256");

    await expect(
      verifyAndDecryptMachineFile(
        readMachineFixturePem(entry),
        "RSA_2048_PKCS1_SIGN",
        publicKeyFor(entry),
        undefined,
        await issuedAt(entry),
      ),
    ).resolves.toBeDefined();

    await expect(
      verifyAndDecryptMachineFile(
        readMachineFixturePem(entry),
        "RSA_2048_JWT_RS256",
        publicKeyFor(entry),
        undefined,
        await issuedAt(entry),
      ),
    ).rejects.toMatchObject({ kind: "scheme-not-supported" });
  });

  it.each([
    ["ed25519_plain_valid", "ECDSA_P256_SIGN"],
    ["ecdsa_p256_plain_valid", "ED25519_SIGN"],
    ["rsa_pss_plain_valid", "RSA_2048_PKCS1_SIGN"],
    ["rsa_pkcs1_plain_valid", "RSA_2048_PKCS1_PSS_SIGN"],
  ] as const)(
    "cross-checks %s against a caller claiming %s and fails on the suffix",
    async (fixtureName, claimed) => {
      const entry = byName.get(fixtureName);
      expect(entry).toBeDefined();
      if (entry === undefined) return;

      await expect(
        verifyAndDecryptMachineFile(
          readMachineFixturePem(entry),
          claimed,
          publicKeyFor(entry),
          undefined,
          await issuedAt(entry),
        ),
      ).rejects.toMatchObject({ kind: "unsupported-algorithm" });
    },
  );
});

describe("expiry is enforced with the license-file path's own tolerance", () => {
  const byName = new Map(FIXTURES);

  it("tolerates seconds of clock skew on a machine file, not hours", async () => {
    // Same 60-second allowance the license-file path uses. A generous window
    // is a free extension on every expired file, since the clock belongs to
    // whoever holds the file.
    const entry = byName.get("ed25519_plain_valid");
    expect(entry).toBeDefined();
    if (entry === undefined) return;

    const { exp } = await signedClaimsOf(entry);
    expect(typeof exp).toBe("number");
    const expiry = exp ?? 0;

    await expect(
      verifyAndDecryptMachineFile(
        readMachineFixturePem(entry),
        schemeFromManifest(entry.scheme),
        publicKeyFor(entry),
        undefined,
        expiry + 30,
      ),
    ).resolves.toBeDefined();

    await expect(
      verifyAndDecryptMachineFile(
        readMachineFixturePem(entry),
        schemeFromManifest(entry.scheme),
        publicKeyFor(entry),
        undefined,
        expiry + 600,
      ),
    ).rejects.toMatchObject({ kind: "expired" });
  });

  it("reports the expiry timestamp on the error, so a caller can say when", async () => {
    const entry = byName.get("ed25519_plain_expired");
    expect(entry).toBeDefined();
    if (entry === undefined) return;

    const { iat, exp } = await signedClaimsOf(entry);
    await expect(
      verifyAndDecryptMachineFile(
        readMachineFixturePem(entry),
        schemeFromManifest(entry.scheme),
        publicKeyFor(entry),
        undefined,
        iat,
      ),
    ).rejects.toThrow(String(exp));
  });
});
