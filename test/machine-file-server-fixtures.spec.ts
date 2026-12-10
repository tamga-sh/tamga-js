/**
 * ML-DSA-87 machine files verified against certificates the **server**
 * produced (`test/fixtures/machine-file-ml-dsa/`, written by tamga-api's own
 * `encode_machine_file` through `examples/gen_machine_file_fixtures.rs`).
 *
 * The conformance vector machine file is minimal and stops at the `policy_id`
 * check; these are full `MachineResource` payloads, so they drive the whole
 * pipeline — signature under `tamga/machine-file/v1`, the dot-separated
 * encrypted `enc`, HKDF on the fingerprint, signed ids, `meta.exp`. Every case
 * is driven off `manifest.json`, so a fixture added there is exercised with no
 * edit to this file.
 */

import { describe, expect, it } from "vitest";

import { SigningKeySet } from "../src/checkout/keySet.js";
import type { LicenseFileClaims } from "../src/checkout/licenseFile.js";
import { verifyAndDecryptLicenseFile } from "../src/checkout/licenseFile.js";
import {
  parseMachineFile,
  verifyAndDecryptMachineFile,
  verifyMachineFileWithClaims,
  verifyMachineFileWithKeySet,
} from "../src/checkout/machineFile.js";
import { signingKeyId } from "../src/crypto/keyId.js";
import type { Machine } from "../src/models/machine.js";
import {
  type MachineFixtureEntry,
  keyMaterialFor,
  loadMachineFixtureManifest,
  publicKeyFor,
  readMachineCert,
  readMachineFixturePem,
  rewrapMachinePem,
  signedClaimsOf,
} from "./helpers/machineFileFixtures.js";

const FIXTURES = loadMachineFixtureManifest();
const byName = new Map(FIXTURES);

/** The reference clock for a fixture: its own signed `iat`, never the wall clock. */
const issuedAt = async (entry: MachineFixtureEntry): Promise<number> => (await signedClaimsOf(entry)).iat;

function fixture(name: string): MachineFixtureEntry {
  const entry = byName.get(name);
  if (entry === undefined) throw new Error(`no machine-file fixture ${name}`);
  return entry;
}

it("the fixture set is the ML-DSA-87 one: encrypted, plain and expired", () => {
  expect(FIXTURES.map(([name]) => name)).toEqual([
    "ml_dsa_87_encrypted_valid",
    "ml_dsa_87_plain_expired",
    "ml_dsa_87_plain_valid",
  ]);
  for (const [, entry] of FIXTURES) {
    expect(entry.scheme).toBe("MlDsa87Sign");
    expect(signingKeyId(entry.public_key_b64)).toBe(entry.kid);
  }
});

describe.each(FIXTURES)("%s", (_name, entry) => {
  const pem = () => readMachineFixturePem(entry);
  const publicKey = () => publicKeyFor(entry);

  /**
   * The verified result: returned for a valid fixture, and carried on the
   * `expired` error for an expired one.
   */
  const verifiedResult = async (): Promise<{ machine: Machine; claims: LicenseFileClaims }> => {
    const attempt = verifyMachineFileWithClaims(pem(), publicKey(), keyMaterialFor(entry), await issuedAt(entry));
    if (!entry.expired) return attempt;
    const error = (await attempt.catch((e: unknown) => e)) as {
      kind?: string;
      result?: { machine: Machine; claims: LicenseFileClaims };
    };
    expect(error.kind).toBe("expired");
    expect(error.result).toBeDefined();
    return error.result as { machine: Machine; claims: LicenseFileClaims };
  };

  it("declares the alg the manifest records and a 4627-byte signature", () => {
    const cert = parseMachineFile(pem());
    expect(cert.alg).toBe(entry.alg);
    expect(Buffer.from(cert.sig, "base64")).toHaveLength(4627);
  });

  it("encodes enc the way the manifest records", () => {
    const cert = readMachineCert(entry);
    expect(cert.enc.includes(".")).toBe(entry.enc_is_dot_separated);
    expect(cert.enc.includes(".")).toBe(entry.encrypted);
  });

  it("verifies, decrypts and yields the machine with the ids the server signed", async () => {
    const { machine, claims } = await verifiedResult();
    expect(machine.type).toBe("machines");
    expect(machine.id).toBe(entry.machine_id);
    expect(machine.attributes.fingerprint).toBe(entry.fingerprint);
    expect(machine.attributes.license_id).toBe(entry.license_id);
    expect(machine.attributes.policy_id).toBe(entry.policy_id);
    expect(machine.attributes.heartbeat_status).toBe("NOT_STARTED");
    expect(claims.kid).toBe(entry.kid);
    expect(claims.jti).toBeTruthy();
  });

  it(
    entry.expired
      ? "is refused as expired — distinctly from a forgery — at its own issue time"
      : "is still inside its ttl at its own issue time",
    async () => {
      const attempt = verifyAndDecryptMachineFile(pem(), publicKey(), keyMaterialFor(entry), await issuedAt(entry));
      if (entry.expired) {
        await expect(attempt).rejects.toMatchObject({ kind: "expired" });
      } else {
        await expect(attempt).resolves.toBeDefined();
      }
    },
  );

  if (!entry.expired) {
    it("verifies through a key set holding its key", async () => {
      const keySet = SigningKeySet.fromPublicKeys([entry.public_key_b64]);
      const { machine } = await verifyMachineFileWithKeySet(pem(), keySet, keyMaterialFor(entry), await issuedAt(entry));
      expect(machine.id).toBe(entry.machine_id);
    });

    it("is refused when the caller expects another license or policy", async () => {
      const attempt = async (options: { expectedLicenseId?: string; expectedPolicyIds?: string[] }) =>
        verifyMachineFileWithClaims(pem(), publicKey(), keyMaterialFor(entry), await issuedAt(entry), options);
      await expect(attempt({ expectedLicenseId: entry.license_id })).resolves.toBeDefined();
      await expect(attempt({ expectedLicenseId: "other" })).rejects.toMatchObject({ code: "LICENSE_MISMATCH" });
      await expect(attempt({ expectedPolicyIds: [entry.policy_id] })).resolves.toBeDefined();
      await expect(attempt({ expectedPolicyIds: ["other"] })).rejects.toMatchObject({ code: "POLICY_MISMATCH" });
    });
  }

  it("rejects a tampered enc on the signature, before decoding or decrypting it", async () => {
    const tampered = rewrapMachinePem(pem(), { enc: "!!! not base64 at all !!!" });
    await expect(
      verifyAndDecryptMachineFile(tampered, publicKey(), keyMaterialFor(entry), await issuedAt(entry)),
    ).rejects.toMatchObject({ kind: "crypto", reason: "signature" });
  });

  it("rejects a single flipped character inside enc", async () => {
    const cert = readMachineCert(entry);
    const flipped = cert.enc.startsWith("A") ? `B${cert.enc.slice(1)}` : `A${cert.enc.slice(1)}`;
    await expect(
      verifyAndDecryptMachineFile(
        rewrapMachinePem(pem(), { enc: flipped }),
        publicKey(),
        keyMaterialFor(entry),
        await issuedAt(entry),
      ),
    ).rejects.toMatchObject({ kind: "crypto", reason: "signature" });
  });

  it.each([
    ["a +v2 marker", (alg: string) => `${alg}+v2`],
    ["a trailing junk suffix", (alg: string) => `${alg}junk`],
    ["a prefixed encoding name", (alg: string) => `x${alg}`],
    ["another parameter set", (alg: string) => alg.replace("ml-dsa-87", "ml-dsa-65")],
    ["upper case", (alg: string) => alg.toUpperCase()],
  ])("rejects %s on alg — a substring check would let this through", async (_label, mutate) => {
    await expect(
      verifyAndDecryptMachineFile(
        rewrapMachinePem(pem(), { alg: mutate(entry.alg) }),
        publicKey(),
        keyMaterialFor(entry),
        await issuedAt(entry),
      ),
    ).rejects.toMatchObject({ kind: "unsupported-algorithm" });
  });

  it("is refused by the licence-file verifier on its label, and relabelled, on its signature", async () => {
    const now = await issuedAt(entry);
    await expect(verifyAndDecryptLicenseFile(pem(), publicKey(), entry.license_key ?? undefined, now)).rejects.toMatchObject({
      kind: "malformed-pem",
    });
    const relabelled = rewrapMachinePem(pem(), {}, "LICENSE FILE");
    await expect(
      verifyAndDecryptLicenseFile(relabelled, publicKey(), entry.license_key ?? undefined, now),
    ).rejects.toMatchObject({ kind: "crypto", reason: "signature" });
  });

  if (entry.encrypted) {
    it("fails to decrypt under the wrong fingerprint (the HKDF info)", async () => {
      await expect(
        verifyAndDecryptMachineFile(
          pem(),
          publicKey(),
          { licenseKey: entry.license_key ?? "", fingerprint: "not-this-machine" },
          await issuedAt(entry),
        ),
      ).rejects.toMatchObject({ kind: "crypto", reason: "decryption" });
    });

    it("fails to decrypt under the wrong license key", async () => {
      await expect(
        verifyAndDecryptMachineFile(
          pem(),
          publicKey(),
          { licenseKey: "TAMGA-WRONG-KEY", fingerprint: entry.fingerprint },
          await issuedAt(entry),
        ),
      ).rejects.toMatchObject({ kind: "crypto", reason: "decryption" });
    });

    it("asks for key material rather than guessing when none is supplied", async () => {
      await expect(verifyAndDecryptMachineFile(pem(), publicKey(), undefined, await issuedAt(entry))).rejects.toMatchObject(
        { kind: "license-key-missing" },
      );
    });
  }
});

describe("expiry is enforced with the license-file path's own tolerance", () => {
  it("tolerates seconds of clock skew on a machine file, not hours", async () => {
    const entry = fixture("ml_dsa_87_plain_valid");
    const { exp } = await signedClaimsOf(entry);
    expect(typeof exp).toBe("number");
    const expiry = exp ?? 0;
    await expect(
      verifyAndDecryptMachineFile(readMachineFixturePem(entry), publicKeyFor(entry), undefined, expiry + 30),
    ).resolves.toBeDefined();
    await expect(
      verifyAndDecryptMachineFile(readMachineFixturePem(entry), publicKeyFor(entry), undefined, expiry + 600),
    ).rejects.toMatchObject({ kind: "expired" });
  });

  it("reports the expiry timestamp on the error, so a caller can say when", async () => {
    const entry = fixture("ml_dsa_87_plain_expired");
    const { iat, exp } = await signedClaimsOf(entry);
    await expect(
      verifyAndDecryptMachineFile(readMachineFixturePem(entry), publicKeyFor(entry), undefined, iat),
    ).rejects.toThrow(String(exp));
  });
});
