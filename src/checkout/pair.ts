/**
 * The recommended offline entry point: verify a `.lic` and its `.mach` as a
 * pair, so one license's machine file can never be paired with another
 * license's `.lic`.
 */

import { CheckoutError } from "../errors.js";
import { type LicenseVerifyOptions } from "./claims.js";
import type { SigningKeySet } from "./keySet.js";
import { verifyLicenseFileWithKeySet, type VerifiedLicenseFile } from "./licenseFile.js";
import { verifyMachineFileWithKeySet, type VerifiedMachineFile } from "./machineFile.js";

/** Both halves of a verified pair. */
export interface VerifiedLicenseAndMachine {
  license: VerifiedLicenseFile;
  machine: VerifiedMachineFile;
}

/**
 * Verifies `licPem` and `machPem` against `keySet` and against each other.
 *
 * On top of every individual check this requires:
 *
 * - `machine.license_id === license.id` (else `LICENSE_MISMATCH`);
 * - `machine.policy_id === license.policy_id` (else `POLICY_MISMATCH`);
 * - the machine file's fingerprint equals `fingerprint`
 *   (else `FINGERPRINT_MISMATCH`), plain or encrypted;
 * - both files encrypted when `options.requireEncrypted` is set.
 *
 * `options` is applied to the license exactly as in
 * {@link verifyLicenseFileWithKeySet}; `requireEncrypted`, `requireExpiry` and
 * `now` also apply to the machine file.
 *
 * Use an **embedded** key set (`SigningKeySet.fromPublicKeys` with keys
 * compiled into your build), never one fetched at runtime — see
 * {@link import("../client.js").TamgaClient.getSigningKeySet}.
 *
 * Only Ed25519-signed machine files are supported (the only keys a key set
 * holds); verify other schemes with `verifyMachineFileWithClaims`.
 */
export async function verifyLicenseAndMachine(
  licPem: string,
  machPem: string,
  licenseKey: string,
  fingerprint: string,
  keySet: SigningKeySet,
  options: LicenseVerifyOptions = {},
): Promise<VerifiedLicenseAndMachine> {
  const license = await verifyLicenseFileWithKeySet(
    licPem,
    keySet,
    licenseKey,
    undefined,
    options,
  );
  const machine = await verifyMachineFileWithKeySet(
    machPem,
    keySet,
    { licenseKey, fingerprint },
    undefined,
    {
      ...(options.requireEncrypted !== undefined ? { requireEncrypted: options.requireEncrypted } : {}),
      ...(options.requireExpiry !== undefined ? { requireExpiry: options.requireExpiry } : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
    },
  );

  const licenseAttributes = license.license.attributes;
  const machineAttributes = machine.machine.attributes;
  if (machineAttributes.license_id !== license.license.id) {
    throw CheckoutError.licenseMismatch("the machine file belongs to a different license");
  }
  if (machineAttributes.policy_id !== licenseAttributes.policy_id) {
    throw CheckoutError.policyMismatch("the machine file and the license name different policies");
  }
  return { license, machine };
}
