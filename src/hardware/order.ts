/**
 * Which sources exist on which platform, the default order, and pinning.
 *
 * `os-machine-id` is last in every default order and is only appended when the
 * caller opts in, because an OS-install id is copied by a disk image.
 */

import { FingerprintUsageError } from "./errors.js";
import type { ReaderPlatform } from "./reading.js";
import { HARDWARE_SOURCES } from "./types.js";
import type { DetectFingerprintOptions, HardwareSource } from "./types.js";

const SUPPORTED: Readonly<Record<ReaderPlatform, ReadonlySet<HardwareSource>>> = {
  linux: new Set<HardwareSource>([
    "smbios-system-uuid",
    "smbios-serial",
    "boot-disk-serial",
    "permanent-mac",
    "os-machine-id",
  ]),
  win32: new Set<HardwareSource>([
    "smbios-system-uuid",
    "smbios-serial",
    "boot-disk-serial",
    "permanent-mac",
    "os-machine-id",
  ]),
  // macOS has no OS-install id today.
  darwin: new Set<HardwareSource>(["platform-uuid", "smbios-serial"]),
  other: new Set<HardwareSource>(),
};

/** Whether `source` can exist on `platform` at all. */
export function platformSupports(platform: ReaderPlatform, source: HardwareSource): boolean {
  return SUPPORTED[platform].has(source);
}

/**
 * The default order. Linux never lists the SMBIOS sources: they are root-only,
 * and a default that depended on privilege would give a root run and a user run
 * different fingerprints. A root service pins `smbios-system-uuid` instead.
 */
const DEFAULT_ORDER: Readonly<Record<ReaderPlatform, readonly HardwareSource[]>> = {
  linux: ["boot-disk-serial", "permanent-mac"],
  win32: ["smbios-system-uuid", "smbios-serial", "boot-disk-serial", "permanent-mac"],
  darwin: ["platform-uuid", "smbios-serial"],
  // Nothing exists here: an empty order means nothing is tried at all.
  other: [],
};

function isHardwareSource(candidate: string): candidate is HardwareSource {
  return (HARDWARE_SOURCES as readonly string[]).includes(candidate);
}

/**
 * The sources to try, in order.
 *
 * A pinned list replaces the default entirely. It is validated here, before
 * anything is read, because every problem with it is a caller bug.
 *
 * @throws {FingerprintUsageError} for an unknown or repeated label, an empty
 *   list, or `os-machine-id` without `allowOsInstallIds`.
 */
export function resolveOrder(
  platform: ReaderPlatform,
  options: DetectFingerprintOptions,
): readonly HardwareSource[] {
  const allowOs = options.allowOsInstallIds === true;
  const pinned = options.sources;
  if (pinned === undefined) {
    // Other platforms and browsers have no hardware source and no OS-install id.
    if (platform === "other") return [];
    return allowOs ? [...DEFAULT_ORDER[platform], "os-machine-id"] : [...DEFAULT_ORDER[platform]];
  }
  if (pinned.length === 0) throw FingerprintUsageError.noSources();
  const seen = new Set<HardwareSource>();
  for (const label of pinned) {
    if (typeof label !== "string" || !isHardwareSource(label)) {
      throw FingerprintUsageError.unknownSource(String(label));
    }
    if (seen.has(label)) throw FingerprintUsageError.duplicateSource(label);
    seen.add(label);
    if (label === "os-machine-id" && !allowOs) throw FingerprintUsageError.osInstallIdNotAllowed(label);
  }
  return [...pinned];
}
