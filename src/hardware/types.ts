/**
 * Public vocabulary of hardware fingerprint detection: the source labels, their
 * strengths, the per-source failure reasons and the result type.
 *
 * Every string here is a wire string. Labels and strengths are sent to the
 * server in `metadata.fingerprint`, and the reasons are what a caller matches
 * on, so a new source gets a new label and an existing label never changes
 * meaning.
 */

/** The scheme string that namespaces every hardware fingerprint hash. */
export const HARDWARE_SCHEME = "tamga-hw-v1";

/** The source labels, in no particular order. */
export const HARDWARE_SOURCES = [
  "smbios-system-uuid",
  "smbios-serial",
  "platform-uuid",
  "boot-disk-serial",
  "permanent-mac",
  "os-machine-id",
] as const;

/** Where a fingerprint's value was read from. One source per fingerprint, never a mix. */
export type HardwareSource = (typeof HARDWARE_SOURCES)[number];

/**
 * How hard the value is to copy.
 *
 * - `hardware`: a firmware or storage identifier that an image copy does not carry.
 * - `hardware-weak`: a hardware value that changes with a part a clone usually
 *   replaces anyway (a network adapter).
 * - `os-install`: an id the operating system wrote at install time, which a disk
 *   image copies verbatim.
 */
export type HardwareStrength = "hardware" | "hardware-weak" | "os-install";

/** Strength of each source. */
export const SOURCE_STRENGTH: Readonly<Record<HardwareSource, HardwareStrength>> = {
  "smbios-system-uuid": "hardware",
  "smbios-serial": "hardware",
  "platform-uuid": "hardware",
  "boot-disk-serial": "hardware",
  "permanent-mac": "hardware-weak",
  "os-machine-id": "os-install",
};

/** Why one source produced no value. Exactly one reason per failed read. */
export type UnavailableReason =
  | "not-on-this-platform"
  | "permission-denied"
  | "missing"
  | "placeholder"
  | "io-error";

/** One source that was tried, and why it was not usable. Never holds a raw value. */
export interface SourceAttempt {
  readonly source: HardwareSource;
  readonly reason: UnavailableReason;
  /**
   * The OS error code behind an `io-error` (`"EIO"`, or a Win32 error number).
   * A code only: never a path or a value read from the machine.
   */
  readonly osCode?: string | number;
  /** A fixed, human-readable hint such as `npm i koffi`. Never derived from machine data. */
  readonly hint?: string;
}

/** Options shared by every detection entry point. */
export interface DetectFingerprintOptions {
  /**
   * Pins the sources: only these are tried, in this order, and the default order
   * is not consulted. This is how a root Linux service picks
   * `smbios-system-uuid`.
   */
  sources?: readonly HardwareSource[];
  /**
   * Allows `os-machine-id`, an id a disk image copies verbatim. Refused unless
   * this is `true`, because a cloned machine would otherwise present the same
   * fingerprint as its original.
   */
  allowOsInstallIds?: boolean;
}

const NODE_INSPECT = Symbol.for("nodejs.util.inspect.custom");
const DENO_INSPECT = Symbol.for("Deno.customInspect");

/**
 * Brand that survives the dual ESM/CJS package hazard: a result built by one
 * copy of this package is still recognised by the other, where `instanceof`
 * would not be.
 */
const BRAND = Symbol.for("@tamga/sdk/HardwareFingerprint");

/** The shape written to `metadata.fingerprint` on activation. */
export interface FingerprintMetadata {
  readonly scheme: string;
  readonly source?: HardwareSource;
  readonly strength?: HardwareStrength;
}

/**
 * A detected machine fingerprint.
 *
 * `value` is the namespaced SHA-256 and is the only thing that is ever sent to
 * the server. The raw identifiers it was derived from (serials, UUIDs, MACs)
 * never leave the detecting function, and nothing on this object, in its string
 * form or in its JSON form can reveal them.
 */
export class HardwareFingerprint {
  /** 64 lowercase hex characters: the fingerprint to send to the server. */
  readonly value: string;
  /** The source the value was read from. */
  readonly source: HardwareSource;
  /** How hard that source is to copy. */
  readonly strength: HardwareStrength;

  /** Built by the detector. Application code obtains one from `detectFingerprint`. */
  constructor(value: string, source: HardwareSource, strength: HardwareStrength) {
    this.value = value;
    this.source = source;
    this.strength = strength;
    Object.defineProperty(this, BRAND, { value: true, enumerable: false });
    Object.freeze(this);
  }

  /** The activation metadata this fingerprint contributes: `{ fingerprint: { scheme, source, strength } }`. */
  metadata(): { fingerprint: FingerprintMetadata } {
    return {
      fingerprint: { scheme: HARDWARE_SCHEME, source: this.source, strength: this.strength },
    };
  }

  /** Shows the source and strength, never anything the value was derived from. */
  toString(): string {
    return `HardwareFingerprint(source=${this.source}, strength=${this.strength})`;
  }

  toJSON(): { value: string; source: HardwareSource; strength: HardwareStrength } {
    return { value: this.value, source: this.source, strength: this.strength };
  }

  [NODE_INSPECT](): string {
    return this.toString();
  }

  [DENO_INSPECT](): string {
    return this.toString();
  }
}

/** True for a result built by any copy of this package. */
export function isHardwareFingerprint(candidate: unknown): candidate is HardwareFingerprint {
  return (
    typeof candidate === "object" &&
    candidate !== null &&
    (candidate as Record<symbol, unknown>)[BRAND] === true &&
    typeof (candidate as { value?: unknown }).value === "string"
  );
}
