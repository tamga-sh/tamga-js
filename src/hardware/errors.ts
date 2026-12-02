/**
 * Errors of hardware fingerprint detection.
 *
 * None of these messages ever contains a value read from the machine: only
 * source labels, fixed reason codes and OS error numbers.
 */

import { TamgaError } from "../errors.js";
import type { HardwareSource, SourceAttempt, UnavailableReason } from "./types.js";

/** The namespace (the Tamga account id) is not a lowercase, hyphenated UUID. */
export class InvalidNamespaceError extends TamgaError {
  readonly kind = "invalid-namespace" as const;

  constructor(message = "the fingerprint namespace must be the account UUID in lowercase hyphenated form") {
    super(message);
    this.name = "InvalidNamespaceError";
  }

  /** The cross-SDK error code. */
  get code(): "INVALID_NAMESPACE" {
    return "INVALID_NAMESPACE";
  }
}

/**
 * Every source that was tried was unusable. `attempts` says why, one entry per
 * source, in the order tried.
 *
 * When there was nothing to try (a platform with no hardware source: browsers,
 * Deno, Bun, unsupported operating systems) `attempts` is empty and the error
 * carries the reason itself: {@link reason} is `"not-on-this-platform"`.
 */
export class NoUsableSourceError extends TamgaError {
  readonly kind = "no-usable-source" as const;
  /** `"not-on-this-platform"` when nothing was tried, otherwise `undefined`. */
  readonly reason: UnavailableReason | undefined;

  constructor(
    readonly attempts: readonly SourceAttempt[],
    /** A fixed hint for the nothing-to-try case, for example that only Node.js is supported. */
    readonly hint?: string,
  ) {
    super(describeAttempts(attempts, hint));
    this.reason = attempts.length === 0 ? "not-on-this-platform" : undefined;
    this.name = "NoUsableSourceError";
  }

  /** The cross-SDK error code. */
  get code(): "NO_USABLE_SOURCE" {
    return "NO_USABLE_SOURCE";
  }
}

/** What a rejected call asked for that the SDK refuses to do. */
export type FingerprintUsageErrorKind =
  | "reserved-metadata-key"
  | "invalid-metadata"
  | "os-install-id-not-allowed"
  | "unknown-source"
  | "duplicate-source"
  | "no-sources";

/**
 * A call the SDK refuses before reading anything: caller metadata that already
 * holds the reserved `fingerprint` key, or a source list it cannot honour.
 * A usage bug, never a property of the machine.
 */
export class FingerprintUsageError extends TamgaError {
  constructor(
    message: string,
    readonly kind: FingerprintUsageErrorKind,
    /** The offending source label or metadata key, when there is one. */
    readonly subject?: string,
  ) {
    super(message);
    this.name = "FingerprintUsageError";
  }

  static reservedMetadataKey(): FingerprintUsageError {
    return new FingerprintUsageError(
      'metadata.fingerprint is reserved: the SDK writes it on activation and will not overwrite or drop one the caller supplied',
      "reserved-metadata-key",
      "fingerprint",
    );
  }

  static invalidMetadata(): FingerprintUsageError {
    return new FingerprintUsageError(
      "metadata must be a plain object (or omitted); the SDK will not guess what to do with anything else",
      "invalid-metadata",
    );
  }

  static osInstallIdNotAllowed(source: HardwareSource): FingerprintUsageError {
    return new FingerprintUsageError(
      `source ${JSON.stringify(source)} is an OS-install id that a disk image copies verbatim; pass allowOsInstallIds: true to use it`,
      "os-install-id-not-allowed",
      source,
    );
  }

  static unknownSource(source: string): FingerprintUsageError {
    return new FingerprintUsageError(
      `unknown fingerprint source ${JSON.stringify(source)}`,
      "unknown-source",
      source,
    );
  }

  static duplicateSource(source: HardwareSource): FingerprintUsageError {
    return new FingerprintUsageError(
      `fingerprint source ${JSON.stringify(source)} is listed more than once`,
      "duplicate-source",
      source,
    );
  }

  static noSources(): FingerprintUsageError {
    return new FingerprintUsageError("the pinned source list is empty", "no-sources");
  }
}

function describeAttempts(attempts: readonly SourceAttempt[], hint?: string): string {
  if (attempts.length === 0) {
    return `no usable hardware fingerprint source (not-on-this-platform${hint !== undefined ? `: ${hint}` : ""})`;
  }
  const parts = attempts.map((attempt) => {
    let part = `${attempt.source}: ${attempt.reason}`;
    if (attempt.osCode !== undefined) part += ` (os error ${attempt.osCode})`;
    if (attempt.hint !== undefined) part += ` [${attempt.hint}]`;
    return part;
  });
  return `no usable hardware fingerprint source (${parts.join("; ")})`;
}
