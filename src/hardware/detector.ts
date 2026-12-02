/**
 * Hardware fingerprint detection.
 *
 * Tries the sources in order and returns the first usable one. One source per
 * fingerprint, never a hash of several, so a harmless hardware change does not
 * cost a seat. The raw value is hashed together with the scheme, the account
 * UUID and the source label, and only that hash leaves this function.
 */

import { computeFingerprint } from "../fingerprint.js";
import { InvalidNamespaceError, NoUsableSourceError } from "./errors.js";
import { finalizeSource } from "./finalize.js";
import { resolveOrder } from "./order.js";
import { wipeOutcomes } from "./reading.js";
import type { SourceReader } from "./reading.js";
import { createReader, createReaderSync, readerPlatform } from "./runtime.js";
import { HARDWARE_SCHEME, HardwareFingerprint, SOURCE_STRENGTH } from "./types.js";
import type { DetectFingerprintOptions, HardwareSource, SourceAttempt } from "./types.js";

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * Checks the namespace. A slug is refused on purpose: one application using the
 * slug and another the UUID would split one machine into two seats.
 */
export function assertNamespace(namespace: string): string {
  if (typeof namespace !== "string" || !UUID_PATTERN.test(namespace)) {
    throw new InvalidNamespaceError();
  }
  return namespace;
}

/** Validates everything that does not need the machine, before anything is read. */
function prepare(accountId: string, options: DetectFingerprintOptions | null): DetectFingerprintOptions {
  const resolved = options ?? {};
  assertNamespace(accountId);
  resolveOrder(readerPlatform(), resolved);
  return resolved;
}

/** The fingerprint hash for a normalised value: scheme, namespace, source label and value. */
export function hardwareFingerprintValue(
  namespace: string,
  source: HardwareSource,
  value: string,
): string {
  return computeFingerprint([
    { label: "scheme", value: HARDWARE_SCHEME },
    { label: "ns", value: namespace },
    { label: "source", value: source },
    { label: "value", value },
  ]);
}

/**
 * Validates, then detects against `reader`: namespace first, then the pin, both
 * before anything is read. Exported for tests, which inject their own readers.
 */
export function detectWith(
  reader: SourceReader,
  accountId: string,
  options: DetectFingerprintOptions = {},
): HardwareFingerprint {
  const namespace = assertNamespace(accountId);
  return detectWithReader(namespace, resolveOrder(reader.platform, options), reader);
}

/** Runs the detection against a reader, with an already-validated namespace and order. */
export function detectWithReader(
  namespace: string,
  order: readonly HardwareSource[],
  reader: SourceReader,
): HardwareFingerprint {
  // Nothing to try (no hardware source on this platform): an empty attempts
  // list that carries `not-on-this-platform` itself.
  if (order.length === 0) throw new NoUsableSourceError([], reader.unavailableHint);
  const attempts: SourceAttempt[] = [];
  try {
    for (const source of order) {
      const outcomes = reader.read(source);
      let result;
      try {
        result = finalizeSource(source, outcomes);
      } finally {
        wipeOutcomes(outcomes);
      }
      if (result.ok) {
        return new HardwareFingerprint(
          hardwareFingerprintValue(namespace, source, result.value),
          source,
          SOURCE_STRENGTH[source],
        );
      }
      attempts.push({
        source,
        reason: result.reason,
        ...(result.osCode !== undefined ? { osCode: result.osCode } : {}),
        ...(result.hint !== undefined ? { hint: result.hint } : {}),
      });
    }
  } finally {
    reader.dispose?.();
  }
  throw new NoUsableSourceError(attempts);
}

/**
 * Detects this machine's fingerprint.
 *
 * Reads local files and, on Windows and macOS, calls the OS through the
 * optional `koffi` peer dependency. Makes no network call and spawns no
 * process. The reads take a few milliseconds and are synchronous file reads;
 * run it off any latency-sensitive path.
 *
 * @param accountId The Tamga account UUID, lowercase and hyphenated. It
 *   namespaces the result, so one machine has the same fingerprint across one
 *   vendor's products and a different one for every other vendor.
 * @throws {InvalidNamespaceError} when `accountId` is not that UUID.
 * @throws {FingerprintUsageError} for a source list the SDK refuses.
 * @throws {NoUsableSourceError} when no source produced a value.
 */
export async function detectFingerprint(
  accountId: string,
  options: DetectFingerprintOptions | null = {},
): Promise<HardwareFingerprint> {
  const resolved = prepare(accountId, options);
  // The reader decides the platform: without koffi, Windows and macOS have no source at all.
  return detectWith(await createReader(), accountId, resolved);
}

/**
 * The synchronous variant of {@link detectFingerprint}: the same sources, the
 * same result, but `koffi` is loaded with `require` instead of `import()`.
 */
export function detectFingerprintSync(
  accountId: string,
  options: DetectFingerprintOptions | null = {},
): HardwareFingerprint {
  return detectWith(createReaderSync(), accountId, prepare(accountId, options));
}
