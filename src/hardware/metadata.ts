/**
 * The activation metadata contract.
 *
 * On activation the SDK writes `metadata.fingerprint`, which tells the server
 * which scheme (and for a detected fingerprint, which source and strength) the
 * fingerprint came from. The key is reserved: a caller who already put one
 * there is refused instead of being overwritten or silently dropped, because
 * either would make the server's weak-fingerprint flag describe something the
 * caller did not say.
 */

import { FingerprintUsageError } from "./errors.js";
import { InstallationFingerprint } from "../installation.js";
import { isHardwareFingerprint } from "./types.js";
import type { FingerprintMetadata, HardwareFingerprint } from "./types.js";

/** The reserved key in `metadata`. */
export const FINGERPRINT_METADATA_KEY = "fingerprint";

/** The `scheme` written for a fingerprint the caller computed itself. */
export const CUSTOM_FINGERPRINT_SCHEME = "custom";

/** The fingerprint string to send, and the metadata to send with it. */
export interface ResolvedFingerprint {
  readonly value: string;
  readonly metadata: Record<string, unknown>;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  // A plain object of this realm, a bare one, or one from another realm (a vm context, an
  // iframe), whose `Object.prototype` is a different object but also ends the chain. The same
  // test also admits `Object.create(Object.create(null))`: a realm-independent check cannot tell
  // it from a foreign plain object, and the cost of admitting it is only that its own keys are
  // copied, exactly as for any other plain object.
  return prototype === null || prototype === Object.prototype || Object.getPrototypeOf(prototype) === null;
}

/**
 * Resolves what `activateMachine` was given into the fingerprint string and the
 * metadata to send. Returns a new metadata object; the caller's is not touched.
 *
 * @throws {FingerprintUsageError} when `callerMetadata` already holds the
 *   reserved `fingerprint` key.
 */
export function resolveFingerprintInput(
  input: string | HardwareFingerprint | InstallationFingerprint,
  callerMetadata: Readonly<Record<string, unknown>> | null | undefined,
): ResolvedFingerprint {
  // `null` and `undefined` both mean "no metadata", as for `createMachine`. Anything
  // else that is not a plain object (a string, a number, an array, a Map) would be
  // silently reshaped by the spread below, so it is refused instead.
  if (callerMetadata !== undefined && callerMetadata !== null && !isPlainObject(callerMetadata)) {
    throw FingerprintUsageError.invalidMetadata();
  }
  if (callerMetadata != null && Object.hasOwn(callerMetadata, FINGERPRINT_METADATA_KEY)) {
    throw FingerprintUsageError.reservedMetadataKey();
  }
  const detected = isHardwareFingerprint(input) || input instanceof InstallationFingerprint;
  const own: FingerprintMetadata | ReturnType<InstallationFingerprint["metadata"]>["fingerprint"] = detected
    ? input.metadata().fingerprint
    : { scheme: CUSTOM_FINGERPRINT_SCHEME };
  return {
    value: detected ? input.value : input,
    metadata: { ...callerMetadata, [FINGERPRINT_METADATA_KEY]: own },
  };
}
