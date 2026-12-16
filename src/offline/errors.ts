/**
 * The error type of the offline-activation module.
 *
 * The codes are the cross-SDK names of `docs/sdk.md` §19.6. They never travel
 * on the wire. Failures of the `.lic`/`.mach` pair verifier (`FILE_NOT_YET_VALID`,
 * `FINGERPRINT_MISMATCH`, an expired file, …) pass through unchanged as
 * {@link import("../errors.js").CheckoutError}, whose `code`/`kind` an
 * application already matches.
 */

import { TamgaError } from "@tamga/sdk";

/** Every {@link OfflineError.kind}. */
export type OfflineErrorKind =
  | "bundle-invalid"
  | "no-pending-request"
  | "nonce-mismatch"
  | "bundle-outdated"
  | "bundle-revoked"
  | "already-installed"
  | "receipt-limit"
  | "clock-rollback"
  | "state-tampered"
  | "state-missing"
  | "request-too-large"
  | "invalid-request"
  | "config"
  | "backend";

/** The cross-SDK names of the offline-activation failures. */
export type OfflineErrorCode =
  | "OFFLINE_BUNDLE_INVALID"
  | "OFFLINE_NO_PENDING_REQUEST"
  | "OFFLINE_NONCE_MISMATCH"
  | "OFFLINE_BUNDLE_OUTDATED"
  | "OFFLINE_BUNDLE_REVOKED"
  | "OFFLINE_ALREADY_INSTALLED"
  | "OFFLINE_RECEIPT_LIMIT"
  | "CLOCK_ROLLBACK"
  | "STATE_TAMPERED"
  | "STATE_MISSING"
  | "OFFLINE_REQUEST_TOO_LARGE"
  | "OFFLINE_CONFIG_INVALID";

const CODES: Partial<Record<OfflineErrorKind, OfflineErrorCode>> = {
  "bundle-invalid": "OFFLINE_BUNDLE_INVALID",
  "no-pending-request": "OFFLINE_NO_PENDING_REQUEST",
  "nonce-mismatch": "OFFLINE_NONCE_MISMATCH",
  "bundle-outdated": "OFFLINE_BUNDLE_OUTDATED",
  "bundle-revoked": "OFFLINE_BUNDLE_REVOKED",
  "already-installed": "OFFLINE_ALREADY_INSTALLED",
  "receipt-limit": "OFFLINE_RECEIPT_LIMIT",
  "clock-rollback": "CLOCK_ROLLBACK",
  "state-tampered": "STATE_TAMPERED",
  "state-missing": "STATE_MISSING",
  "request-too-large": "OFFLINE_REQUEST_TOO_LARGE",
  "invalid-request": "OFFLINE_CONFIG_INVALID",
};

/**
 * An offline-activation step failed. Match on {@link OfflineError.kind} or
 * {@link OfflineError.code}, never on the message.
 *
 * `invalid-request` (a field of the request being built is not acceptable) is
 * the SDK-local `OFFLINE_CONFIG_INVALID`, and a request over 1536 bytes is
 * `OFFLINE_REQUEST_TOO_LARGE`: neither is ever the server's own wire code
 * `OFFLINE_REQUEST_INVALID`, which only a server answer carries. `config` and
 * `backend` have no code: the first is the caller's bug found before any I/O,
 * the second a state backend that could not read or write (its own error is the
 * `cause`).
 *
 * Messages name the problem, never a value: the licence key and the request's
 * contents are not in any error.
 */
export class OfflineError extends TamgaError {
  constructor(
    message: string,
    readonly kind: OfflineErrorKind,
    options?: { cause?: unknown },
  ) {
    super(message);
    this.name = "OfflineError";
    if (options?.cause !== undefined) this.cause = options.cause;
  }

  /** The cross-SDK error code, or `undefined` for `config` and `backend`. */
  get code(): OfflineErrorCode | undefined {
    return CODES[this.kind];
  }

  /**
   * The bundle is not a genuine bundle for this build: format, `alg`, signature,
   * signing key and every shape check land here with this one fixed message, so
   * a forgery cannot learn which check it failed.
   */
  static bundleInvalid(): OfflineError {
    return new OfflineError("offline bundle is invalid (OFFLINE_BUNDLE_INVALID)", "bundle-invalid");
  }

  /** A bundle that is authentic but not what a bundle must be. The reason is for the developer. */
  static bundleMalformed(detail: string): OfflineError {
    return new OfflineError(`offline bundle is invalid (OFFLINE_BUNDLE_INVALID): ${detail}`, "bundle-invalid");
  }

  static noPendingRequest(): OfflineError {
    return new OfflineError("no offline request is pending (OFFLINE_NO_PENDING_REQUEST)", "no-pending-request");
  }

  static nonceMismatch(): OfflineError {
    return new OfflineError(
      "the bundle does not answer the pending request (OFFLINE_NONCE_MISMATCH)",
      "nonce-mismatch",
    );
  }

  static bundleOutdated(): OfflineError {
    return new OfflineError(
      "the bundle is not newer than the installed one (OFFLINE_BUNDLE_OUTDATED)",
      "bundle-outdated",
    );
  }

  static bundleRevoked(): OfflineError {
    return new OfflineError("the bundle was deactivated on this machine (OFFLINE_BUNDLE_REVOKED)", "bundle-revoked");
  }

  static alreadyInstalled(): OfflineError {
    return new OfflineError(
      "a bundle is already installed; renew it or deactivate it first (OFFLINE_ALREADY_INSTALLED)",
      "already-installed",
    );
  }

  static receiptLimit(): OfflineError {
    return new OfflineError(
      "too many undelivered deactivation receipts; clear a delivered one first (OFFLINE_RECEIPT_LIMIT)",
      "receipt-limit",
    );
  }

  static clockRollback(systemNow: number, highWater: number): OfflineError {
    return new OfflineError(
      `the system clock reads ${systemNow}, an earlier run saw ${highWater} (CLOCK_ROLLBACK)`,
      "clock-rollback",
    );
  }

  static stateTampered(detail: string): OfflineError {
    return new OfflineError(`the offline state record is damaged or was altered: ${detail} (STATE_TAMPERED)`, "state-tampered");
  }

  static stateMissing(detail: string): OfflineError {
    return new OfflineError(`there is no offline activation on this machine: ${detail} (STATE_MISSING)`, "state-missing");
  }

  static requestTooLarge(bytes: number): OfflineError {
    return new OfflineError(
      `the offline request is ${bytes} bytes, over the 1536-byte limit (OFFLINE_REQUEST_TOO_LARGE)`,
      "request-too-large",
    );
  }

  static invalidRequest(detail: string): OfflineError {
    return new OfflineError(`invalid offline request: ${detail}`, "invalid-request");
  }

  static config(detail: string): OfflineError {
    return new OfflineError(`invalid offline activation configuration: ${detail}`, "config");
  }

  static backend(detail: string, cause?: unknown): OfflineError {
    return new OfflineError(`offline state backend failed: ${detail}`, "backend", cause === undefined ? undefined : { cause });
  }
}
