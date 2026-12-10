/**
 * Checks shared by the `.lic` and `.mach` pipelines: the signed time claims,
 * the verify options, and constant-time comparison.
 */

import { CheckoutError } from "../errors.js";

/**
 * Clock-skew allowance, in seconds, applied to every time check on a
 * checkout file: `exp`, `iat` and the license's own `expiry`.
 *
 * Deliberately seconds, not hours: the clock belongs to the attacker, so a
 * generous allowance is a free extension on every expired file.
 */
export const CLOCK_SKEW_TOLERANCE_SECONDS = 60;

/**
 * Options for verifying a `.lic` file. Every option is optional; the defaults
 * are the safe ones except where noted. Set `requireEncrypted: true` and
 * `requireExpiry: true`, and pass `expectedProductId`, in any real app.
 */
export interface LicenseVerifyOptions {
  /**
   * The product this app sells. One account has **one** signing key set for
   * every product, so a file issued for another product of the same account
   * verifies cleanly unless this is set. Mismatch: `PRODUCT_MISMATCH`.
   */
  expectedProductId?: string;
  /** The policies this app accepts. Any other: `POLICY_MISMATCH`. */
  expectedPolicyIds?: readonly string[];
  /**
   * Refuse a plain (`base64+…`) file: `ENCRYPTION_REQUIRED`. Default `false`
   * for compatibility; set it to `true`. An older server hands plain files
   * to license holders, and a plain file is readable and copyable by anyone.
   */
  requireEncrypted?: boolean;
  /** Refuse a file with no signed `meta.exp`: `EXPIRY_REQUIRED`. Default `false`. */
  requireExpiry?: boolean;
  /**
   * Refuse a suspended license (`LICENSE_SUSPENDED`) or one whose `expiry`
   * passed more than 60 s ago (`LICENSE_EXPIRED`). **Default `true`.** Both
   * errors carry the verified result in `error.result`, so an app with a grace
   * period can catch them and keep reading the signed limits. Pass `false` to
   * restore the pre-0.5 behaviour of returning such a license unchecked.
   */
  enforceLicenseState?: boolean;
  /**
   * Entitlement codes the license must hold, checked against the signed
   * `attributes.entitlements` list: a missing code is `ENTITLEMENTS_MISSING`,
   * and a file without the list (an older server) is `ENTITLEMENTS_UNAVAILABLE`.
   * Codes are compared exactly.
   */
  requiredEntitlements?: readonly string[];
  /**
   * The trusted clock, in Unix **seconds**. Defaults to the system clock,
   * which a user with the file also controls: pass a monotonic or
   * server-anchored time where you have one. The positional `now` argument of
   * the verify functions is equivalent and is overridden by this. A value that
   * is not a finite number (`NaN`, `±Infinity`) throws `RangeError`.
   */
  now?: number;
}

/** Options for verifying a `.mach` file. See {@link LicenseVerifyOptions}. */
export interface MachineVerifyOptions {
  /** Refuse a plain (`base64+…`) file: `ENCRYPTION_REQUIRED`. Default `false`; set it. */
  requireEncrypted?: boolean;
  /** Refuse a file with no signed `meta.exp`: `EXPIRY_REQUIRED`. Default `false`. */
  requireExpiry?: boolean;
  /** The license the machine must belong to. Mismatch: `LICENSE_MISMATCH`. */
  expectedLicenseId?: string;
  /** The policies this app accepts. Any other: `POLICY_MISMATCH`. */
  expectedPolicyIds?: readonly string[];
  /** The trusted clock in Unix seconds — see {@link LicenseVerifyOptions.now}. */
  now?: number;
}

/**
 * The effective clock reading, in Unix seconds.
 *
 * A supplied `now` that is not a finite number throws `RangeError`: `NaN`
 * makes every `<`/`>` comparison false and `-Infinity` makes every file look
 * fresh, so either would switch the expiry checks off without a word.
 */
export function referenceTime(now: number | undefined): number {
  if (now === undefined) return Math.floor(Date.now() / 1000);
  assertFiniteNumber(now, "now");
  return now;
}

/** Throws `RangeError` unless `value` is a finite number. A caller's bug, not a verdict on the file. */
export function assertFiniteNumber(value: unknown, name: string): asserts value is number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new RangeError(`${name} must be a finite number of seconds, got ${String(value)}`);
  }
}

/**
 * Constant-time equality of two strings, compared as UTF-8 bytes.
 *
 * The loop runs to the longer length, so neither a mismatching prefix nor a
 * length difference shortens it.
 */
export function constantTimeEqual(a: string, b: string): boolean {
  const encoder = new TextEncoder();
  const left = encoder.encode(a);
  const right = encoder.encode(b);
  let diff = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i++) {
    diff |= (left[i] ?? 0) ^ (right[i] ?? 0);
  }
  return diff === 0;
}

/**
 * The signed `exp` / `iat` claims.
 *
 * - An absent (or `null`) `exp` is a file that never expires — unless
 *   `requireExpiry` is set. One that is present but not a finite number is
 *   refused rather than read as absent, which would let a malformed claim
 *   switch expiry off.
 * - `iat` more than {@link CLOCK_SKEW_TOLERANCE_SECONDS} in the future means
 *   the clock was rolled back: `FILE_NOT_YET_VALID`.
 *
 * `decorate` lets the caller attach the verified result to the `expired` error.
 */
export function checkTimeClaims(
  claims: { iat?: unknown; exp?: unknown },
  now: number | undefined,
  requireExpiry: boolean,
  decorate: (error: CheckoutError) => CheckoutError,
): void {
  const reference = referenceTime(now);
  const { exp, iat } = claims;

  if (exp !== undefined && exp !== null) {
    if (typeof exp !== "number" || !Number.isFinite(exp)) {
      throw CheckoutError.invalidJson("signed 'exp' claim must be a number");
    }
    if (reference - CLOCK_SKEW_TOLERANCE_SECONDS > exp) {
      throw decorate(CheckoutError.expired(exp));
    }
  }

  if (iat !== undefined && iat !== null) {
    if (typeof iat !== "number" || !Number.isFinite(iat)) {
      throw CheckoutError.invalidJson("signed 'iat' claim must be a number");
    }
    if (iat > reference + CLOCK_SKEW_TOLERANCE_SECONDS) {
      throw CheckoutError.fileNotYetValid(iat);
    }
  }

  if (requireExpiry && (exp === undefined || exp === null)) {
    throw CheckoutError.expiryRequired();
  }
}

/** A required, non-empty string field of a verified payload. */
export function requireSignedString(
  attributes: Record<string, unknown>,
  field: string,
  what: string,
): string {
  const value = attributes[field];
  if (typeof value !== "string" || value.length === 0) {
    throw CheckoutError.invalidJson(`${what} is missing the signed '${field}'`);
  }
  return value;
}

/** Parses a decrypted payload as `{ data: { id, attributes }, meta }`. */
export function parseSignedPayload(
  plaintext: Uint8Array,
  dataName: string,
): { raw: string; data: Record<string, unknown>; attributes: Record<string, unknown>; meta: Record<string, unknown> } {
  const raw = new TextDecoder().decode(plaintext);
  let payload: unknown;
  try {
    payload = JSON.parse(raw);
  } catch (error) {
    // `JSON.parse` only ever throws a `SyntaxError`.
    throw CheckoutError.invalidJson((error as Error).message);
  }
  if (typeof payload !== "object" || payload === null || !("data" in payload)) {
    throw CheckoutError.invalidJson(`expected {"data": <${dataName}>}`);
  }
  const meta = (payload as { meta?: unknown }).meta;
  if (typeof meta !== "object" || meta === null || Array.isArray(meta)) {
    throw CheckoutError.invalidJson(
      "payload is missing the signed 'meta' claims (this looks like a file from an older format)",
    );
  }
  const data = (payload as { data: unknown }).data;
  if (typeof data !== "object" || data === null || Array.isArray(data)) {
    throw CheckoutError.invalidJson(`'data' is not a ${dataName} object`);
  }
  const attributes = (data as { attributes?: unknown }).attributes;
  if (typeof attributes !== "object" || attributes === null || Array.isArray(attributes)) {
    throw CheckoutError.invalidJson(`the ${dataName} has no 'attributes' object`);
  }
  return {
    raw,
    data: data as Record<string, unknown>,
    attributes: attributes as Record<string, unknown>,
    meta: meta as Record<string, unknown>,
  };
}

/** `expectedPolicyIds` membership. */
export function checkPolicy(
  policyId: string,
  expected: readonly string[] | undefined,
): void {
  if (expected !== undefined && !expected.includes(policyId)) {
    throw CheckoutError.policyMismatch(`policy ${policyId} is not one of the accepted policies`);
  }
}
