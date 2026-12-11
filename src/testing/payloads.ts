/**
 * Minimal valid signed payloads for licence and machine files.
 *
 * The shapes follow what the server signs (`{"data": <resource>, "meta":
 * <claims>}`) and what this SDK's verifiers require of it. Every field can be
 * overridden, and the builders also take a raw payload as is, so a test can
 * produce a payload the server would never mint.
 *
 * TEST-ONLY.
 */

import type { TestSigningKey } from "./key.js";

/**
 * Identifiers and secrets the default payloads use. Fixed, obviously fake
 * values: a test that asserts on them stays readable, and none of them is a
 * credential for anything.
 */
export const TEST_DEFAULTS = Object.freeze({
  accountId: "01926b3e-0000-7000-8000-0000000000a1",
  licenseId: "01926b3e-0000-7000-8000-000000000001",
  policyId: "01926b3e-0000-7000-8000-0000000000c1",
  productId: "01926b3e-0000-7000-8000-0000000000d1",
  machineId: "01926b3e-0000-7000-8000-000000000002",
  licenseKey: "TEST-0000-0000-0000-0000",
  fingerprint: "test-fingerprint-0000000000000000",
  /** A well-formed `kid` no real key has, for a payload built with no key. */
  placeholderKeyId: "0000000000000000",
} as const);

/** `created` / `updated` of the default payloads. */
const FIXTURE_TIMESTAMP = "2026-01-01T00:00:00.000Z";

/** The claims carried inside the signed bytes (`meta`). */
export interface TestFileClaims {
  /** Issued-at, Unix seconds. Default: now. */
  iat?: number;
  /** Expiry, Unix seconds. Default: none (the file never expires), or `iat + ttlSeconds`. */
  exp?: number;
  /** Unique id of the file. Default: a random one. */
  jti?: string;
  /** Id of the signing key. Default: the `kid` of `signingKey`, or `TEST_DEFAULTS.placeholderKeyId`. */
  kid?: string;
}

/** What every payload builder takes besides the resource's own fields. */
export interface TestPayloadOptions {
  /** Merged over the resource's `attributes` last, so it can add or replace any field. */
  attributes?: Readonly<Record<string, unknown>>;
  /** The signed claims. */
  claims?: TestFileClaims;
  /** Sets `exp` to `iat + ttlSeconds` when `claims.exp` is not given. */
  ttlSeconds?: number;
  /** The key the payload will be signed with; supplies the default `kid` claim. */
  signingKey?: TestSigningKey;
}

/** Options for {@link licensePayload}. */
export interface TestLicensePayloadOptions extends TestPayloadOptions {
  /** `data.id`. */
  id?: string;
  policyId?: string;
  productId?: string;
  /** The licence key (`attributes.key`). Also the secret an encrypted file's key derives from. */
  licenseKey?: string;
  /** `attributes.status`. Default `"ACTIVE"`. */
  status?: string;
  /** `attributes.expiry`, an RFC 3339 timestamp or `null`. Default `null`. */
  expiry?: string | null;
  /** `attributes.suspended`. Default `false`. */
  suspended?: boolean;
  /** `attributes.entitlements`, the signed entitlement codes. Default `[]`. */
  entitlements?: readonly string[];
}

/** Options for {@link machinePayload}. */
export interface TestMachinePayloadOptions extends TestPayloadOptions {
  /** `data.id`. */
  id?: string;
  /** `attributes.license_id`. */
  licenseId?: string;
  policyId?: string;
  /** `attributes.fingerprint`. Also the `info` an encrypted file's key derives from. */
  fingerprint?: string;
}

/** A signed payload: the resource and its claims. */
export interface TestPayload {
  data: { type: string; id: string; attributes: Record<string, unknown> };
  meta: { iat: number; exp?: number; jti: string; kid: string };
}

/** Whole seconds since the Unix epoch. */
function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

function randomId(): string {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function claimsOf(options: TestPayloadOptions): TestPayload["meta"] {
  const iat = options.claims?.iat ?? nowSeconds();
  const exp = options.claims?.exp ?? (options.ttlSeconds === undefined ? undefined : iat + options.ttlSeconds);
  return {
    iat,
    ...(exp === undefined ? {} : { exp }),
    jti: options.claims?.jti ?? randomId(),
    kid: options.claims?.kid ?? options.signingKey?.kid ?? TEST_DEFAULTS.placeholderKeyId,
  };
}

/**
 * A valid licence-file payload (`{"data": <licence>, "meta": <claims>}`) with
 * the fields the server signs, in its order, plus the signed `entitlements`.
 *
 * The verifier requires `id`, `policy_id`, `product_id` and the claims; the rest
 * is what an application typically reads, with neutral values. **Test data
 * only.**
 */
export function licensePayload(options: TestLicensePayloadOptions = {}): TestPayload {
  return {
    data: {
      type: "licenses",
      id: options.id ?? TEST_DEFAULTS.licenseId,
      attributes: {
        policy_id: options.policyId ?? TEST_DEFAULTS.policyId,
        product_id: options.productId ?? TEST_DEFAULTS.productId,
        owner_id: null,
        group_id: null,
        environment_id: null,
        name: "test-licence",
        key: options.licenseKey ?? TEST_DEFAULTS.licenseKey,
        status: options.status ?? "ACTIVE",
        expiry: options.expiry ?? null,
        suspended: options.suspended ?? false,
        protected: false,
        scheme: null,
        encrypted: false,
        strict: false,
        floating: false,
        max_machines: null,
        max_users: null,
        max_cores: null,
        max_memory: null,
        max_disk: null,
        max_processes: null,
        last_validated_at: null,
        last_check_in_at: null,
        last_check_out_at: null,
        machines_count: 0,
        machines_core_count: 0,
        machines_memory_count: 0,
        machines_disk_count: 0,
        machines_process_count: 0,
        entitlements: [...(options.entitlements ?? [])],
        metadata: {},
        created: FIXTURE_TIMESTAMP,
        updated: FIXTURE_TIMESTAMP,
        ...options.attributes,
      },
    },
    meta: claimsOf(options),
  };
}

/**
 * A valid machine-file payload (`{"data": <machine>, "meta": <claims>}`) with
 * the fields the server signs, in its order.
 *
 * The verifier requires `id`, `license_id`, `policy_id` and the claims, and
 * compares `fingerprint` with the caller's. **Test data only.**
 */
export function machinePayload(options: TestMachinePayloadOptions = {}): TestPayload {
  return {
    data: {
      type: "machines",
      id: options.id ?? TEST_DEFAULTS.machineId,
      attributes: {
        license_id: options.licenseId ?? TEST_DEFAULTS.licenseId,
        policy_id: options.policyId ?? TEST_DEFAULTS.policyId,
        owner_id: null,
        group_id: null,
        environment_id: null,
        fingerprint: options.fingerprint ?? TEST_DEFAULTS.fingerprint,
        cores: 4,
        memory: null,
        disk: null,
        ip: null,
        hostname: "test-host",
        platform: "linux",
        name: null,
        heartbeat_status: "NOT_STARTED",
        last_heartbeat_at: null,
        next_heartbeat_at: null,
        last_check_out_at: null,
        fingerprint_scheme: "tamga-hw-v1",
        fingerprint_source: "smbios-system-uuid",
        fingerprint_strength: "HARDWARE",
        fingerprint_below_minimum: false,
        metadata: {},
        created: FIXTURE_TIMESTAMP,
        updated: FIXTURE_TIMESTAMP,
        ...options.attributes,
      },
    },
    meta: claimsOf(options),
  };
}
