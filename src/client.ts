/**
 * `TamgaClient` — the SDK's primary entrypoint.
 *
 * Ground-truthed against `tamga-rust`'s `src/client.rs` (the reference
 * implementation for this SDK family) and the Tamga API protocol
 * specification.
 *
 * Base path: `https://<host>/v1/accounts/{account_id}/...` — `accountId` is
 * required in both singleplayer and multiplayer server modes (Tamga API
 * protocol specification §1); there is no mode where it can be omitted.
 *
 * Auth **is** enforced server-side. Configure an `auth` transport — every
 * method below sends it.
 *
 * ⚠️ A license key is not automatically a valid credential. The server
 * accepts `Authorization: License <key>` only when the license's policy sets
 * `authentication_strategy` to `"LICENSE"` or `"MIXED"`, and that column
 * defaults to `"TOKEN"`. Against a default policy every call here returns
 * `401 LICENSE_NOT_ALLOWED` until the policy is changed — see
 * `src/models/policy.ts`'s `AuthenticationStrategy`.
 *
 * A license-key credential also cannot reach every endpoint it can name:
 * {@link TamgaClient.resetHeartbeat} and
 * {@link TamgaClient.generateOfflineProof} are role-gated and always answer
 * `403` for it.
 */

import {
  sendJsonApi,
  sendJsonApiOptional,
  sendJsonApiWithMeta,
  sendFlat,
  sendRaw,
  type AuthCredentials,
  type ResponseSigningConfig,
  type TransportConfig,
  DEFAULT_TIMEOUT_MS,
} from "./transport.js";
import {
  ActivationRollbackError,
  FingerprintTakenError,
  NotFoundError,
  TamgaApiErrorException,
  TamgaParseError,
  InstallationIdentityError,
} from "./errors.js";
import { protectedCopy, protectSecrets, REDACTED } from "./internal/redact.js";
import type { License, LicenseScope } from "./models/license.js";
import type { Entitlement } from "./models/license.js";
import type { LicenseValidationResult, ValidationCode, ValidationResult } from "./models/validation.js";
import type { Machine, Component, Process, FingerprintStrength } from "./models/machine.js";
import {
  MACHINE_HEARTBEAT_INTERVAL_DIVISOR,
  MACHINE_HEARTBEAT_WINDOW_MS,
  toPidString,
} from "./models/machine.js";
import type { Policy } from "./models/policy.js";
import { effectiveHeartbeatWindowMs } from "./models/policy.js";
import type { OffsetPage, OffsetPageMeta } from "./models/page.js";
import { readOffsetPageMeta } from "./models/page.js";
import type { Release } from "./models/release.js";
import type { Artifact, ArtifactDownloadUrl } from "./models/artifact.js";
import type { HealthStatus } from "./models/health.js";
import type { LicenseFileResource } from "./checkout/licenseFile.js";
import { checkTtl, type MachineFileResource } from "./checkout/machineFile.js";
import type { SigningKey } from "./models/signingKey.js";
import { SigningKeySet } from "./checkout/keySet.js";
import { detectFingerprint } from "./hardware/detector.js";
import { resolveFingerprintInput } from "./hardware/metadata.js";
import type { DetectFingerprintOptions, HardwareFingerprint } from "./hardware/types.js";
import {
  InstallationFingerprint,
  InstallationIdentity,
  isSequenceValue,
  processBootNonce,
  type HeartbeatSequence,
  type SequenceStatus,
} from "./installation.js";
import { downloadVerified, type ArtifactDestination, type DownloadedArtifact } from "./artifactDownload.js";

/** Configuration accepted by {@link TamgaClient}. */
export interface TamgaClientConfig {
  /** Required in both singleplayer and multiplayer server modes. */
  accountId: string;
  /**
   * API host, e.g. `https://api.tamga.sh` (scheme optional — `https://` is
   * assumed unless an explicit `http://` is given, to keep this usable
   * against a local plain-HTTP mock server without a separate test-only
   * code path). A trailing slash, if present, is stripped.
   */
  baseUrl: string;
  /** `Tamga-Version` header value. Server default is `"1.8"` if omitted. */
  apiVersion?: string;
  /**
   * Auth transport used to authenticate every request. Optional at the type
   * level only — auth is enforced server-side, so an unauthenticated client
   * gets `401` from every endpoint. `{ kind: "license", key }` is the
   * transport embedded/client applications want, subject to the policy's
   * `authentication_strategy` (see this module's doc comment).
   */
  auth?: AuthCredentials;
  /** `Tamga-OTP` header value (TOTP 2FA code), sent on every request when set. */
  otp?: string;
  /**
   * The environment (id or code) every request runs against, sent as
   * `Tamga-Environment`. Environments are an EE server feature: a CE server
   * answers `402 EE_REQUIRED`, and an unknown value `400 ENVIRONMENT_INVALID`.
   * Omitted means unscoped reads and global writes. A license key or a session
   * inherits its own environment without this; a bearer token bound to an
   * environment does not.
   */
  environment?: string;
  /**
   * Per-attempt request deadline in milliseconds. Defaults to
   * {@link import("./transport.js").DEFAULT_TIMEOUT_MS} (45s). Pass `0` to
   * disable the deadline and wait indefinitely.
   *
   * Bounds the whole attempt — connect, headers **and** the response body
   * read — so a peer that returns headers promptly and then stalls the body
   * still hits the deadline.
   */
  timeoutMs?: number;
  /**
   * Pins the client to one product. When set, `validateByKey`, `validateById`
   * and `activateMachine` send `scope.product`, and every verdict is checked
   * against the product the license actually reports: a license of another
   * product comes back `valid: false` with `PRODUCT_SCOPE_MISMATCH`, whatever
   * the server said — including an older server that silently drops the scope.
   * An explicit `scope.product` on a call wins.
   *
   * `quickValidate` (a `GET`) takes no scope and returns a flat reply with no
   * license, so it is **not** product-bound and the assertion cannot run on it:
   * a pinned client must use `validateById` instead.
   *
   * One account has one signing key set for all its products. Set this.
   */
  productId?: string;
  /**
   * Verify signed validation responses. See {@link ResponseSigningConfig}.
   * With `require: true` an unsigned or tampered verdict raises
   * {@link import("./errors.js").ResponseSignatureError}.
   */
  responseSigning?: ResponseSigningConfig;
}

/**
 * Options for {@link TamgaClient.activateMachine}, in place of the positional
 * `scope`, `autoDeleteOnOverage` and `reuseExistingMachine` arguments.
 */
export interface ActivateMachineOptions {
  /** Merged over the client's `productId` pin; an explicit `scope.product` wins. */
  scope?: LicenseScope;
  /**
   * @deprecated No effect. A machine this call created is now deleted on
   * **any** verdict other than `VALID`, not only on the over-limit codes.
   */
  autoDeleteOnOverage?: boolean;
  /** See {@link TamgaClient.activateMachine}. */
  reuseExistingMachine?: boolean;
}

/** Optional attributes for {@link TamgaClient.createMachine}/{@link TamgaClient.activateMachine}. */
export interface CreateMachineOptions {
  name?: string;
  ip?: string;
  hostname?: string;
  platform?: string;
  cores?: number;
  /**
   * Reported memory in **megabytes** — not bytes.
   *
   * ⚠️ The server sums this across the license's machines and checks it
   * against `policy.max_memory`. Reporting 16 GB as `17179869184` inflates
   * that tally by a factor of ~1e6 and gets the next activation on the same
   * license refused with `MEMORY_LIMIT_EXCEEDED`. 16 GB is `16384`.
   */
  memory?: number;
  /** Reported disk in **megabytes** — not bytes. Same caveat as {@link memory}. */
  disk?: number;
  metadata?: Record<string, unknown>;
}

/** Pagination options shared by the list endpoints. */
export interface ListOptions {
  /**
   * Page size, clamped to `[1, 100]` server-side. Omitted means
   * {@link MAX_PAGE_SIZE} — **not** the server's own default of 25, which
   * truncates silently because the response carries no total, no
   * `meta.page`, and no `links`.
   */
  limit?: number;
  /**
   * Keyset cursor: the `id` of the last item on the previous page.
   *
   * ⚠️ Honoured by `listComponents` only.
   * {@link TamgaClient.listEntitlements} ignores it — the server does too,
   * because that listing unions two tables and no single cursor describes
   * it. Kept on the shared type for signature compatibility.
   */
  after?: string;
}

/**
 * The server's maximum (and this SDK's default) page size for list
 * endpoints. Sent explicitly whenever the caller gives no `limit`, so the
 * page boundary is a known number rather than the server's silent 25.
 */
export const MAX_PAGE_SIZE = 100;

/**
 * Sortable columns on `GET /machines`, exactly the four the server allowlists
 * (`tamga-api/src/features/machines/queries.rs`, `LIST_SORT`). Anything else is
 * rejected with `400 INVALID_SORT` rather than silently ignored — a deliberate
 * server choice, so a typo fails loudly instead of looking like broken sorting.
 */
export type MachineSortField = "created_at" | "updated_at" | "name" | "last_heartbeat_at";

/** Sort direction for {@link ListMachinesOptions.order}. The server's default is `"desc"`. */
export type SortOrder = "asc" | "desc";

/**
 * Options for {@link TamgaClient.listMachines} — **offset** pagination, not the
 * keyset cursor {@link ListOptions} carries.
 *
 * `GET /machines` is a top-level collection and goes through the server's
 * shared `list_query` module: `page[number]` + `page[size]`, with a real
 * {@link OffsetPageMeta} in `meta.page`. Sending `page[after]` here does
 * nothing at all.
 */
export interface ListMachinesOptions {
  /**
   * 1-based page number. Defaults to `1`. The server floors anything below 1.
   *
   * ⚠️ Bounded: `(page - 1) * size` may not exceed 100 000 rows, or the call
   * fails with `400 PAGE_OUT_OF_RANGE`. Filter instead of paging that deep.
   */
  page?: number;
  /**
   * Page size, clamped to `[1, 100]` server-side. Defaults to
   * {@link MAX_PAGE_SIZE} — **not** the server's own default of 25, which is a
   * silent truncation on any endpoint whose caller does not read `meta.page`.
   */
  size?: number;
  /**
   * `filter[license]` — restrict to machines on these licenses.
   *
   * The server serializes `license_id` on a machine, but a server older than
   * 2026-09 did not, and the field is optional on {@link Machine} for that
   * reason: when it is absent, this filter is the only evidence of ownership.
   */
  licenseId?: string | string[];
  /** `filter[owner]` — restrict to machines owned by these users. */
  ownerId?: string | string[];
  /** `filter[group]` — restrict to machines in these groups. */
  groupId?: string | string[];
  /** `filter[platform]` — exact match against the reported `platform` string. */
  platform?: string | string[];
  /**
   * `filter[q]` — free-text search, matched as a **case-insensitive substring**
   * (`ILIKE '%term%'`) across `name`, `hostname` and `fingerprint`.
   *
   * ⚠️ Not an equality filter. A term that is a substring of another machine's
   * fingerprint matches that machine too, and the server truncates the term at
   * 200 characters. Re-check the field you meant client-side — which is what
   * {@link TamgaClient.findMachineByFingerprint} does.
   */
  search?: string;
  /**
   * `filter[fingerprint_strength]` — keep only machines whose fingerprint the
   * server rates as one of these. Sent as one comma-separated value; an empty
   * array sends nothing. To find the weak ones, ask for `"HARDWARE_WEAK"`,
   * `"OS_INSTALL"`, `"CUSTOM"` and `"UNREPORTED"` rather than reading
   * `fingerprint_below_minimum` off every page: that flag follows each
   * machine's policy, this filter does not.
   */
  fingerprintStrength?: FingerprintStrength[];
  /** Sort column. Defaults to `"created_at"`. */
  sort?: MachineSortField;
  /** Sort direction. Defaults to `"desc"`. */
  order?: SortOrder;
}

/**
 * Attributes {@link TamgaClient.updateMachine} can change.
 *
 * ⚠️ **Omission means "leave unchanged", and there is no way to clear a field
 * back to `null`.** The server's `UPDATE` is
 * `name = COALESCE($3, name), ip = COALESCE($4, ip), …`, so a `null` and an
 * omitted field are indistinguishable and both are no-ops. This type therefore
 * has no nullable members: a caller who wants a field gone has to delete and
 * re-create the machine.
 *
 * `fingerprint` is absent on purpose — it is the machine's identity and the
 * handler does not accept it.
 */
export interface UpdateMachineOptions {
  name?: string;
  ip?: string;
  hostname?: string;
  platform?: string;
  cores?: number;
  /** Megabytes, not bytes — same caveat as {@link CreateMachineOptions.memory}. */
  memory?: number;
  /** Megabytes, not bytes — same caveat as {@link CreateMachineOptions.memory}. */
  disk?: number;
  metadata?: Record<string, unknown>;
}

/** Options for {@link TamgaClient.listReleases} — offset pagination, like {@link ListMachinesOptions}. */
export interface ListReleasesOptions {
  /** 1-based page number. Defaults to `1`. */
  page?: number;
  /** Page size, clamped to `[1, 100]` server-side. Defaults to {@link MAX_PAGE_SIZE}. */
  size?: number;
  /**
   * `filter[product]` — releases of these products. Another product than a
   * confined credential's own is `404`.
   */
  productId?: string | string[];
  /** `filter[channel]` — releases on these channels. */
  channel?: string | string[];
  /** `filter[status]` — `"DRAFT"`, `"PUBLISHED"` or `"YANKED"`. */
  status?: string | string[];
}

/**
 * Options for {@link TamgaClient.getArtifactDownloadUrl}.
 */
export interface ArtifactDownloadOptions {
  /**
   * How long the presigned URL stays usable, in **seconds**.
   *
   * Validated server-side to `[60, 604800]` — one minute to one week
   * (`artifacts/service.rs:15-38`, `PRESIGN_TTL_MIN`/`PRESIGN_TTL_MAX`). Note
   * that the download route **validates** rather than clamps: a value outside
   * the range is refused with `422 PRESIGN_TTL_INVALID` instead of being pulled
   * to the nearest bound. {@link ARTIFACT_TTL_MIN_SECONDS} and
   * {@link ARTIFACT_TTL_MAX_SECONDS} are exported so a caller computing a TTL
   * can clamp it itself.
   *
   * Omitted means the server's own default of **300s**, which is deliberately
   * far shorter than the maximum: the URL is a bearer credential for the bytes,
   * so ask for the shortest lifetime the download can actually finish in.
   */
  ttlSeconds?: number;
}

/**
 * Shortest presigned-URL lifetime the download action accepts, in seconds
 * (`PRESIGN_TTL_MIN`). Anything below is `422 PRESIGN_TTL_INVALID`.
 */
export const ARTIFACT_TTL_MIN_SECONDS = 60;

/**
 * Longest presigned-URL lifetime the download action accepts, in seconds —
 * one week (`PRESIGN_TTL_MAX`). Anything above is `422 PRESIGN_TTL_INVALID`.
 */
export const ARTIFACT_TTL_MAX_SECONDS = 604_800;

/**
 * Options for {@link TamgaClient.downloadArtifact}.
 */
export interface DownloadArtifactOptions extends ArtifactDownloadOptions {
  /** Cancels the download. */
  signal?: AbortSignal;
}

interface SequenceOutcome {
  failure?: InstallationIdentityError | undefined;
  answer?: HeartbeatSequence | undefined;
}

/** A callback's own failure, or one nobody listens for, must neither kill the process nor vanish. */
function reportCallbackError(error: unknown): void {
  const runtime = globalThis as {
    process?: { emitWarning?: (warning: string) => void };
    reportError?: (error: unknown) => void;
  };
  if (runtime.process?.emitWarning) runtime.process.emitWarning(`tamga heartbeat: ${String(error)}`);
  else runtime.reportError?.(error);
}

async function notifySequence({ failure, answer }: SequenceOutcome, options: HeartbeatOptions): Promise<void> {
  if (failure !== undefined && options.onSequenceError === undefined) reportCallbackError(failure);
  else if (failure !== undefined) {
    try {
      await options.onSequenceError?.(failure);
    } catch (error) {
      reportCallbackError(error);
    }
  }
  if (answer?.sequenceStatus !== undefined && answer.sequenceStatus !== "OK") {
    await options.onSequenceStatus?.(answer.sequenceStatus, answer.machine);
  }
}

/**
 * Options of the machine heartbeat schedulers that make them carry the
 * installation's heartbeat sequence. Without `identity` a scheduler behaves as
 * it always has.
 */
export interface HeartbeatOptions {
  identity?: InstallationIdentity;
  /**
   * Called when the server's verdict is anything but `OK` (`ENROLLED` on the
   * first ping, `DUPLICATE`, `REGRESSED`, `UNKNOWN`, `RESET`). What it throws or
   * rejects with is reported as a process warning.
   */
  onSequenceStatus?: (status: SequenceStatus, machine: Machine) => unknown;
  /**
   * Called when the identity could not be read or saved (without it that is a
   * process warning); when it could not be read, a heartbeat without the
   * sequence is sent instead. Other ping failures
   * are ignored, as without an identity. What it throws or rejects with is
   * reported as a process warning.
   */
  onSequenceError?: (error: InstallationIdentityError) => unknown;
}

/**
 * Query for {@link TamgaClient.checkForUpgrade}. The first four fields are
 * **required** by the server; a request missing any of them is rejected with
 * `400 INVALID_QUERY` before the upgrade check runs.
 */
export interface UpgradeCheckOptions {
  /**
   * The product to check, as its **UUID** — not its code or slug. Required;
   * an unknown id answers `404`.
   */
  productId: string;
  /**
   * Target platform. Required, and matched **exactly** against the artifact's
   * stored `platform` text (`a.platform = $3`) — there is no normalization, so
   * whatever the artifacts were uploaded with is what has to be sent here.
   * With `filetype: "oci"` it is `os[/arch[/variant]]`, such as `"linux/amd64"`;
   * a part left out matches any.
   */
  platform: string;
  /**
   * Artifact file type key (`"bin"`, `"tar.gz"`, …), matched exactly the same
   * way; `"oci"` offers releases that bind a container image. Required.
   */
  filetype: string;
  /**
   * The version currently installed — what "newer" is measured against.
   * Required, and it must parse as **semver** (no `v` prefix): anything else is
   * refused with `422 INVALID_VERSION` before any lookup runs.
   */
  version: string;
  /**
   * Release channel to consider, e.g. `"stable"`.
   *
   * **Required here even though the server allows it to be omitted**, and
   * deliberately so: omitting it drops the channel predicate entirely
   * (`$5::text IS NULL OR r.channel = $5`), which means the check considers
   * *every* channel — alpha, beta, dev included — and can hand a production
   * auto-updater a pre-release build. There is no "current channel" default
   * server-side to fall back on. Callers that really do want to span channels
   * should ask for each one explicitly, so the choice is visible in the code
   * making it.
   */
  channel: string;
  /**
   * Semver requirement the candidate release must satisfy, e.g. `"^1.2"`.
   *
   * ⚠️ **Omitting this is not "no constraint".** The server substitutes a
   * pessimistic `~{major}.{minor}.{patch}` built from `version`, which admits
   * **patch upgrades only**. An updater on `1.2.0` that leaves this unset will
   * never be offered `1.3.0` — it will be told there is nothing available, and
   * be indistinguishable from a genuinely current client. Pass `"^1.2.0"` for
   * minor upgrades, `">=1.0.0"` for anything from there on.
   *
   * Must parse as a semver requirement, or the call fails with
   * `422 INVALID_CONSTRAINT`.
   */
  constraint?: string;
  /** Package key. With `filetype: "oci"`, offers only releases carrying an image of that package. */
  package?: string;
}

/**
 * Drops the scope fields the server rejects outright.
 *
 * `version`/`checksum` make the server answer `422 SCOPE_NOT_SUPPORTED`
 * before any validation runs, so forwarding them would convert a caller's
 * working validate into a total failure. Dropping them degrades to a
 * validate that simply doesn't apply those two constraints — which is what
 * the caller already believed was happening.
 */
function enforceableScope(scope: LicenseScope): LicenseScope {
  const { version: _version, checksum: _checksum, ...enforceable } = scope;
  return enforceable;
}

/**
 * Create-time `422` limit codes, mapped to the equivalent validate-time
 * {@link ValidationCode}.
 *
 * The server runs the same limit through two vocabularies: `POST /machines`
 * refuses with `MACHINE_LIMIT_EXCEEDED`, while `POST .../actions/validate`
 * reports the identical condition as `TOO_MANY_MACHINES`. Which one a caller
 * sees depends only on the policy's `overage_strategy`, so
 * {@link TamgaClient.activateMachine} normalizes onto the validate-time
 * vocabulary and callers only have to branch once.
 */
const CREATE_LIMIT_CODE_TO_VALIDATION_CODE: Readonly<Record<string, ValidationCode>> = {
  MACHINE_LIMIT_EXCEEDED: "TOO_MANY_MACHINES",
  CORE_LIMIT_EXCEEDED: "TOO_MANY_CORES",
  MEMORY_LIMIT_EXCEEDED: "TOO_MUCH_MEMORY",
  DISK_LIMIT_EXCEEDED: "TOO_MUCH_DISK",
};

/**
 * Guards {@link TamgaClient.adoptConflictingMachine}'s fast path:
 * `existingMachineId` comes from `error.meta.machineId` — server-supplied,
 * but not otherwise validated before it lands in `getMachine`'s
 * `path: /machines/${machineId}`. An allowlist of the characters a real
 * machine id can hold (alphanumeric, `-`, `_`, capped at a generous length)
 * is safer than denylisting `/`/`..`: it also rejects `?`/`#`/whitespace/
 * control characters that could reshape the request in other ways, while
 * still accepting both a UUID and any other simple id scheme.
 */
const SAFE_MACHINE_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;

/**
 * Returns the validate-time {@link ValidationCode} equivalent to `error`'s
 * create-time limit code, or `undefined` if `error` is anything else.
 */
function createLimitValidationCode(error: unknown): ValidationCode | undefined {
  if (!(error instanceof TamgaApiErrorException)) return undefined;
  return CREATE_LIMIT_CODE_TO_VALIDATION_CODE[error.code];
}


/**
 * `{scheme}://{host}` — the configured origin, with no path.
 *
 * Split out of {@link buildBaseUrl} because one route this SDK calls is not
 * account-scoped: `GET /v1/health` sits outside `/v1/accounts/{account_id}`
 * and cannot be reached by a builder that appends the account segment
 * unconditionally.
 */
function buildOrigin(host: string): string {
  // Not `host.replace(/\/+$/, "")`: that pattern is quadratic on a long run of
  // slashes that does not end the string (CodeQL js/polynomial-redos).
  let end = host.length;
  while (end > 0 && host.charCodeAt(end - 1) === 0x2f) end--;
  const trimmed = host.slice(0, end);
  if (trimmed.startsWith("http://")) {
    return `http://${trimmed.slice("http://".length)}`;
  }
  const withoutScheme = trimmed.startsWith("https://") ? trimmed.slice("https://".length) : trimmed;
  return `https://${withoutScheme}`;
}

/** `https://<host>/v1/accounts/{account_id}` — see {@link TamgaClientConfig.baseUrl}. */
function buildBaseUrl(host: string, accountId: string): string {
  return `${buildOrigin(host)}/v1/accounts/${accountId}`;
}

/** Joins a filter value (or list of them) into the server's comma-separated form. */
function csvFilter(value: string | string[] | undefined): string | undefined {
  if (value === undefined) return undefined;
  const values = Array.isArray(value) ? value : [value];
  return values.length === 0 ? undefined : values.join(",");
}

/**
 * The shortest interval either heartbeat scheduler will actually run at, in
 * milliseconds — see {@link clampHeartbeatIntervalMs}.
 */
const MIN_HEARTBEAT_INTERVAL_MS = 1000;

/**
 * The longest one: `setInterval`'s delay is a signed 32-bit value, and an
 * interval above it is *not* rounded down — Node clamps it to 1 ms (with a
 * `TimeoutOverflowWarning`) and browsers wrap it, so an over-large interval
 * busy-loops exactly like a zero one.
 */
const MAX_HEARTBEAT_INTERVAL_MS = 2_147_483_647;

/**
 * Confines a caller-supplied ping interval to a range that cannot turn a
 * heartbeat timer into a busy loop.
 *
 * `setInterval` does not honour a degenerate delay, it *shortens* it: `0`,
 * a negative number, `NaN`, `Infinity` and anything above
 * {@link MAX_HEARTBEAT_INTERVAL_MS} all become a 1 ms tick. So an unguarded
 * `intervalMs` of `0` does not mean "ping as fast as asked" — it means
 * roughly a thousand `ping-heartbeat` requests a second, from every machine
 * running that code, indefinitely, each one individually valid and correctly
 * authenticated. Nothing about it looks like a failure from either end.
 *
 * Non-finite values fall back to the floor rather than the ceiling: there is
 * no "never ping" semantics here, and the floor is the safe reading.
 *
 * A sub-second heartbeat is never a real request — the server's window is an
 * integer-seconds column — so the floor cannot cost a legitimate caller
 * anything.
 */
function clampHeartbeatIntervalMs(intervalMs: number): number {
  if (!Number.isFinite(intervalMs)) return MIN_HEARTBEAT_INTERVAL_MS;
  return Math.min(
    MAX_HEARTBEAT_INTERVAL_MS,
    Math.max(MIN_HEARTBEAT_INTERVAL_MS, Math.floor(intervalMs)),
  );
}

/** The secret-bearing field of each auth transport. */
const AUTH_SECRET_FIELDS: Record<AuthCredentials["kind"], readonly string[]> = {
  bearer: ["token"],
  basic: ["password", "token", "key"],
  license: ["key"],
  cookie: ["sessionId"],
  query: ["token"],
};

/**
 * A copy of `auth` whose secrets are non-enumerable and render as `***`. The
 * caller's own object is left alone — it prints whatever its owner made it
 * print — but nothing the client holds or hands back does.
 */
function protectAuth(auth: AuthCredentials): AuthCredentials {
  return protectedCopy(auth, AUTH_SECRET_FIELDS[auth.kind]);
}

/** Hides `attributes.key` from enumeration, `JSON.stringify` and `util.inspect`. */
function protectLicense(license: License): License {
  if (typeof license === "object" && license !== null && typeof license.attributes === "object") {
    protectSecrets(license.attributes, ["key"]);
  }
  return license;
}

/**
 * The client-side scope assertion — defence in depth that holds against an
 * older server which silently drops `scope`, and against a signed-but-wrong
 * answer for another product: when `scope.product` / `scope.policy` is set and
 * the license reports a different `product_id` / `policy_id` (or none), the verdict
 * becomes `valid: false` with `PRODUCT_SCOPE_MISMATCH` / `POLICY_SCOPE_MISMATCH`
 * whatever the server said. **Fail-closed:** a reply that reports no such id at
 * all is a mismatch too — an absent id cannot be shown to match. Applies to 2xx
 * replies; a non-2xx reply has already thrown its typed error.
 */
function assertScope(result: ValidationResult, scope: LicenseScope | undefined): ValidationResult {
  if (scope === undefined) return result;
  const attributes = result.license?.attributes;
  const mismatch = (
    code: ValidationCode,
    what: string,
    expected: string,
    actual: string | undefined,
  ): ValidationResult => ({
    ...result,
    meta: {
      ...result.meta,
      valid: false,
      code,
      detail:
        actual === undefined
          ? `the reply names no ${what}, so it cannot be shown to match the requested ${what} ${expected}`
          : `license ${what} ${actual} does not match the requested ${what} ${expected}`,
    },
  });
  if (scope.product !== undefined && attributes?.product_id !== scope.product) {
    return mismatch("PRODUCT_SCOPE_MISMATCH", "product", scope.product, attributes?.product_id);
  }
  if (scope.policy !== undefined && attributes?.policy_id !== scope.policy) {
    return mismatch("POLICY_SCOPE_MISMATCH", "policy", scope.policy, attributes?.policy_id);
  }
  return result;
}

/** The Tamga API client — every endpoint method lives here (plan §2). */
export class TamgaClient {
  /**
   * The configuration this client was built from, with the credentials
   * protected: they stay readable as properties but are non-enumerable and
   * render as `***` under `JSON.stringify` and `util.inspect`.
   */
  readonly config: TamgaClientConfig;
  private readonly transport: TransportConfig;
  /**
   * Same credentials and headers, rooted at the bare origin instead of
   * `/v1/accounts/{account_id}` — used only by {@link health}.
   */
  private readonly originTransport: TransportConfig;
  /**
   * Stop functions for every timer this client started, so {@link dispose} can
   * clear them without the caller having tracked each one.
   */
  private readonly timers = new Set<() => void>();

  constructor(config: TamgaClientConfig) {
    if (!config.accountId) {
      throw new Error("TamgaClientConfig.accountId is required");
    }
    if (!config.baseUrl) {
      throw new Error("TamgaClientConfig.baseUrl is required");
    }
    if (config.environment !== undefined && config.environment.trim() === "") {
      throw new Error("TamgaClientConfig.environment must be a non-empty environment id or code");
    }
    const auth = config.auth !== undefined ? protectAuth(config.auth) : undefined;
    this.config = protectSecrets(
      { ...config, ...(auth !== undefined ? { auth } : {}) },
      ["otp"],
    );
    const shared = {
      ...(config.apiVersion !== undefined ? { apiVersion: config.apiVersion } : {}),
      ...(auth !== undefined ? { auth } : {}),
      ...(config.otp !== undefined ? { otp: config.otp } : {}),
      ...(config.timeoutMs !== undefined ? { timeoutMs: config.timeoutMs } : {}),
    };
    this.transport = {
      baseUrl: buildBaseUrl(config.baseUrl, config.accountId),
      ...shared,
      ...(config.responseSigning !== undefined ? { responseSigning: config.responseSigning } : {}),
      ...(config.environment !== undefined ? { environment: config.environment } : {}),
    };
    this.originTransport = { baseUrl: buildOrigin(config.baseUrl), ...shared };
    // Nothing that walks this object's keys (`console.log`, `JSON.stringify`,
    // spread) may reach the transports: they hold the credential.
    for (const field of ["transport", "originTransport", "timers", "config"] as const) {
      Object.defineProperty(this, field, { enumerable: false });
    }
  }

  /** Never includes a credential. */
  toJSON(): Record<string, unknown> {
    return {
      accountId: this.config.accountId,
      baseUrl: this.config.baseUrl,
      ...(this.config.productId !== undefined ? { productId: this.config.productId } : {}),
      ...(this.config.auth !== undefined ? { auth: { kind: this.config.auth.kind, secret: REDACTED } } : {}),
    };
  }

  /** `util.inspect` / `console.log` in Node, and `Deno.inspect`. */
  [Symbol.for("nodejs.util.inspect.custom")](): Record<string, unknown> {
    return { client: "TamgaClient", ...this.toJSON() };
  }

  [Symbol.for("Deno.customInspect")](): Record<string, unknown> {
    return { client: "TamgaClient", ...this.toJSON() };
  }

  /**
   * Registers a timer's stop function so {@link dispose} can reach it, and
   * returns a wrapper that both stops the timer and deregisters it.
   */
  private trackTimer(stop: () => void): () => void {
    this.timers.add(stop);
    return () => {
      this.timers.delete(stop);
      stop();
    };
  }

  /**
   * Stops every heartbeat timer this client started —
   * {@link startHeartbeat}, {@link startProcessHeartbeat} and
   * {@link startHeartbeatFromPolicy} — and forgets them. Idempotent, and safe
   * to call alongside the individual stop functions those methods return.
   *
   * A `setInterval` keeps a Node process alive, so a client whose timers are
   * never cleared holds the process open after the work is done. This is the
   * one call a teardown path needs.
   *
   * ⚠️ **It stops timers; it does not release server-side rows.** In
   * particular a process registered with {@link createProcess} outlives this
   * call: nothing on the server reaps a stale process row — the reaper exists
   * (`find_and_claim_dead_processes`) but the scheduler never dispatches it, so
   * the row and the `max_processes` seat it holds persist indefinitely. A clean
   * shutdown is {@link deleteProcess} for each process, then `dispose()`.
   */
  dispose(): void {
    const stops = [...this.timers];
    this.timers.clear();
    for (const stop of stops) stop();
  }

  // ---------------------------------------------------------------------
  // License validation
  // ---------------------------------------------------------------------

  /**
   * `POST /licenses/actions/validate-key`.
   *
   * `opts.scope` is sent as the top-level `scope` member
   * (`{"key": "...", "scope": {...}}`), merged under the client's `productId`
   * pin. An older server silently drops it; the client-side assertion
   * (see {@link TamgaClientConfig.productId}) covers that, so a pinned client
   * is product-safe either way. `version`/`checksum` are stripped, as in
   * {@link validateById}.
   */
  async validateByKey(
    key: string,
    opts: { scope?: LicenseScope } = {},
  ): Promise<ValidationResult> {
    const scope = this.effectiveScope(opts.scope);
    const { data, meta } = await sendJsonApiWithMeta<License, LicenseValidationResult>(
      this.transport,
      {
        method: "POST",
        path: "/licenses/actions/validate-key",
        body: { key, ...(scope !== undefined ? { scope } : {}) },
        signResponse: true,
      },
    );
    return assertScope({ license: protectLicense(data), meta }, scope);
  }

  /**
   * `POST /licenses/{license_id}/actions/validate` — scoped.
   *
   * Six scope fields are enforced server-side:
   * `product`/`policy`/`user`/`environment`, plus `entitlements` (matched on
   * entitlement **codes**, case-insensitively, across both direct and
   * policy-inherited rows) and `fingerprint` (matched against any machine on
   * the license). See {@link LicenseScope}. The client's `productId` pin is
   * merged in; an explicit `scope.product` wins.
   *
   * ⚠️ `scope.version` and `scope.checksum` are **stripped before sending**.
   * The server answers `422 SCOPE_NOT_SUPPORTED` to a scope carrying either
   * and never runs the validation at all, so passing them through would turn
   * a working validate into a hard failure. They are deprecated; stop
   * setting them.
   *
   * `skipTouch: true` suppresses the `last_validated_at` side effect.
   */
  async validateById(
    licenseId: string,
    opts: { scope?: LicenseScope; skipTouch?: boolean } = {},
  ): Promise<ValidationResult> {
    const scope = this.effectiveScope(opts.scope);
    // `scope` first, then `skip_touch`: the order of the shared A5 vector body.
    const meta: { scope?: LicenseScope; skip_touch: boolean } = {
      ...(scope !== undefined ? { scope } : {}),
      skip_touch: opts.skipTouch ?? false,
    };
    const { data, meta: validationMeta } = await sendJsonApiWithMeta<License, LicenseValidationResult>(
      this.transport,
      {
        method: "POST",
        path: `/licenses/${licenseId}/actions/validate`,
        body: { meta },
        signResponse: true,
      },
    );
    return assertScope({ license: protectLicense(data), meta: validationMeta }, scope);
  }

  /**
   * `GET /licenses/{license_id}/actions/validate` — quick-validate. Flat
   * `{ ts, valid, detail, code }` body, no `data` envelope — cheaper than
   * {@link validateById} when the caller only needs the outcome.
   *
   * ⚠️ **Not product-bound.** The route takes no scope and the reply carries no
   * license, so neither the `productId` pin nor the client-side scope assertion
   * can apply, and **it cannot tell you which product the license belongs
   * to.** A client with a `productId` pin, or any caller with an explicit
   * scope, must use {@link validateById} (the scoped `POST`), never this. The
   * SDK does not refuse the call; the guarantee simply is not there. A signed
   * reply is verified against its top-level `ts`.
   *
   * ⚠️ **This call does not always record the validation.** The server skips
   * the `last_validated_at` write whenever the request carries an `Origin`
   * header, and the response is byte-identical either way — there is no
   * signal to branch on.
   *
   * That matters most in a browser, this SDK's first-class runtime: the
   * browser attaches `Origin` to a cross-origin `fetch` itself and script
   * cannot suppress it, so quick-validate from a browser **never** records a
   * validation. A license whose `machines_count` is 0 and whose
   * `last_validated_at` is still null reads as `INACTIVE`, and the server's
   * check-in-overdue worker keeps firing `license.check-in-overdue` webhooks
   * off the same column. Check-in does not help — it writes
   * `last_check_in_at`, a different column.
   *
   * Outside a browser, a `{ kind: "cookie" }` auth transport sends `Origin`
   * too, and any proxy is free to add one.
   *
   * If the validation has to be recorded, call {@link validateById} — the
   * `POST` route has no `Origin` branch and writes unconditionally unless
   * `skipTouch: true` is passed.
   */
  async quickValidate(licenseId: string): Promise<LicenseValidationResult> {
    const { data } = await sendFlat<LicenseValidationResult>(this.transport, {
      method: "GET",
      path: `/licenses/${licenseId}/actions/validate`,
      signResponse: true,
    });
    return data;
  }

  /**
   * Check-out files default to **encrypted** under license-key auth (a bearer
   * `License <key>` credential or the `license-key` Basic form): the server
   * refuses a plain file to such a caller with `422 ENCRYPTION_REQUIRED`, and
   * a plain file is readable and copyable by anyone who holds it. Any other
   * credential keeps the old plain default; pass `encrypt` explicitly to
   * override either way.
   */
  private defaultEncrypt(): boolean {
    const auth = this.config.auth;
    return auth?.kind === "license" || (auth?.kind === "basic" && auth.form === "license-key");
  }

  /** The scope to send: the caller's, over the client's product pin; `undefined` when empty. */
  private effectiveScope(scope: LicenseScope | undefined): LicenseScope | undefined {
    if (scope === undefined && this.config.productId === undefined) return undefined;
    return {
      ...(this.config.productId !== undefined ? { product: this.config.productId } : {}),
      ...(scope !== undefined ? enforceableScope(scope) : {}),
    };
  }

  // ---------------------------------------------------------------------
  // License check-in
  // ---------------------------------------------------------------------

  /**
   * `POST /licenses/{license_id}/actions/check-in` — no body. Throws
   * {@link import("./errors.js").CheckInNotRequiredError} if the license's
   * policy has `require_check_in: false` — check that flag before
   * scheduling periodic check-ins, rather than reacting to this error with
   * retry logic.
   */
  async checkIn(licenseId: string): Promise<License> {
    const { data } = await sendJsonApi<License>(this.transport, {
      method: "POST",
      path: `/licenses/${licenseId}/actions/check-in`,
    });
    return protectLicense(data);
  }

  // ---------------------------------------------------------------------
  // License and policy reads
  // ---------------------------------------------------------------------

  /**
   * `GET /licenses/{license_id}` — the license resource, unvalidated.
   *
   * Cheaper than {@link validateById} when the caller wants the current
   * attributes (`expiry`, `status`, `machines_count`, `max_machines`, …) rather
   * than a verdict, and it writes nothing: no `last_validated_at` touch, no
   * use increment. It is **not** a substitute for validation — `status` is the
   * license's own state, not the scoped, policy-aware outcome
   * {@link import("./models/validation.js").ValidationCode} carries.
   *
   * ⚠️ **Under license-key auth this route is not confined to your own
   * license.** `validate`, `validate-key` and `check-out` all call the server's
   * `require_license_scope` guard, which rejects a license-key credential
   * naming a different license; this route and
   * {@link getLicensePolicy} do not. A license-key credential with
   * `license.read` — the default for that role — can therefore read **any**
   * license in the account, and `attributes.key` is returned in plaintext.
   * Reported upstream; the SDK cannot fix it. Do not treat a license key as a
   * credential that confines its holder to one license.
   */
  async getLicense(licenseId: string): Promise<License> {
    const { data } = await sendJsonApi<License>(this.transport, {
      method: "GET",
      path: `/licenses/${licenseId}`,
    });
    return protectLicense(data);
  }

  /**
   * `GET /licenses/{license_id}/policy` — the policy governing this license.
   *
   * **This is the policy read an embedded client can actually make.** It is
   * gated on `license.read`, which the license-key role holds by default,
   * whereas {@link getPolicy} is gated on `policy.read`, which it does not. If
   * the client is authenticating with `{ kind: "license", key }`, use this one.
   *
   * It answers the questions a licensing client has to ask about itself:
   * `heartbeat_duration` (the real machine heartbeat window — see
   * {@link resolveHeartbeatWindowMs}), `require_heartbeat` (whether missing it
   * can ever cull the machine), `require_check_in` and `check_in_interval`
   * (whether {@link checkIn} is even expected — the flag answers that; the
   * cadence is configuration the server currently fails to honour, see
   * {@link import("./models/policy.js").CheckInInterval}), `overage_strategy`
   * (which of the two limit vocabularies {@link activateMachine} will hit),
   * and `scheme` (always `ML_DSA_87_SIGN`, or `null` for the same).
   *
   * ⚠️ Shares {@link getLicense}'s missing `require_license_scope` check — a
   * license key can read any license's policy in the account.
   */
  async getLicensePolicy(licenseId: string): Promise<Policy> {
    const { data } = await sendJsonApi<Policy>(this.transport, {
      method: "GET",
      path: `/licenses/${licenseId}/policy`,
    });
    return data;
  }

  /**
   * `GET /policies/{policy_id}` — a policy by its own id.
   *
   * ⚠️ **Not reachable with a license key.** This route requires the
   * `policy.read` permission, and the license-key role's default permission set
   * does not include it — the call answers `403`
   * ({@link import("./errors.js").ForbiddenError}) regardless of the policy's
   * `authentication_strategy`. An embedded client wanting policy fields should
   * call {@link getLicensePolicy}, which needs only `license.read`; this method
   * is for backends holding an account-level token.
   *
   * ⚠️ `max_memory` and `max_disk` are **absent** from the response even though
   * both are enforced during validation, so
   * {@link import("./models/policy.js").PolicyAttributes} does not declare
   * them — the two limits are observable only from a failed validation or a
   * refused machine create, never from a policy read.
   */
  async getPolicy(policyId: string): Promise<Policy> {
    const { data } = await sendJsonApi<Policy>(this.transport, {
      method: "GET",
      path: `/policies/${policyId}`,
    });
    return data;
  }

  // ---------------------------------------------------------------------
  // Signing keys
  // ---------------------------------------------------------------------

  /**
   * `GET /signing-keys` — the account's **whole** ML-DSA-87 signing-key history,
   * retired keys included.
   *
   * Retired keys being present is the point of the route, not an oversight: a
   * `.lic` or `.mach` file signed before the account's last key rotation needs
   * the key its `kid` claim names, and without it an authentic file fails
   * verification with the same error a forgery produces. Use
   * {@link getSigningKeySet} to get the result as a ready-to-verify
   * {@link SigningKeySet}.
   *
   * ⚠️ **The resource `id` *is* the `kid`** — not a UUID like every other
   * resource this SDK returns. The server sets it from the same value it
   * stamps into an offline file's claim, so matching a file to its key needs no
   * local hashing. See {@link import("./models/signingKey.js").SigningKey}.
   *
   * ⚠️ **Trust anchor: use this in a backend the vendor controls, never to
   * trust the keys an installed application verifies against.** A key set
   * fetched at runtime is only as trustworthy as the host, the TLS path and the
   * configuration that served it. An application installed on a customer's
   * machine or site must verify only against keys compiled into its build
   * ({@link SigningKeySet.fromPublicKeys}) and must never merge fetched keys
   * into that set: a rogue host, a TLS-intercepting proxy or an edited config
   * would inject its own key and sign any license. Rotation is handled by
   * shipping the new public key in a release *before* rotating, and keeping
   * retired keys in the set.
   *
   * ⚠️ **A raw license key cannot call this route.** It is gated on
   * `account.read`, and the license-key role holds a fixed permission set that
   * does not include it, so an embedded license-key client gets
   * {@link import("./errors.js").ForbiddenError} here no matter how the account
   * is configured — the same shape as {@link getPolicy}, and unlike that one
   * there is no equivalent route reachable through a permission the role does
   * hold. Two ways round it: fetch the key set with a back-office token and
   * ship the public keys with the application
   * ({@link SigningKeySet.fromPublicKeys} takes them directly — the only
   * correct source for an installed application), or have the vendor's own
   * backend proxy this call.
   */
  async listSigningKeys(): Promise<SigningKey[]> {
    const { data } = await sendJsonApi<SigningKey[]>(this.transport, {
      method: "GET",
      path: "/signing-keys",
    });
    return data;
  }

  /**
   * {@link listSigningKeys}, returned as a ready-to-verify
   * {@link SigningKeySet} for
   * {@link import("./checkout/licenseFile.js").verifyLicenseFileWithKeySet} and
   * {@link import("./checkout/machineFile.js").verifyMachineFileWithKeySet}.
   *
   * One call, and the result is worth holding for the life of the process: a
   * rotation *adds* a key rather than invalidating the ones already there, so a
   * cached set only ever goes stale for files signed *after* it was fetched. A
   * vendor backend fetches again when a file fails its signature check against
   * the cached set; an installed application does not (see the trust-anchor
   * note below).
   *
   * Unusable rows (a future non-ML-DSA-87 algorithm, a key that does not decode)
   * are skipped rather than failing the whole set — compare
   * {@link SigningKeySet.size} against `(await listSigningKeys()).length` if you
   * need to know that something was dropped, and check
   * {@link SigningKeySet.mismatches} for keys whose served id disagrees with the
   * `kid` computed from the key itself (those are left out). Keys published as
   * retired are kept but marked, so signed validation responses skip them.
   *
   * Carries the same license-key restriction as {@link listSigningKeys}.
   *
   * ⚠️ **Trust anchor: vendor backends only.** An application installed on a
   * customer's machine or site must verify only against keys compiled into its
   * build and must never merge a set fetched here into it — see
   * {@link listSigningKeys}. Refetching after a signature failure is advice for
   * a vendor backend; an installed application ships the new key in a release
   * before the account rotates.
   */
  async getSigningKeySet(): Promise<SigningKeySet> {
    return SigningKeySet.fromResources(await this.listSigningKeys());
  }

  // ---------------------------------------------------------------------
  // License checkout
  // ---------------------------------------------------------------------

  /**
   * `GET /licenses/{license_id}/actions/check-out` — raw
   * `application/octet-stream` `.lic` file body. Pass the returned PEM
   * string to `verifyAndDecryptLicenseFile`. Non-idempotent — a fresh
   * UUIDv7 backs each call.
   */
  async checkOutLicense(
    licenseId: string,
    opts: { encrypt?: boolean; ttl?: number } = {},
  ): Promise<string> {
    const { data } = await sendRaw(this.transport, {
      method: "GET",
      path: `/licenses/${licenseId}/actions/check-out`,
      query: { encrypt: opts.encrypt ?? this.defaultEncrypt(), ttl: opts.ttl },
    });
    return data;
  }

  /**
   * `POST /licenses/{license_id}/actions/check-out` — JSON:API variant,
   * returning a full {@link LicenseFileResource} instead of raw PEM bytes.
   * Throws a `LICENSE_NOT_ENCRYPTED` API error if `encrypt: true` is
   * requested for a license with no `key` set.
   */
  async checkOutLicenseJson(
    licenseId: string,
    opts: { encrypt?: boolean; ttl?: number } = {},
  ): Promise<LicenseFileResource> {
    const { data } = await sendJsonApi<LicenseFileResource>(this.transport, {
      method: "POST",
      path: `/licenses/${licenseId}/actions/check-out`,
      body: { meta: { encrypt: opts.encrypt ?? this.defaultEncrypt(), ttl: opts.ttl ?? null } },
    });
    return data;
  }

  // ---------------------------------------------------------------------
  // Machine checkout
  // ---------------------------------------------------------------------

  /**
   * `GET /machines/{machine_id}/actions/check-out` — raw
   * `application/octet-stream` `.mach` file body. If `ttl` is set, it's
   * pre-checked client-side via `checkTtl` before the round trip.
   */
  async checkOutMachine(
    machineId: string,
    opts: { encrypt?: boolean; ttl?: number } = {},
  ): Promise<string> {
    if (opts.ttl !== undefined) checkTtl(opts.ttl);
    const { data } = await sendRaw(this.transport, {
      method: "GET",
      path: `/machines/${machineId}/actions/check-out`,
      query: { encrypt: opts.encrypt ?? this.defaultEncrypt(), ttl: opts.ttl },
    });
    return data;
  }

  /**
   * `POST /machines/{machine_id}/actions/check-out` — JSON:API variant,
   * returning a full {@link MachineFileResource}. Throws `LICENSE_KEY_MISSING`
   * if `encrypt: true` is requested for a machine whose license has no
   * `key` set, or `SCHEME_NOT_SUPPORTED` if the license's scheme is anything
   * but `ML_DSA_87_SIGN`.
   */
  async checkOutMachineJson(
    machineId: string,
    opts: { encrypt?: boolean; ttl?: number } = {},
  ): Promise<MachineFileResource> {
    if (opts.ttl !== undefined) checkTtl(opts.ttl);
    const { data } = await sendJsonApi<MachineFileResource>(this.transport, {
      method: "POST",
      path: `/machines/${machineId}/actions/check-out`,
      body: { meta: { encrypt: opts.encrypt ?? this.defaultEncrypt(), ttl: opts.ttl ?? null } },
    });
    return data;
  }

  // ---------------------------------------------------------------------
  // Machine management
  // ---------------------------------------------------------------------

  /**
   * `POST /machines` — registers a machine against `licenseId`. Unique per
   * `(account_id, license_id, fingerprint)` — a duplicate fingerprint on
   * the same license throws {@link import("./errors.js").FingerprintTakenError}.
   *
   * ⚠️ **Creation does run the machine/core/memory/disk limit checks** —
   * they are not all deferred to validate. Whether they fire here depends on
   * the policy's `overage_strategy`, because the create-time check is routed
   * through it:
   *
   * - Under `NO_OVERAGE`, an over-limit create is refused with `422`
   *   `MACHINE_LIMIT_EXCEEDED` / `CORE_LIMIT_EXCEEDED` /
   *   `MEMORY_LIMIT_EXCEEDED` / `DISK_LIMIT_EXCEEDED`.
   * - Under `ALLOW_ACCESS` / `ALLOW_1_25X_OVERAGE` / … the create succeeds
   *   and the same condition surfaces later as a `TOO_MANY_*` / `TOO_MUCH_*`
   *   {@link ValidationCode}.
   *
   * The two paths use different vocabularies for the same limit;
   * {@link activateMachine} normalizes them onto the validate-time one.
   *
   * Note also that the fingerprint-uniqueness pre-check runs **before** the
   * limit checks, so re-registering an existing fingerprint reports
   * `FINGERPRINT_TAKEN` rather than a limit error.
   */
  async createMachine(
    licenseId: string,
    fingerprint: string,
    opts: CreateMachineOptions = {},
  ): Promise<Machine> {
    const { data } = await sendJsonApi<Machine>(this.transport, {
      method: "POST",
      path: "/machines",
      body: {
        data: {
          type: "machines",
          attributes: {
            fingerprint,
            name: opts.name ?? null,
            ip: opts.ip ?? null,
            hostname: opts.hostname ?? null,
            platform: opts.platform ?? null,
            cores: opts.cores ?? null,
            memory: opts.memory ?? null,
            disk: opts.disk ?? null,
            metadata: opts.metadata ?? {},
          },
          relationships: {
            license: { data: { type: "licenses", id: licenseId } },
          },
        },
      },
    });
    return data;
  }

  /**
   * `createMachine` + {@link validateById} composed into the recommended
   * "activate machine" flow.
   *
   * A license limit can stop an activation at either of two points, and
   * which one depends on the policy's `overage_strategy` (see
   * {@link createMachine}). Both are handled here and both come back as a
   * single `ValidationResult` shape, so callers branch on `meta.code` once:
   *
   * - **Refused at create time** (`NO_OVERAGE`). The `422`'s code is
   *   normalized onto the validate-time vocabulary —
   *   `MACHINE_LIMIT_EXCEEDED` → `TOO_MANY_MACHINES`, `CORE_LIMIT_EXCEEDED`
   *   → `TOO_MANY_CORES`, `MEMORY_LIMIT_EXCEEDED` → `TOO_MUCH_MEMORY`,
   *   `DISK_LIMIT_EXCEEDED` → `TOO_MUCH_DISK` — and returned with
   *   `valid: false` and the server's own `detail`. No machine was created,
   *   so nothing is rolled back.
   *   The license resource still comes from a real validate call, so
   *   `license.attributes` is current.
   * - **Reported at validate time** (any overage-permitting strategy, or any
   *   other non-`VALID` verdict: `SUSPENDED`, `EXPIRED`, a scope mismatch such
   *   as `PRODUCT_SCOPE_MISMATCH`, …) — **except `HEARTBEAT_NOT_STARTED`**,
   *   which never rolls back: a machine created a moment ago cannot have pinged
   *   yet, so the machine is kept and the call returns it (with the verdict on
   *   `meta`) for the app to start its heartbeat. The machine exists and counts against
   *   the license, so the just-created machine is **deleted before returning**
   *   and the invalid verdict is returned without a `machine`. If that delete
   *   fails the call throws {@link import("./errors.js").ActivationRollbackError},
   *   carrying the verdict and the delete failure, so a leaked seat is never
   *   silent. The old `autoDeleteOnOverage` opt-in no longer exists: it only
   *   covered the over-limit codes and swallowed delete failures. A network
   *   error during the validate propagates and leaves the machine in place,
   *   since no verdict was learned.
   *
   * The fourth argument is either a {@link LicenseScope} (the legacy
   * positional form, still accepted) or an {@link ActivateMachineOptions}
   * object. The client's `productId` pin is merged into the scope either way,
   * and the client-side scope assertion applies, so activating a license of
   * another product rolls the machine back.
   *
   * Every other create-time failure — `LICENSE_NOT_ALLOWED`, a network error —
   * is thrown, unchanged.
   *
   * ## The fingerprint and `metadata.fingerprint`
   *
   * An {@link InstallationFingerprint} (from
   * {@link InstallationIdentity.fingerprint}) is also accepted and stamps
   * `{ scheme: "tamga-install-v1", source: "installation-id" }`.
   *
   * `fingerprint` is either a string (a fingerprint the caller chose, for
   * example from `computeFingerprint`) or the result of
   * {@link TamgaClient.detectFingerprint}. Either way the SDK writes
   * `metadata.fingerprint` on the machine: `{ scheme: "custom" }` for a string,
   * `{ scheme: "tamga-hw-v1", source, strength }` for a detected one. The key is
   * reserved, and a caller whose own `opts.metadata` already holds it is refused
   * with a {@link import("./hardware/errors.js").FingerprintUsageError} before
   * any request is made. Every other metadata key passes through unchanged.
   *
   * ## Re-activating an already-activated fingerprint
   *
   * `FINGERPRINT_TAKEN` is the exception, and only when `reuseExistingMachine`
   * is `true`. The server treats re-registering a known fingerprint as a `409`
   * conflict on purpose — its own comment calls it "already activated, carry
   * on" — but a `409` alone gives a client no way to *carry on*, because the
   * response does not name the machine that already holds the fingerprint. So
   * an application restarting on a machine it activated last week had no path
   * back to its own machine id short of storing it locally and hoping the file
   * survived.
   *
   * With `reuseExistingMachine: true` the conflict is resolved instead of
   * thrown: the existing machine is adopted — from the `meta.machineId` a
   * post-patch server puts on the `409` (one `GET`, and only when the machine
   * is on this license), otherwise through {@link findMachineByFingerprint} —
   * validation proceeds as normal, and the machine comes back on
   * {@link import("./models/validation.js").ValidationResult.machine}. The call
   * becomes idempotent — running it twice yields the same machine and the same
   * verdict, and burns no second seat.
   *
   * ⚠️ It stays off by default because it costs an extra request on the
   * conflict path and, more importantly, because "reuse" is a decision about
   * seat accounting that belongs to the caller.
   *
   * ⚠️ Without `meta`, the lookup is confined to `licenseId`, and a miss
   * re-throws the original `FingerprintTakenError` rather than widening. The
   * conflict's scope is the policy's `machine_uniqueness_strategy`, which
   * defaults to per-license but can be `UNIQUE_PER_POLICY` or
   * `UNIQUE_PER_ACCOUNT` — under those, the machine holding the fingerprint
   * may sit on a **different** license, and this license really has not been
   * activated. The adopted machine is re-checked against `licenseId` through the
   * scoped search, not trusted from the conflict alone.
   *
   * ## The machine on the result
   *
   * {@link import("./models/validation.js").ValidationResult.machine} carries
   * the machine this activation resolved to — freshly created, or recovered
   * through the path above. It is absent when the create was refused by a
   * create-time limit (nothing exists), and when a non-`VALID` verdict rolled
   * the new machine back (it no longer exists). A **reused** machine is never
   * rolled back: only a machine this call created is ever deleted.
   */
  async activateMachine(
    licenseId: string,
    fingerprintInput: string | HardwareFingerprint | InstallationFingerprint,
    callerOpts: CreateMachineOptions = {},
    scopeOrOptions?: LicenseScope | ActivateMachineOptions,
    autoDeleteOnOverage = false,
    reuseExistingMachine = false,
  ): Promise<ValidationResult> {
    // Resolved before anything is sent: a caller who already used the reserved
    // `metadata.fingerprint` key is refused, not overwritten.
    const { value: fingerprint, metadata } = resolveFingerprintInput(
      fingerprintInput,
      callerOpts.metadata,
    );
    const opts: CreateMachineOptions = { ...callerOpts, metadata };
    // The 4th argument is either the legacy positional `scope` or an options
    // object. A `LicenseScope` never has any of these three keys.
    const isOptions =
      scopeOrOptions !== undefined &&
      ("scope" in scopeOrOptions ||
        "autoDeleteOnOverage" in scopeOrOptions ||
        "reuseExistingMachine" in scopeOrOptions);
    const scope = isOptions
      ? (scopeOrOptions as ActivateMachineOptions).scope
      : (scopeOrOptions as LicenseScope | undefined);
    const reuse = isOptions
      ? ((scopeOrOptions as ActivateMachineOptions).reuseExistingMachine ?? false)
      : reuseExistingMachine;
    void autoDeleteOnOverage; // deprecated: every non-VALID verdict rolls back

    let machine: Machine | undefined;
    // Tracked separately from `machine`: a machine recovered through the
    // idempotent path was not created by this call, and must never be rolled
    // back by it. Deleting someone else's already-activated machine because
    // *this* validate came back invalid would destroy working state.
    let createdMachine: Machine | undefined;
    let createLimit: { code: ValidationCode; detail: string } | undefined;

    try {
      createdMachine = await this.createMachine(licenseId, fingerprint, opts);
      machine = createdMachine;
    } catch (error) {
      // Narrow here rather than trusting `createLimitValidationCode`'s
      // internal `instanceof` check: the compiler cannot see that invariant
      // through the helper's `unknown` parameter, and an `as` cast would
      // silently outlive any change to it.
      if (!(error instanceof TamgaApiErrorException)) throw error;
      if (reuse && error instanceof FingerprintTakenError) {
        machine = await this.adoptConflictingMachine(licenseId, fingerprint, error);
        // Not on this license. The conflict came from a wider uniqueness
        // scope (`UNIQUE_PER_POLICY`/`UNIQUE_PER_ACCOUNT`), so the machine
        // holding the fingerprint belongs to some *other* license and this
        // activation genuinely did not happen. Re-throw rather than hand back
        // a machine the caller's license does not own.
        if (machine === undefined) throw error;
      } else {
        const code = createLimitValidationCode(error);
        if (code === undefined) throw error;
        createLimit = { code, detail: error.apiError.detail };
      }
    }

    // A network error here propagates with the new machine left in place:
    // nothing was learned about the verdict, so nothing is rolled back.
    const result = await this.validateById(licenseId, scope !== undefined ? { scope } : {});

    if (createLimit !== undefined) {
      // The create-time check is `count + 1 > max`, validate's is
      // `count > max` — so a license sitting exactly on its limit refuses the
      // create and then reports VALID. The create-time verdict is the one
      // that describes what just happened.
      return {
        license: result.license,
        meta: { ts: result.meta.ts, valid: false, detail: createLimit.detail, code: createLimit.code },
      };
    }

    // `HEARTBEAT_NOT_STARTED` is the one verdict that does not roll back: a
    // machine created a moment ago cannot have pinged yet, so a policy that
    // requires heartbeats reports it on every fresh activation. The machine is
    // kept and the call returns as for VALID; the app starts the heartbeat.
    if (
      result.meta.code !== "HEARTBEAT_NOT_STARTED" &&
      (result.meta.code !== "VALID" || !result.meta.valid)
    ) {
      // Any verdict but VALID — over-limit, suspended, expired, a scope
      // mismatch, a code this SDK has never seen — means this activation did
      // not happen, so the seat it just took must not be left behind.
      if (createdMachine !== undefined) {
        try {
          await this.deleteMachine(createdMachine.id);
        } catch (rollbackError) {
          throw new ActivationRollbackError(
            createdMachine.id,
            { code: result.meta.code, detail: result.meta.detail },
            rollbackError,
          );
        }
      }
      // A reused machine is not ours to delete, so it stays on the result.
      return createdMachine === undefined && machine !== undefined ? { ...result, machine } : result;
    }

    return machine !== undefined ? { ...result, machine } : result;
  }

  /**
   * Detects this machine's hardware fingerprint, namespaced by the client's
   * `accountId`.
   *
   * ```ts
   * const fingerprint = await client.detectFingerprint();
   * await client.activateMachine(licenseId, fingerprint);
   * ```
   *
   * The account id must be the account's UUID in lowercase hyphenated form. If
   * the client was configured with a slug, pass the UUID as
   * `options.accountId`: a slug is refused, because one application using the
   * slug and another the UUID would split one machine into two seats.
   *
   * @throws {InvalidNamespaceError} when the account id is not that UUID.
   * @throws {NoUsableSourceError} when no source produced a value.
   * @see {@link detectFingerprint} for the sources, pinning and the opt-in for
   *   OS-install ids.
   */
  detectFingerprint(
    options: DetectFingerprintOptions & { accountId?: string } = {},
  ): Promise<HardwareFingerprint> {
    const { accountId, ...detection } = options;
    return detectFingerprint(accountId ?? this.config.accountId, detection);
  }

  /**
   * Resolves a `FINGERPRINT_TAKEN` conflict to the machine holding the
   * fingerprint on `licenseId`, or `undefined` when it is not on this license.
   *
   * Fast path first: a post-patch server names the machine in
   * `meta.machineId`, and does so ONLY when it is on the requested license —
   * the one fact the scoped search existed to establish. But {@link getMachine}
   * itself is **not** license-scoped (see its own doc comment — any credential
   * can read any machine in the account), so this path only trusts what comes
   * back after re-checking `attributes.fingerprint` against the fingerprint
   * this call actually activated. A mismatch is treated exactly like "no
   * `meta` at all" and falls through to the scoped search below, rather than
   * handing back a machine the conflict never actually named.
   *
   * `existingMachineId` is also shape-checked with
   * {@link SAFE_MACHINE_ID_PATTERN} before it is interpolated into
   * `getMachine`'s request path — it is server-supplied, but treating it as a
   * trusted path segment with no validation would let a malformed value
   * (e.g. containing `/` or `..`) reshape the request. A value that fails the
   * check is likewise treated as absent, and no request is made with it.
   *
   * Without a usable `meta.machineId` (a pre-patch server, a cross-license
   * conflict, a malformed id, or a fingerprint mismatch), or when the named
   * machine has since vanished (`404`), the license-scoped
   * {@link findMachineByFingerprint} decides, exactly as before. Any other
   * failure of the `GET` propagates.
   */
  private async adoptConflictingMachine(
    licenseId: string,
    fingerprint: string,
    conflict: FingerprintTakenError,
  ): Promise<Machine | undefined> {
    const existingMachineId = conflict.existingMachineId;
    if (existingMachineId !== undefined && SAFE_MACHINE_ID_PATTERN.test(existingMachineId)) {
      try {
        const machine = await this.getMachine(existingMachineId);
        if (machine.attributes.fingerprint === fingerprint) return machine;
      } catch (error) {
        if (!(error instanceof NotFoundError)) throw error;
      }
    }
    return this.findMachineByFingerprint(licenseId, fingerprint);
  }

  /** `POST /machines/{machine_id}/actions/ping-heartbeat` — no body, sets `last_heartbeat_at = now`. */
  async pingHeartbeat(machineId: string): Promise<Machine> {
    const { data } = await sendJsonApi<Machine>(this.transport, {
      method: "POST",
      path: `/machines/${machineId}/actions/ping-heartbeat`,
    });
    return data;
  }

  /**
   * {@link pingHeartbeat} carrying the installation's heartbeat sequence: the
   * value stored in `identity` and a per-process boot nonce. The server's next
   * value is **saved before this resolves**, and the storage lock is held from
   * reading the value until then. The server detects a clone from conflicting
   * values presented by different boots, not from the boot changing.
   *
   * @throws {InstallationIdentityError} when the identity cannot be read or
   *   saved. A failed save carries the server's answer in `error.heartbeat`.
   */
  async pingHeartbeatWithSequence(
    machineId: string,
    identity: InstallationIdentity,
  ): Promise<HeartbeatSequence> {
    return this.sequencedPing(machineId, identity, false);
  }

  private sequencedPing(
    machineId: string,
    identity: InstallationIdentity,
    background: boolean,
  ): Promise<HeartbeatSequence> {
    return identity.exclusive(async (record, save) => {
      const { data, meta } = await sendJsonApiWithMeta<
        Machine,
        { sequence?: unknown; sequence_status?: SequenceStatus } | undefined
      >(this.transport, {
        method: "POST",
        path: `/machines/${machineId}/actions/ping-heartbeat`,
        body: { meta: { sequence: record.sequence, boot: processBootNonce() } },
      });
      const result: HeartbeatSequence = { machine: data, sequenceStatus: meta?.sequence_status };
      const next = meta?.sequence;
      if (isSequenceValue(next) && next !== record.sequence) {
        try {
          await save({ ...record, sequence: next });
        } catch (error) {
          const failure = error as InstallationIdentityError;
          throw new InstallationIdentityError(failure.kind, failure.message, failure.cause2, result);
        }
      }
      return result;
    }, background);
  }

  /**
   * `POST /machines/{machine_id}/actions/reset-heartbeat` — no body, rewinds
   * heartbeat state to `NOT_STARTED`.
   *
   * ⚠️ **Role-gated: always `403` for a license-key credential.** The server
   * restricts this to admin, developer, product-token and environment-token
   * roles; the license-key role is not among them, regardless of the
   * permissions attached to it. (Contrast {@link pingHeartbeat}, which is
   * permission-only and works for a license key.)
   *
   * This is the only server-side way to unstick a machine whose heartbeat
   * job is wedged — so a license-key client has no recovery path here and
   * should not offer one to its users.
   */
  async resetHeartbeat(machineId: string): Promise<Machine> {
    const { data } = await sendJsonApi<Machine>(this.transport, {
      method: "POST",
      path: `/machines/${machineId}/actions/reset-heartbeat`,
    });
    return data;
  }

  /**
   * `DELETE /machines/{machine_id}`.
   *
   * A licence-key delete of a machine whose `clone_status` is `CONFIRMED` is
   * refused with `409 CLONE_STATUS_LOCKED`.
   *
   * With a licence-key credential this can answer `422 TRANSFER_LIMIT_EXCEEDED`
   * once the policy's `max_transfers_per_year` is used up (`0` refuses every
   * licence-key deactivation). It surfaces as an {@link import("./errors.js").ApiError} whose `code` is
   * `"TRANSFER_LIMIT_EXCEEDED"` and is never swallowed here.
   */
  async deleteMachine(machineId: string): Promise<void> {
    await sendRaw(this.transport, { method: "DELETE", path: `/machines/${machineId}` });
  }

  /**
   * `GET /machines/{machine_id}` — the machine as the server currently sees it.
   *
   * This is a **read**, and that is what makes it different from every other
   * machine-returning call this SDK has had. The query joins the machine's
   * policy (`queries::find_by_id`), so two fields carry information a write
   * response cannot:
   *
   * - `heartbeat_status` may be `"DEAD"`. A ping/reset/create response derives
   *   the status from the timestamp it just wrote and so can only ever answer
   *   `ALIVE`/`RESURRECTED`/`NOT_STARTED`. Here nothing reset the clock, so the
   *   verdict is genuine. It still does **not** mean the row was culled — see
   *   {@link import("./models/machine.js").HeartbeatStatus}.
   * - `next_heartbeat_at` is computed against the policy's real
   *   `heartbeat_duration`, not the 600 s fallback, so
   *   {@link import("./models/machine.js").heartbeatWindowMsFromMachine} works
   *   on it — returning `undefined`, not a number, until the machine has been
   *   pinged once, so check for that rather than asserting it away with `!`.
   *
   * ⚠️ A machine fetched by id is not confined to your license: compare its
   * `attributes.license_id` (present on a current server) with the license you
   * mean, or use {@link listMachines} with `licenseId`. This is not merely an
   * inconvenience: no machine route applies the server's
   * `require_license_scope` guard, and `machine.read`/`machine.update`/
   * `machine.delete` are all in the license-key role's default permission set,
   * so a license key can read, patch and delete **any** machine in the
   * account. Reported upstream; do not treat a machine id as license-confined.
   */
  async getMachine(machineId: string): Promise<Machine> {
    const { data } = await sendJsonApi<Machine>(this.transport, {
      method: "GET",
      path: `/machines/${machineId}`,
    });
    return data;
  }

  /**
   * `GET /machines` — the account's machines, filtered and **offset**-paginated.
   *
   * ⚠️ **Offset, not keyset.** This is the one list in this SDK that is not the
   * `limit` + `page[after]` shape {@link ListOptions} describes: it is a
   * top-level collection and goes through the server's shared `list_query`
   * module, so it takes `page[number]` + `page[size]` and answers with a real
   * `meta.page` — {@link OffsetPageMeta} — carrying `total` and `totalPages`.
   * `page[after]` is not read at all on this route. See
   * {@link ListMachinesOptions}.
   *
   * Every machine returned is **read**-backed, with the same two consequences
   * {@link getMachine} documents: `heartbeat_status` can genuinely be `"DEAD"`,
   * and `next_heartbeat_at` reflects the policy rather than the fallback.
   *
   * Filters are `AND`-ed; a filter given several values matches any of them.
   * The server caps a filter at 50 values of 200 characters each, and splits
   * each value on commas — so a filter value that itself contains a comma is
   * read as two values.
   */
  async listMachines(opts: ListMachinesOptions = {}): Promise<OffsetPage<Machine>> {
    const page = opts.page ?? 1;
    const size = opts.size ?? MAX_PAGE_SIZE;
    const { data, meta } = await sendJsonApiWithMeta<Machine[], { page?: OffsetPageMeta }>(
      this.transport,
      {
        method: "GET",
        path: "/machines",
        query: {
          "page[number]": page,
          "page[size]": size,
          "filter[license]": csvFilter(opts.licenseId),
          "filter[owner]": csvFilter(opts.ownerId),
          "filter[group]": csvFilter(opts.groupId),
          "filter[platform]": csvFilter(opts.platform),
          "filter[q]": opts.search,
          "filter[fingerprint_strength]": csvFilter(opts.fingerprintStrength),
          sort: opts.sort,
          order: opts.order,
        },
      },
    );
    const items = data ?? [];
    return { items, page: readOffsetPageMeta(meta, items.length, page, size) };
  }

  /**
   * Finds the machine on `licenseId` whose fingerprint is exactly
   * `fingerprint`, or `undefined` if the license has none.
   *
   * There is no `filter[fingerprint]` on `GET /machines`; the only fingerprint
   * lookup the server offers is the free-text `filter[q]`, which is a
   * case-insensitive **substring** match spanning `name`, `hostname` and
   * `fingerprint`. So this searches, then re-checks
   * `attributes.fingerprint === fingerprint` exactly — a substring hit on some
   * other machine's fingerprint must not be mistaken for this one.
   *
   * The `licenseId` argument is required rather than optional on purpose, and
   * the search is deliberately **not** widened to the account. A machine
   * found without that filter cannot be shown to belong to the license the
   * caller asked about on a server that omits `license_id` — and under
   * `machine_uniqueness_strategy: UNIQUE_PER_ACCOUNT` the row holding a
   * fingerprint may belong to a completely different license. Handing that one
   * back would be worse than returning nothing: the caller would heartbeat and
   * check out a machine its license does not own, while its own
   * `machines_count` stayed at zero. Preventing exactly that sharing is what
   * the wider uniqueness scopes are *for*, so an account-wide search here would
   * defeat the feature it is reacting to. Note the scopes still overlap: a
   * genuine re-activation on this license is found under all three strategies,
   * because each of their `EXISTS` checks includes this license's own rows.
   *
   * Walks up to `maxPages` pages of {@link MAX_PAGE_SIZE} rows (default 10, so
   * 1000 rows) and stops early at the last page the server reports.
   */
  async findMachineByFingerprint(
    licenseId: string,
    fingerprint: string,
    opts: { maxPages?: number } = {},
  ): Promise<Machine | undefined> {
    const maxPages = opts.maxPages !== undefined && opts.maxPages > 0 ? opts.maxPages : 10;
    for (let page = 1; page <= maxPages; page++) {
      const result = await this.listMachines({
        licenseId,
        search: fingerprint,
        page,
        size: MAX_PAGE_SIZE,
      });
      const match = result.items.find((m) => m.attributes.fingerprint === fingerprint);
      if (match !== undefined) return match;
      if (page >= result.page.totalPages) return undefined;
    }
    return undefined;
  }

  /**
   * `PATCH /machines/{machine_id}` — updates the mutable machine attributes.
   *
   * ⚠️ **Every field is "leave unchanged" when omitted, and there is no way to
   * clear one.** The server's statement is `name = COALESCE($3, name), …`, so
   * an omitted field and an explicit `null` are the same no-op. Only the keys
   * present on `attrs` are sent; see {@link UpdateMachineOptions}.
   *
   * `cores`/`memory`/`disk` are not free-form: the license carries running
   * totals of all three that `max_cores`/`max_memory`/`max_disk` are enforced
   * against, and this call adjusts them by the delta. Revising a machine's
   * reported resources therefore moves the license's usage — reporting memory
   * in bytes here inflates the license's tally exactly as it would at creation.
   *
   * ⚠️ **Do not read heartbeat state off this response.** It is the one write
   * on this resource that can report `"DEAD"`, and the one whose verdict can be
   * wrong in both directions. `ping-heartbeat` cannot say `DEAD` because it
   * sets `last_heartbeat_at = NOW()` and then judges against that same
   * timestamp; `reset-heartbeat` nulls the column and `POST /machines` never
   * sets it, so both answer `NOT_STARTED`. `PATCH` touches none of them — it
   * leaves whatever was there and still derives a status from it. And its
   * `UPDATE … RETURNING` carries no policy join, so that derivation uses the
   * 600 s **fallback** rather than the policy's `heartbeat_duration`. Under a
   * 3600 s policy a machine last seen 700 s ago reads `DEAD` here and `ALIVE`
   * from {@link getMachine}; under a 60 s policy the disagreement runs the
   * other way. `next_heartbeat_at` is off by the same amount. Re-read with
   * {@link getMachine} when either field matters.
   *
   * ⚠️ **Not confined to the caller's own license.** The `machine.update`
   * permission is in the license-key role's default set and no machine route
   * applies the server's `require_license_scope` guard, so a license key can
   * patch any machine in the account, not only its own. Reported upstream;
   * there is no client-side fix. The same is true of {@link deleteMachine} and
   * {@link getMachine}.
   */
  async updateMachine(machineId: string, attrs: UpdateMachineOptions): Promise<Machine> {
    const attributes: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(attrs)) {
      if (value !== undefined) attributes[key] = value;
    }
    const { data } = await sendJsonApi<Machine>(this.transport, {
      method: "PATCH",
      path: `/machines/${machineId}`,
      body: { data: { type: "machines", attributes } },
    });
    return data;
  }

  /**
   * Starts a `pingHeartbeat` timer for `machineId`, pinging every
   * `intervalMs`. Pick an interval well inside the heartbeat window (e.g. a
   * third of it). Returns a stop function.
   *
   * ⚠️ **You have to size `intervalMs` yourself, and 600s is only a
   * fallback.** The server's window is `policy.heartbeat_duration` seconds
   * when that column is set, and 600s (10 min) only when it is null. This
   * scheduler does not adapt on its own — `MACHINE_HEARTBEAT_WINDOW_MS` is
   * the 600s fallback, safe to divide only while `heartbeat_duration` is
   * unset. Under a policy with a shorter duration an interval picked against
   * 600s is too slow: the machine falls outside its window between pings,
   * which is what makes it cullable under a `require_heartbeat` policy.
   *
   * You are not without a source for the real value, though. A read-backed
   * machine — one from `verifyAndDecryptMachineFile` or the `machine` half of
   * {@link generateOfflineProof} — carries the effective window as
   * `next_heartbeat_at - last_heartbeat_at`; see
   * {@link import("./models/machine.js").MachineAttributes.next_heartbeat_at}
   * for the recipe and its caveats (read-backed only, needs one prior ping,
   * snapshot from issue time). Size `intervalMs` off that — a third of it is
   * a good default — and fall back to learning the window out of band, from
   * whoever configures the policy, only when no machine file is available.
   *
   * ⚠️ **This timer must never stop on a `heartbeat_status` value**, and it
   * does not — the interval callback discards the response entirely. Two
   * independent reasons that is the right design. First, a ping cannot even
   * report `"DEAD"`: it writes `last_heartbeat_at = NOW()` and then derives
   * the status from that same timestamp, so it answers `ALIVE` or
   * `RESURRECTED`. (`DEAD` is real and does reach this SDK — but through a
   * read-backed response, i.e. a checked-out machine file or the `machine`
   * half of {@link generateOfflineProof} — never through this route.)
   * Second, `DEAD` would not be a stop condition anyway: it does not mean
   * the row was culled, and the ping revives the machine regardless. See
   * {@link import("./models/machine.js").HeartbeatStatus}.
   *
   * Ping failures are swallowed (the timer keeps running) so a single
   * transient network blip doesn't kill the scheduler. That includes the
   * `404 NOT_FOUND` ({@link import("./errors.js").NotFoundError}) that is the
   * only real "the row is gone" signal, so this helper cannot surface it:
   * callers that need to re-activate on deletion should drive
   * {@link pingHeartbeat} on their own timer and catch `NotFoundError`.
   *
   * ⚠️ **The interval contract, exactly.** `intervalMs` is clamped to
   * `[1000, 2147483647]` and truncated to an integer; a non-finite value
   * (`NaN`, `±Infinity`) becomes `1000`. Concretely: `20000` stays `20000`,
   * `500` becomes `1000`, `1` becomes `1000`, `0` and `-1` become `1000`,
   * `NaN` becomes `1000`, and `2**31` becomes `2147483647`. This is a floor,
   * not a rejection — nothing throws, and the returned stop function behaves
   * the same either way.
   *
   * **Why a flat 1 s floor, and not merely a guard on the values
   * `setInterval` refuses to honour.** That narrower rule is tempting, because
   * `0`, a negative, `NaN`, `Infinity` and anything past the 32-bit ceiling
   * are exactly the values the runtime silently rewrites to a 1 ms tick. But
   * the rewrite is not what does the damage, the resulting rate is — and the
   * runtime honours `1` *exactly*, which is the same ~740 `ping-heartbeat`
   * requests a second as `0` (measured: `0` → 1.4 ms/tick, `1` → 1.35, `2` →
   * 2.55, `3` → 3.75). A rule that clamps `0` and passes `1` through would
   * treat two inputs with identical observable behaviour differently, so it
   * describes where a number came from rather than what it does. Only a floor
   * bounds the rate.
   *
   * **What the floor costs.** Nothing a policy can ask for.
   * `heartbeat_duration` is an integer-**seconds** column, so the shortest
   * window the server can express is 1 s and a once-a-second ping is inside
   * every policy that exists. A caller who passed `500` was buying two pings
   * per second against a window measured in seconds; at `1000` they still ping
   * at least once per window under the tightest policy expressible. The
   * clamped range is `1..999` and past 24.8 days, and no configuration needs
   * either. What it buys is that the SDK cannot be made to flood the licensing
   * server — not a crash, but a silent spin of individually valid, correctly
   * authenticated pings from every machine running that code, which is the
   * failure mode nothing on either end reports.
   *
   * The guard lives in this primitive, not in the callers that compute an
   * interval, so it holds however the timer is reached —
   * {@link startHeartbeatFromPolicy} inherits it rather than repeating it, and
   * {@link startProcessHeartbeat} applies the same one.
   *
   * ⚠️ **Two documented compositions can hand this method a degenerate
   * interval**, which is why the floor is here rather than at the call sites.
   * {@link resolveHeartbeatWindowMs} reports the window *verbatim*, including
   * the `0` or negative `heartbeat_duration` the column permits (it carries no
   * `CHECK` constraint), so `startHeartbeat(id, windowMs / 3)` over such a
   * policy is handed `0`. And {@link
   * import("./models/machine.js").heartbeatWindowMsFromMachine} returns
   * `number | undefined`, so the same shape written as
   * `heartbeatWindowMsFromMachine(m)! / 3` — with the non-null assertion the
   * type forces on you — yields `NaN` on a machine that has never been pinged.
   * Prefer an explicit `undefined` check over `!` there; either way this
   * method no longer spins on the result.
   */
  startHeartbeat(machineId: string, intervalMs: number, options: HeartbeatOptions = {}): () => void {
    const { identity } = options;
    let inFlight = false;
    const tick =
      identity === undefined
        ? () => {
            this.pingHeartbeat(machineId).catch(() => undefined);
          }
        : () => {
            // Pings share one sequence: a second one while the first is still running would only queue.
            if (inFlight) return;
            inFlight = true;
            this.sequencedTick(machineId, identity)
              // Callbacks run after the next tick is allowed: a slow one must not stop the heartbeat.
              .finally(() => {
                inFlight = false;
              })
              .then((outcome) => notifySequence(outcome, options))
              .catch(reportCallbackError);
          };
    const timer = setInterval(tick, clampHeartbeatIntervalMs(intervalMs));
    return this.trackTimer(() => clearInterval(timer));
  }

  private async sequencedTick(
    machineId: string,
    identity: InstallationIdentity,
  ): Promise<SequenceOutcome> {
    try {
      return { answer: await this.sequencedPing(machineId, identity, true) };
    } catch (error) {
      // A ping that failed for any other reason is left to the next tick, as without an identity.
      if (!(error instanceof InstallationIdentityError)) return {};
      // No answer means nothing was sent: keep the machine alive while the caller hears why.
      if (error.heartbeat === undefined) {
        await this.pingHeartbeat(machineId).catch(() => undefined);
      }
      return { failure: error, answer: error.heartbeat };
    }
  }

  /**
   * {@link startHeartbeat}, with the interval read off the policy instead of
   * guessed — the answer to "600s is only a fallback, so what is *my* window?".
   *
   * Fetches `GET /licenses/{license_id}/policy`, takes
   * {@link import("./models/policy.js").effectiveHeartbeatWindowMs} (the
   * policy's `heartbeat_duration`, or the 600 s fallback when it is unset), and
   * divides by `divisor` — {@link MACHINE_HEARTBEAT_INTERVAL_DIVISOR}, 3, by
   * default, so two consecutive pings can be lost without the machine falling
   * outside its window.
   *
   * Costs one extra request at startup, once, and removes the failure mode
   * where a policy asking for a 60 s window is served by a scheduler pinging
   * every 200 s — a machine that is outside its window between every pair of
   * pings, and cullable under a `require_heartbeat` policy, with nothing in a
   * ping response to reveal it.
   *
   * Prefer `startHeartbeat(id, windowMs / 3)` with
   * {@link import("./models/machine.js").heartbeatWindowMsFromMachine} when a
   * read-backed machine is already in hand — a checked-out machine file carries
   * the same number for free. Reach for this when one is not. ⚠️ That helper
   * returns `number | undefined`, so write the `undefined` case out rather
   * than reaching for `!`: `heartbeatWindowMsFromMachine(m)! / 3` is `NaN` on a
   * machine that has never been pinged, and `NaN` is a value `setInterval`
   * turns into a 1 ms tick. {@link startHeartbeat} floors it, so the mistake
   * costs a wrong interval rather than a flood — but it is still the wrong
   * interval.
   *
   * ⚠️ Reads the policy through the **license**, not `GET /policies/{id}`. The
   * two are not equivalent under license-key auth: the license route needs only
   * `license.read`, which a license key has, while the policy route needs
   * `policy.read`, which it does not — see {@link getPolicy}.
   *
   * The returned stop function and {@link dispose} both clear the timer.
   * Non-positive `divisor` values fall back to the default, and the resulting
   * interval is floored at 1 s by {@link startHeartbeat} so a pathologically
   * short policy window — `heartbeat_duration` is allowed to be `0` or
   * negative — cannot turn into a busy loop.
   *
   * ⚠️ **What that floor costs on a short window.** The server judges liveness
   * on *truncated whole seconds*: `heartbeat_status_within` compares
   * `(now - last_heartbeat_at).num_seconds() <= window_secs`, and
   * `num_seconds()` truncates, so a machine reads `DEAD` only once its age
   * reaches `window_secs + 1` seconds. Every window therefore carries one free
   * second, and a 1 s window is comfortably served by a 1 s ping — 2 s of
   * slack, not zero. What the floor does cost is the
   * {@link import("./models/machine.js").MACHINE_HEARTBEAT_INTERVAL_DIVISOR}
   * promise of two tolerable consecutive losses: `heartbeat_duration` of 3 is
   * the first where floor and divisor agree, 2 keeps one spare ping, and 1
   * keeps none. Steady state holds the window in all three.
   *
   * ⚠️ **A non-positive window is scheduled against the 600 s platform default
   * instead of being divided.** `heartbeat_duration` of `0` or less is
   * unsatisfiable: the cull job claims rows with
   * `last_heartbeat_at < NOW() - make_interval(secs => COALESCE(p.heartbeat_duration, 600))`
   * (`workers/machine_jobs.rs:214`), and `COALESCE` replaces only `NULL`, so a
   * stored `0` makes that `last_heartbeat_at < NOW()` — true for every machine
   * that has ever pinged, at every instant, **at any ping rate**. No interval
   * saves the row.
   *
   * Note this is decided by the *cull* query, not by `heartbeat_status`. The
   * two disagree here: the status comparison truncates
   * (`num_seconds() <= window_secs`), so a sub-second ping keeps a `0` window
   * reporting `ALIVE` while the SQL comparison — exact timestamps, no
   * truncation — still claims the row. Survival follows the cull job.
   *
   * Since no rate helps, the only thing a rate can change is what the futility
   * costs. Deriving from the raw `0` gave a 1 s interval, i.e. 3600 requests an
   * hour per machine, forever, buying nothing — the same self-inflicted flood
   * the floor exists to prevent, reached from the other side. The platform
   * default gives 200 s (18 an hour), matches the rest of the SDK fleet, and
   * lands on the correct cadence for free if the policy is later fixed to
   * `NULL` or 600.
   *
   * This substitutes a *rate*, not a *window*.
   * {@link resolveHeartbeatWindowMs} and
   * {@link import("./models/policy.js").effectiveHeartbeatWindowMs} still
   * report `0` verbatim — the SDK does not claim a zero window means 600 s,
   * only that it cannot schedule against one. Hand-composing the primitives
   * still yields the 1 s floor instead, because {@link startHeartbeat} gets a
   * bare number with no provenance and cannot tell a misconfigured window from
   * a caller who meant `0`. Both are pinned in `test/policy-read.spec.ts`.
   */
  async startHeartbeatFromPolicy(
    machineId: string,
    licenseId: string,
    opts: { divisor?: number } & HeartbeatOptions = {},
  ): Promise<() => void> {
    const windowMs = await this.resolveHeartbeatWindowMs(licenseId);
    const divisor =
      opts.divisor !== undefined && opts.divisor > 0
        ? opts.divisor
        : MACHINE_HEARTBEAT_INTERVAL_DIVISOR;
    // A non-positive window is unsatisfiable at any ping rate (see the doc
    // comment), so schedule against the platform default instead of dividing a
    // number no interval can honour. This is a choice of *rate*, not a claim
    // that the window is 600s — `resolveHeartbeatWindowMs` still reports it
    // verbatim.
    const schedulableWindowMs =
      Number.isFinite(windowMs) && windowMs > 0 ? windowMs : MACHINE_HEARTBEAT_WINDOW_MS;
    return this.startHeartbeat(machineId, schedulableWindowMs / divisor, opts);
  }

  /**
   * The machine heartbeat window this license's policy imposes, in
   * milliseconds — `policy.heartbeat_duration * 1000`, or the 600 s fallback
   * when the column is unset.
   *
   * This is the **window**, not a ping interval; divide it before scheduling.
   * {@link startHeartbeatFromPolicy} does both in one call.
   *
   * The number is whatever the server will judge the machine on, *including*
   * a non-positive one: `heartbeat_duration` carries no `CHECK` constraint,
   * so a policy may store `0`, and this reports it rather than substituting a
   * friendlier value that would hide the misconfiguration — see {@link
   * import("./models/policy.js").effectiveHeartbeatWindowMs}. Feeding it
   * straight to {@link startHeartbeat} is safe regardless: that method floors
   * its interval.
   */
  async resolveHeartbeatWindowMs(licenseId: string): Promise<number> {
    return effectiveHeartbeatWindowMs(await this.getLicensePolicy(licenseId));
  }

  // ---------------------------------------------------------------------
  // Machine offline proof
  // ---------------------------------------------------------------------

  /**
   * `POST /machines/{machine_id}/actions/generate-offline-proof` —
   * `dataset` defaults to `{}` (must be a JSON object; a non-object fails
   * server-side with `422 DATASET_INVALID`).
   *
   * Returns the `v3.…` `proof`. Verify it with `verifyOfflineProofV3`, passing
   * the account, machine and fingerprint, a `maxAge`, and the same `dataset`
   * — put a fresh random verifier nonce in it so a captured proof cannot be
   * replayed. The `v1x0.` and `v2.` proofs of earlier servers no longer exist.
   *
   * ⚠️ **Role-gated: always `403` for a license-key credential**, same as
   * {@link resetHeartbeat} — the license-key role is not on the allowed list
   * even though it carries the `machine.proofs.generate` permission. Proofs
   * have to be minted by a backend holding an account-level token and then
   * handed to the client; `verifyOfflineProofV3` (which needs no credential at
   * all) is the half an embedded client can run.
   */
  async generateOfflineProof(
    machineId: string,
    dataset: Record<string, unknown> = {},
  ): Promise<{ machine: Machine; proof: string }> {
    const { data, meta } = await sendJsonApiWithMeta<Machine, { proof: string }>(this.transport, {
      method: "POST",
      path: `/machines/${machineId}/actions/generate-offline-proof`,
      body: { meta: { dataset } },
    });
    return { machine: data, proof: meta.proof };
  }

  // ---------------------------------------------------------------------
  // Components & processes
  // ---------------------------------------------------------------------

  /**
   * `POST /components` — registers a component against `machineId`. **Not**
   * JSON:API-enveloped on the request side (unlike `createMachine`) — the
   * server expects a flat `{ machine_id, fingerprint, name, metadata }`
   * body; this is a real asymmetry in the Tamga API, not an SDK oversight.
   * Unique per `(account_id, machine_id, fingerprint)`.
   */
  async createComponent(
    machineId: string,
    fingerprint: string,
    name: string,
    metadata: Record<string, unknown> = {},
  ): Promise<Component> {
    const { data } = await sendJsonApi<Component>(this.transport, {
      method: "POST",
      path: "/components",
      body: { machine_id: machineId, fingerprint, name, metadata },
    });
    return data;
  }

  /**
   * `GET /machines/{machine_id}/components` — genuinely keyset-paginated
   * (`limit`, `page[after]`), unlike {@link listEntitlements}.
   *
   * `limit` is clamped to 100 server-side and defaults to **25** when
   * omitted. The response carries no `meta.page` and no `links`, so a short
   * page is the only end-of-list signal — which means the page size has to be
   * known. This SDK sends 100 when no explicit `limit` is given; pass
   * `after` with the last item's `id` to walk further.
   */
  async listComponents(machineId: string, opts: ListOptions = {}): Promise<Component[]> {
    const { data } = await sendJsonApi<Component[]>(this.transport, {
      method: "GET",
      path: `/machines/${machineId}/components`,
      query: { limit: opts.limit ?? MAX_PAGE_SIZE, "page[after]": opts.after },
    });
    return data;
  }

  /**
   * `POST /processes` — registers a process against `machineId`. Same flat
   * (non-JSON:API) request body shape as {@link createComponent}. Unique
   * PID per machine. Unlike a machine (which starts `NOT_STARTED`), a
   * process starts `ALIVE` immediately.
   *
   * Spawning is limit-checked: a license already at `policy.max_processes`
   * gets `422 TOO_MANY_PROCESSES` (see
   * {@link import("./errors.js").TooManyProcessesError}).
   */
  async createProcess(
    machineId: string,
    pid: string | number,
    metadata: Record<string, unknown> = {},
  ): Promise<Process> {
    const { data } = await sendJsonApi<Process>(this.transport, {
      method: "POST",
      path: "/processes",
      body: { machine_id: machineId, pid: toPidString(pid), metadata },
    });
    return data;
  }

  /**
   * `POST /processes/{process_id}/actions/ping` — no body. ⚠️ The process
   * heartbeat window is a **hardcoded 30 seconds** with no resurrection
   * grace period — see `src/models/machine.ts`'s `PROCESS_HEARTBEAT_WINDOW_MS`.
   */
  async pingProcess(processId: string): Promise<Process> {
    const { data } = await sendJsonApi<Process>(this.transport, {
      method: "POST",
      path: `/processes/${processId}/actions/ping`,
    });
    return data;
  }

  /**
   * Starts a `pingProcess` timer for `processId`, defaulting to a safe 10s
   * interval — comfortably inside the hardcoded 30s process heartbeat
   * window. Returns a stop function; ping failures are swallowed (the
   * timer keeps running), same rationale as {@link startHeartbeat}.
   *
   * `intervalMs` is confined to the same `[1s, 2147483647ms]` range as
   * {@link startHeartbeat}, for the same reason: this is the identical
   * `setInterval` primitive, so an explicit `0` (or a `NaN` out of some
   * caller-side arithmetic) would spin `ping` at event-loop speed rather
   * than pinging as fast as asked. The default is untouched by the clamp.
   */
  startProcessHeartbeat(processId: string, intervalMs = 10_000): () => void {
    const timer = setInterval(() => {
      this.pingProcess(processId).catch(() => undefined);
    }, clampHeartbeatIntervalMs(intervalMs));
    return this.trackTimer(() => clearInterval(timer));
  }

  /**
   * `DELETE /processes/{process_id}` — 204, no content.
   *
   * ⚠️ **Nothing on the server deletes a process row for you.** The reaper that
   * would (`machine_jobs::find_and_claim_dead_processes` /
   * `process_process_heartbeat`) is written, tested and never dispatched: the
   * job scheduler's `dispatch` handles `cull_dead_machines` and has no
   * process arm. So a process that stops pinging is not "eventually cleaned
   * up" — its row stays forever, and it keeps holding a seat against
   * `policy.max_processes`, because that counter is only decremented by this
   * call (`adjust_license_process_count(-1)`). A long-running application that
   * registers a process per launch and never deletes one eventually gets
   * `422 TOO_MANY_PROCESSES` on every start with no way to recover from the
   * client side.
   *
   * Call this on shutdown, paired with {@link createProcess}. Deleting an
   * already-deleted process answers `404`
   * ({@link import("./errors.js").NotFoundError}), which a teardown path can
   * safely ignore.
   */
  async deleteProcess(processId: string): Promise<void> {
    await sendRaw(this.transport, { method: "DELETE", path: `/processes/${processId}` });
  }

  /**
   * `GET /machines/{machine_id}/processes` — the processes registered against
   * one machine.
   *
   * Genuinely **keyset**-paginated (`limit`, `page[after]`), like
   * {@link listComponents} and unlike {@link listMachines}. `limit` is clamped
   * to 100 server-side and defaults to 25 when omitted; the response carries no
   * `meta.page` and no `links`, so a short page is the only end-of-list signal
   * and this SDK sends 100 when the caller gives no `limit`.
   *
   * Pairs with {@link deleteProcess} for recovering from leaked process rows:
   * nothing server-side reaps them, so enumerating and deleting here is the
   * only way to free `max_processes` seats a previous run left behind.
   */
  async listMachineProcesses(machineId: string, opts: ListOptions = {}): Promise<Process[]> {
    const { data } = await sendJsonApi<Process[]>(this.transport, {
      method: "GET",
      path: `/machines/${machineId}/processes`,
      query: { limit: opts.limit ?? MAX_PAGE_SIZE, "page[after]": opts.after },
    });
    return data;
  }

  // ---------------------------------------------------------------------
  // Entitlements
  // ---------------------------------------------------------------------

  /**
   * `GET /licenses/{license_id}/entitlements` — returns full
   * {@link Entitlement} resources despite the junction-shaped URL, unioning
   * the license's direct attachments with the ones inherited from its
   * policy. Check {@link EntitlementAttributes.inherited} to tell them apart.
   *
   * ⚠️ **This route is not paginable.** The response is a union across two
   * tables, so a single keyset cursor cannot describe it and the server
   * ignores `page[after]` outright — sending it would silently re-fetch page
   * one forever. {@link ListOptions.after} is accepted here for signature
   * compatibility and deliberately **not** sent.
   *
   * `limit` is the only bound, clamped to 100 server-side and defaulting to
   * **25** when omitted — which is a silent truncation, since the response
   * carries no `meta.page`, no `links`, and no total. This SDK sends 100 (the
   * server maximum) when no explicit `limit` is given, so the ceiling is
   * knowable. A license with more than 100 effective entitlements cannot be
   * fully enumerated through this endpoint at all.
   */
  async listEntitlements(licenseId: string, opts: ListOptions = {}): Promise<Entitlement[]> {
    const { data } = await sendJsonApi<Entitlement[]>(this.transport, {
      method: "GET",
      path: `/licenses/${licenseId}/entitlements`,
      query: { limit: opts.limit ?? MAX_PAGE_SIZE },
    });
    return data;
  }

  /**
   * `GET /licenses/{license_id}/entitlements/{entitlement_id}`.
   *
   * ⚠️ Resolves **direct** attachments only. An entitlement the license
   * inherits from its policy is returned by {@link listEntitlements} but
   * answers `404` here, so list-then-get-each is not a valid pattern on this
   * resource. Read the fields off the list response instead, or check
   * {@link EntitlementAttributes.inherited} before calling this.
   */
  async getEntitlement(licenseId: string, entitlementId: string): Promise<Entitlement> {
    const { data } = await sendJsonApi<Entitlement>(this.transport, {
      method: "GET",
      path: `/licenses/${licenseId}/entitlements/${entitlementId}`,
    });
    return data;
  }

  /**
   * Fetches this license's entitlements (up to `limit`, default 100 — the
   * server's own maximum) and checks whether any has the given `code`.
   * Matches on `code` (the stable, developer-facing identifier) — **never**
   * on `name` (just a display label). Inherited entitlements count: the
   * listing this reads is the union of direct and policy-inherited rows.
   *
   * ⚠️ A `false` result is only authoritative below that 100-row ceiling.
   * The endpoint cannot be paginated (see {@link listEntitlements}), so on a
   * license with more than 100 effective entitlements this can answer
   * `false` for a code the license actually holds. Do not gate a paid
   * feature on a `false` from an unbounded catalogue.
   */
  async hasEntitlement(licenseId: string, code: string, limit = 100): Promise<boolean> {
    const entitlements = await this.listEntitlements(licenseId, { limit });
    return entitlements.some((e) => e.attributes.code === code);
  }

  /**
   * `POST /licenses/{license_id}/entitlements/{entitlement_id}/actions/increment`
   * — bumps a `kind: "meter"` entitlement's `current_value` by `increment`
   * (default `1`, clamped to a minimum of `1` server-side — a `0` or
   * negative value is raised to `1`, not rejected). Returns the full,
   * fresh {@link Entitlement} resource, so the caller sees the updated
   * `current_value` without a second round trip.
   *
   * ⚠️ **Requires the entitlement to be directly attached to this
   * license.** An entitlement only inherited via the license's policy has
   * no `license_entitlements` row to increment and this call `404`s —
   * attach it directly first.
   *
   * Raises {@link import("./errors.js").MeterLimitExceededError} (`422
   * METER_LIMIT_EXCEEDED`) when `current_value + increment` would exceed
   * `max_value`.
   */
  async incrementEntitlementUsage(
    licenseId: string,
    entitlementId: string,
    increment?: number,
  ): Promise<Entitlement> {
    const { data } = await sendJsonApi<Entitlement>(this.transport, {
      method: "POST",
      path: `/licenses/${licenseId}/entitlements/${entitlementId}/actions/increment`,
      body: increment !== undefined ? { increment } : undefined,
    });
    return data;
  }

  /**
   * `POST /licenses/{license_id}/entitlements/{entitlement_id}/actions/decrement`
   * — reduces a `kind: "meter"` entitlement's `current_value` by
   * `decrement` (default `1`, clamped to a minimum of `1` server-side).
   * Floors at `0` — it never goes negative. Same directly-attached
   * requirement and full-resource return shape as {@link
   * incrementEntitlementUsage}.
   */
  async decrementEntitlementUsage(
    licenseId: string,
    entitlementId: string,
    decrement?: number,
  ): Promise<Entitlement> {
    const { data } = await sendJsonApi<Entitlement>(this.transport, {
      method: "POST",
      path: `/licenses/${licenseId}/entitlements/${entitlementId}/actions/decrement`,
      body: decrement !== undefined ? { decrement } : undefined,
    });
    return data;
  }

  /**
   * `POST /licenses/{license_id}/entitlements/{entitlement_id}/actions/reset`
   * — no body, sets `current_value` back to `0`. Same directly-attached
   * requirement and full-resource return shape as {@link
   * incrementEntitlementUsage}.
   */
  async resetEntitlementUsage(licenseId: string, entitlementId: string): Promise<Entitlement> {
    const { data } = await sendJsonApi<Entitlement>(this.transport, {
      method: "POST",
      path: `/licenses/${licenseId}/entitlements/${entitlementId}/actions/reset`,
    });
    return data;
  }

  // ---------------------------------------------------------------------
  // Artifacts
  // ---------------------------------------------------------------------

  /**
   * `GET /releases` — the releases this credential may reach, filtered and
   * offset-paginated. For a license key `page.total` counts only those: releases
   * whose entitlements the license lacks are left out.
   */
  async listReleases(opts: ListReleasesOptions = {}): Promise<OffsetPage<Release>> {
    const page = opts.page ?? 1;
    const size = opts.size ?? MAX_PAGE_SIZE;
    const { data, meta } = await sendJsonApiWithMeta<Release[], { page?: OffsetPageMeta }>(this.transport, {
      method: "GET",
      path: "/releases",
      query: {
        "page[number]": page,
        "page[size]": size,
        "filter[product]": csvFilter(opts.productId),
        "filter[channel]": csvFilter(opts.channel),
        "filter[status]": csvFilter(opts.status),
      },
    });
    const items = data ?? [];
    return { items, page: readOffsetPageMeta(meta, items.length, page, size) };
  }

  /** `GET /releases/{release_id}` — one release, behind the same access gate as its artifacts. */
  async getRelease(releaseId: string): Promise<Release> {
    const { data } = await sendJsonApi<Release>(this.transport, {
      method: "GET",
      path: `/releases/${releaseId}`,
    });
    return data;
  }

  /**
   * `GET /releases/{release_id}/artifacts` — the uploaded builds attached to
   * one release.
   *
   * Keyset-paginated (`limit`, `page[after]`) like {@link listComponents}, not
   * offset-paginated like {@link listMachines}. `limit` is clamped to 100
   * server-side and defaults to 25 when omitted; the response carries no
   * `meta.page` and no `links`, so a short page is the only end-of-list signal
   * and this SDK sends 100 when the caller gives no `limit`.
   *
   * {@link ArtifactAttributes.redirectUrl} is **absent** from every element —
   * it is populated only by {@link getArtifactDownloadUrl}. Pick the artifact
   * whose `platform`/`arch`/`filetype` you want here, then resolve a URL for it.
   *
   * Reachable with a license key: `artifact.read` is in `Role::LicenseToken`'s
   * default permission set (`shared/authz/mod.rs:264`).
   */
  async listReleaseArtifacts(releaseId: string, opts: ListOptions = {}): Promise<Artifact[]> {
    const { data } = await sendJsonApi<Artifact[]>(this.transport, {
      method: "GET",
      path: `/releases/${releaseId}/artifacts`,
      query: { limit: opts.limit ?? MAX_PAGE_SIZE, "page[after]": opts.after },
    });
    return data;
  }

  /**
   * `GET /artifacts/{artifact_id}` — one artifact's metadata.
   *
   * Note the flat path: an artifact is addressed directly under the account,
   * not under the release that owns it, even though {@link listReleaseArtifacts}
   * is nested. Both are the server's own shapes
   * (`features/artifacts/mod.rs:32-40`).
   *
   * Returns `checksum` and `signature` when the publisher set them, which is
   * what an updater needs to verify the bytes it fetched. {@link
   * ArtifactAttributes.redirectUrl} is absent here — this route never presigns.
   */
  async getArtifact(artifactId: string): Promise<Artifact> {
    const { data } = await sendJsonApi<Artifact>(this.transport, {
      method: "GET",
      path: `/artifacts/${artifactId}`,
    });
    return data;
  }

  /**
   * `GET /artifacts/{artifact_id}/actions/download` — resolves a short-lived
   * presigned storage URL for the artifact's bytes.
   *
   * **This call does not download anything.** It returns the URL, and the
   * caller fetches it — as a plain `fetch(url)` with **no** credentials. That
   * split is the point of the method, not an inconvenience:
   *
   * ⚠️ The route's *default* answer is a `303 See Other` at the presigned URL,
   * and `fetch` follows redirects unless told not to. This SDK therefore always
   * sends `?redirect=false`, which makes the server return the artifact
   * resource with {@link ArtifactAttributes.redirectUrl} populated instead, and
   * additionally pins the request to `redirect: "manual"` so a redirect that
   * arrives anyway is thrown rather than chased. The Fetch standard strips
   * `Authorization` only across an *origin* boundary — measured on Node 22,
   * Deno 2.9 and Bun 1.3 — so a deployment whose object storage shares an
   * origin with the API (path-style S3 behind the same proxy) would otherwise
   * hand the licence key to the storage layer. See
   * {@link import("./transport.js").RequestOptions.redirect}.
   *
   * ⚠️ **A `403` here is not necessarily an auth misconfiguration.** The
   * handler enforces the owning *release's* read gate as well as the
   * `artifact.download` permission: it loads the release and runs
   * `releases::service::enforce_release_access` — distribution strategy,
   * suspension, expiry, entitlement — before presigning
   * (`download_artifact.rs:46-59`). A `CLOSED` release's binary is refused to a
   * caller that genuinely holds `artifact.download`, and an expired or
   * suspended licence is refused the same way. Treat it as *this licence may
   * not have these bytes*, not as *this token is missing a permission*.
   *
   * A vendor credential asking for an artifact with no finished upload gets
   * `409 ARTIFACT_NOT_READY`; other callers get `404`.
   *
   * For license-key and anonymous callers the URL is valid for at most
   * **300 seconds**, whatever `ttlSeconds` asks for; vendor and product tokens
   * may ask for up to a week.
   *
   * A `422` is one of two things: `PRESIGN_TTL_INVALID` if
   * {@link ArtifactDownloadOptions.ttlSeconds} was outside
   * `[{@link ARTIFACT_TTL_MIN_SECONDS}, {@link ARTIFACT_TTL_MAX_SECONDS}]`, or
   * `STORAGE_UNAVAILABLE` if the deployment has no object storage configured at
   * all — the second is a server deployment fault, not a caller error.
   *
   * ⚠️ `PRESIGN_TTL_INVALID` is **not** the `TTL_INVALID` the checkout routes
   * send, so it does **not** arrive as
   * {@link import("./errors.js").TtlInvalidError}. The API uses two different
   * codes for a bad `ttl` (`artifacts/service.rs:33` versus
   * `check_out_license.rs:48`), and only the checkout spelling has a typed
   * subclass. This one surfaces as the generic
   * {@link import("./errors.js").ApiError} with `code === "PRESIGN_TTL_INVALID"`
   * — match on the code, as everywhere else in this SDK.
   */
  async getArtifactDownloadUrl(
    artifactId: string,
    opts: ArtifactDownloadOptions = {},
  ): Promise<ArtifactDownloadUrl> {
    const { data } = await sendJsonApi<Artifact>(this.transport, {
      method: "GET",
      path: `/artifacts/${artifactId}/actions/download`,
      query: { redirect: false, ttl: opts.ttlSeconds },
      redirect: "manual",
    });
    const url = data.attributes.redirectUrl;
    if (url === undefined) {
      throw new TamgaParseError(
        `the download action for artifact ${artifactId} returned no redirectUrl; ` +
          `the server was asked for ?redirect=false, which is the form that populates it`,
      );
    }
    return { artifact: data, url };
  }

  /**
   * Downloads an artifact to `destination` and verifies its size and checksum
   * before returning. Nothing is kept unless both match: a file path receives
   * the data only after verification (a failed download leaves any existing
   * file untouched), and a `WritableStream` is aborted instead of closed.
   *
   * The storage request carries no Tamga credential and no cookies, and a
   * redirect from storage is an error. For license-key and anonymous callers
   * the URL is valid for at most 300 seconds (vendor and product tokens: up to a
   * week), and the transfer has to start within its lifetime. The bytes
   * are verified against the checksum the API published for the artifact; this
   * proves they arrived intact, not who published them.
   *
   * A file path needs Node, Deno or Bun. In a browser pass a `WritableStream`
   * (the storage service must allow cross-origin reads). Each wait for data is
   * bounded by the client's `timeoutMs`; the download as a whole is not.
   *
   * @throws {ArtifactIntegrityError} on a mismatch, or when the artifact has no
   *   usable checksum.
   */
  async downloadArtifact(
    artifactId: string,
    destination: ArtifactDestination,
    options: DownloadArtifactOptions = {},
  ): Promise<DownloadedArtifact> {
    try {
      const { artifact, url } = await this.getArtifactDownloadUrl(artifactId, options);
      return await downloadVerified({
        url,
        artifact,
        destination,
        idleTimeoutMs: this.config.timeoutMs ?? DEFAULT_TIMEOUT_MS,
        signal: options.signal,
      });
    } catch (error) {
      // A failure before the first byte leaves the stream unlocked; once writing started it is already aborted.
      if (typeof destination !== "string" && !destination.locked) {
        await destination.abort(error).catch(() => undefined);
      }
      throw error;
    }
  }

  // ---------------------------------------------------------------------
  // Auto-update & health
  // ---------------------------------------------------------------------

  /**
   * `GET /releases/actions/upgrade` — "is there a newer build I can have?".
   *
   * Returns the {@link Release} to move to, or `undefined` (`204`) when there is
   * none **that this caller may be offered**. With no `constraint` the server
   * offers **patch releases only** (`~x.y.z` of `version`); `">=1.0.0"` widens it.
   *
   * ⚠️ **`undefined` does not mean "you are up to date".** The server answers
   * `204 No Content` in two different situations and will not distinguish them:
   *
   * 1. no release newer than `version` exists; and
   * 2. a newer release *does* exist, but this license is not entitled to it —
   *    an expired license under a policy that stops delivering new builds at
   *    expiry.
   *
   * That collapse is deliberate. A distinct refusal would leak "there is a
   * newer version and you cannot have it", which is exactly the fact the
   * expiry gate exists to withhold, and `204` is the honest answer to "what
   * can I upgrade to?" in both cases: nothing. Word it to users as *no update
   * is available to you*, never as *you are on the latest version* — the second
   * is a claim this endpoint cannot support, and it is wrong precisely for the
   * customers whose licence lapsed.
   *
   * A **suspended** license is the third outcome, and it is *not* collapsed
   * into the `204`: it answers `403`
   * ({@link import("./errors.js").ForbiddenError}) with "The license is
   * suspended and does not have access to this release". So the honest summary
   * is three outcomes, not two — a release, an ambiguous nothing, and an
   * explicit refusal.
   *
   * ⚠️ **A `undefined` here is most often a constraint artefact, not a verdict
   * about releases.** Leaving {@link UpgradeCheckOptions.constraint} unset
   * pins the search to patch upgrades within the caller's current
   * `major.minor`, so a published `1.3.0` is invisible to a client on `1.2.0`
   * that did not ask for it. Read that field's note before concluding the
   * server has nothing.
   *
   * Auth is optional here (`OptionalAuth`), the only such route this SDK calls
   * — but "public" is a property of the **product**, not of the route. Access
   * runs through `enforce_distribution_strategy`: an `Open` product answers an
   * unauthenticated request, deliberately, so that auto-updaters already
   * deployed in the field keep working; a `Licensed` product needs a credential
   * carrying `release.read` and otherwise answers `401`/`403`; a `Closed`
   * product needs an admin, developer or product token. Credentials are sent
   * whenever configured, as everywhere else in this SDK.
   *
   * An unknown `productId` is a `404`
   * ({@link import("./errors.js").NotFoundError}), raised before the upgrade
   * check runs at all — worth distinguishing from the `204`, since it means the
   * updater is configured with the wrong product rather than that it is
   * current.
   *
   * All of `productId`/`platform`/`filetype`/`version` are required by the
   * server, and `channel` is required by this SDK — see
   * {@link UpgradeCheckOptions}. A request missing one is a `400 INVALID_QUERY`
   * {@link import("./errors.js").ApiError}.
   */
  async checkForUpgrade(opts: UpgradeCheckOptions): Promise<Release | undefined> {
    const { data } = await sendJsonApiOptional<Release>(this.transport, {
      method: "GET",
      path: "/releases/actions/upgrade",
      query: {
        product: opts.productId,
        platform: opts.platform,
        filetype: opts.filetype,
        version: opts.version,
        channel: opts.channel,
        constraint: opts.constraint,
        package: opts.package,
      },
    });
    return data;
  }

  /**
   * `GET /v1/health` — the server's liveness probe.
   *
   * The only route this SDK calls that is **not** under
   * `/v1/accounts/{account_id}`, and the only one that answers with a flat
   * `application/json` body instead of a JSON:API envelope. It is public: the
   * server lists it in `PUBLIC_ROUTES` and resolves no credential for it, since
   * there is no account segment to resolve one against. Credentials are still
   * sent, consistently with every other method here, and are simply ignored.
   *
   * **Its real value is diagnostic**, because it is also the one route exempt
   * from the `Host`-header check. If every call is failing with
   * `403 "The Host header does not match any configured host"` and this one
   * succeeds, the fault is the deployment's `TAMGA_ALLOWED_HOSTS`
   * configuration — not the caller's credential, not the account id, and not
   * anything a different key would fix.
   */
  async health(): Promise<HealthStatus> {
    const { data } = await sendFlat<HealthStatus>(this.originTransport, {
      method: "GET",
      path: "/v1/health",
    });
    return data;
  }
}
