/**
 * {@link OfflineActivator}: the offline (air-gapped) activation flow of one
 * (account, product) on one machine, docs/sdk.md §19.
 *
 * It does no networking. It builds a request for the customer to carry to the
 * offline activation page, imports the signed bundle that comes back, and
 * re-verifies it at every start against a trusted time that cannot be moved
 * backwards by changing the system clock.
 */

import { constantTimeEqual, type LicenseVerifyOptions } from "../checkout/claims.js";
import { verifyLicenseAndMachine } from "../checkout/pair.js";
import { CheckoutError, HardwareFingerprint, isHardwareFingerprint, type SigningKeySet } from "@tamga/sdk";
import type { VerifiedLicenseFile } from "../checkout/licenseFile.js";
import type { VerifiedMachineFile } from "../checkout/machineFile.js";
import { resolveFingerprintInput } from "../hardware/metadata.js";
import {
  decodeBundlePayload,
  verifyBundleEnvelope,
  armourBundle,
  type OfflineBundleKind,
  type OfflineBundlePayload,
} from "./bundle.js";
import { isCanonicalUuid } from "./encoding.js";
import { OfflineError } from "./errors.js";
import { defaultOfflineStateDir, FileStateBackend } from "./fileBackend.js";
import {
  encodeOfflineRequest,
  encodeOfflineRequestPayload,
  newOfflineNonce,
  normalizePageBaseUrl,
  requestFromText,
  type OfflineMachineInfo,
  type OfflineRequest,
  type OfflineRequestFields,
  type OfflineRequestKind,
} from "./request.js";
import { OFFLINE_SDK_ID } from "./sdkInfo.js";
import {
  emptyState,
  livePending,
  MAX_OUTSTANDING_RECEIPTS,
  PENDING_FUTURE_SKEW_SECS,
  PENDING_IAT_SKEW_SECS,
  RECEIPT_MAX_AGE_SECS,
  StateSealer,
  withTombstone,
  type OfflineStateRecord,
  type PendingRecord,
  type ReceiptRecord,
  type StateBackend,
} from "./state.js";

/** The default rollback tolerance, in seconds. */
export const DEFAULT_ROLLBACK_TOLERANCE_SECS = 300;
/** The smallest rollback tolerance: below a minute ordinary clock adjustments would lock a device out. */
export const MIN_ROLLBACK_TOLERANCE_SECS = 60;
/** The largest rollback tolerance. */
export const MAX_ROLLBACK_TOLERANCE_SECS = 3600;
/** How far ahead of the trusted time a bundle's `iat` may lie. */
const BUNDLE_ISSUED_SKEW_SECS = 60;
/** The spacing of the writes `verifyInstalled` makes to raise the stored time mark. */
const HIGH_WATER_PERSIST_SECS = 60;

const NODE_INSPECT = Symbol.for("nodejs.util.inspect.custom");
const DENO_INSPECT = Symbol.for("Deno.customInspect");

/** The verify options an application may add; the activator owns the rest (encryption, clock, product, policies). */
export type OfflineVerifyOptions = Pick<LicenseVerifyOptions, "expectedProductId" | "requiredEntitlements" | "enforceLicenseState" | "requireExpiry">;

/** Configuration of an {@link OfflineActivator}. */
export interface OfflineActivatorConfig {
  /** The account this application belongs to, a lower-case canonical UUID. */
  accountId: string;
  /** The product this application belongs to, a lower-case canonical UUID. */
  productId: string;
  /**
   * The customer's licence key. It opens the encrypted files in a bundle and
   * seals the local state. It is held in a private field, never written anywhere,
   * and never appears in `toString`, `inspect`, `JSON.stringify` or an error.
   */
  licenseKey: string;
  /**
   * The account's signing key set **compiled into your build**
   * (`SigningKeySet.fromPublicKeys`). Never fill it from a fetched key set.
   */
  trustedKeys: SigningKeySet;
  /**
   * This machine's fingerprint, a string or a detected `HardwareFingerprint`.
   * It is the same value the application sends on online activation, and its
   * provenance (scheme, source) goes into the request as it would into
   * `metadata.fingerprint`.
   */
  fingerprint: string | HardwareFingerprint;
  /**
   * Where the sealed state record lives. Default (Node.js only): a
   * `FileStateBackend` in `defaultOfflineStateDir`. Deno, Bun, browsers, iOS
   * and Android must pass one.
   */
  state?: StateBackend;
  /** The licence's id, when the application knows it: a bundle for another licence is then refused. */
  licenseId?: string;
  /** The console origin (`https://console.example.com`). When set, a request also carries the URL of the offline activation page. */
  pageBaseUrl?: string;
  /** When set, the bundle's files must belong to one of these policies. */
  policyIds?: readonly string[];
  /** Extra checks `verifyInstalled` and `importBundle` apply to the files. */
  verifyOptions?: OfflineVerifyOptions;
  /**
   * How far (seconds, 60 to 3600, default 300) the system clock may fall behind
   * the highest time already seen before `CLOCK_ROLLBACK`.
   */
  rollbackTolerance?: number;
  /** The system time in Unix seconds. Default: the wall clock. The one clock of the activator; it also drives file expiry checks. */
  clock?: () => number;
}

/** Where a machine is in the offline flow. */
export type OfflineStateName = "none" | "pending" | "installed" | "tombstoned";

/** The result of {@link OfflineActivator.status}. */
export interface OfflineStatus {
  /**
   * `none`: nothing requested or installed. `pending`: a request waits and
   * nothing is installed. `installed`: a bundle is installed (a renewal may
   * also be pending). `tombstoned`: the installed bundle was deactivated here,
   * and nothing is installed.
   */
  readonly state: OfflineStateName;
  /** The kind of the waiting request, when there is one. */
  readonly pendingKind?: "activate" | "renew";
  /** The installed bundle's expiry in Unix seconds; absent when it never expires or nothing is installed. */
  readonly expiresAt?: number;
  /** A deactivation receipt has not been cleared yet; see `pendingReceipts`. */
  readonly receiptOutstanding: boolean;
}

/** The verified envelope data of a bundle. */
export interface OfflineBundleInfo {
  readonly kind: OfflineBundleKind;
  readonly jti: string;
  /** The `kid` the bundle names (informational: the signature was checked against the whole set). */
  readonly keyId: string;
  readonly licenseId: string;
  readonly machineId: string;
  /** Unix seconds. */
  readonly issuedAt: number;
  /** Unix seconds; absent when the files never expire. */
  readonly expiresAt?: number;
}

/** An installed offline activation that passed every check. */
export interface VerifiedOffline {
  readonly license: VerifiedLicenseFile;
  readonly machine: VerifiedMachineFile;
  readonly bundle: OfflineBundleInfo;
}

/** One deactivation receipt that has not been delivered yet. */
export interface OfflineReceipt {
  /** The receipt to carry to the offline activation page. */
  readonly request: OfflineRequest;
  /** The id of the bundle the receipt released; it keys `clearDeactivationReceipt`. */
  readonly jti: string;
  readonly licenseId: string;
  readonly machineId: string;
  /** When the receipt was made (its `iat`), Unix seconds. A receipt older than 7 days is re-minted when shown again. */
  readonly createdAt: number;
}

/**
 * Structural, not `instanceof`: this subpath may be loaded as a different copy than the one
 * that built the set (ESM and CJS side by side), and the set is only ever used through its methods.
 * The set is not copied, so build it with `SigningKeySet.fromPublicKeys` (which validates the keys)
 * and do not hand in a look-alike that changes afterwards.
 */
function isSigningKeySet(value: unknown): value is SigningKeySet {
  const candidate = value as Partial<Record<keyof SigningKeySet, unknown>> | null;
  return (
    typeof candidate === "object" &&
    candidate !== null &&
    typeof candidate.find === "function" &&
    typeof candidate.isLive === "function" &&
    typeof candidate.has === "function" &&
    Array.isArray(candidate.keyIds) &&
    typeof candidate.size === "number" &&
    candidate.size === candidate.keyIds.length &&
    // Every id it lists must resolve to a key, so a hollow stand-in is refused up front.
    candidate.keyIds.every((id: unknown) => typeof id === "string" && (candidate.find as (id: string) => unknown)(id) instanceof Uint8Array)
  );
}

function wallClock(): number {
  return Math.floor(Date.now() / 1000);
}

/** Wraps whatever a backend throws, so the caller sees one error type. */
function backendFailure(what: string, error: unknown): OfflineError {
  return error instanceof OfflineError ? error : OfflineError.backend(what, error);
}

export class OfflineActivator {
  readonly #accountId: string;
  readonly #productId: string;
  readonly #licenseKey: string;
  readonly #keys: SigningKeySet;
  readonly #fingerprint: string;
  readonly #scheme: string;
  readonly #source: string | undefined;
  readonly #state: StateBackend;
  readonly #sealer: StateSealer;
  readonly #licenseId: string | undefined;
  readonly #pageBaseUrl: string | undefined;
  readonly #policyIds: readonly string[];
  readonly #verifyOptions: OfflineVerifyOptions;
  readonly #tolerance: number;
  readonly #clock: () => number;
  /** The highest time this process has seen or stored, so a write that lowers the mark is not read back. */
  #memoHighWater = 0;
  readonly #reminted = new Map<string, ReceiptRecord>();
  #queue: Promise<unknown> = Promise.resolve();

  /**
   * Validates `config` and returns an activator. Touches no state.
   *
   * @throws {OfflineError} `config` (or `invalid-request` for a fingerprint the
   *   server would refuse) for anything the caller must fix before any I/O.
   */
  constructor(config: OfflineActivatorConfig) {
    const { accountId, productId, licenseKey, trustedKeys } = config;
    if (!isCanonicalUuid(accountId) || !isCanonicalUuid(productId)) {
      throw OfflineError.config("accountId and productId must be lower-case canonical UUIDs");
    }
    if (config.licenseId !== undefined && !isCanonicalUuid(config.licenseId)) {
      throw OfflineError.config("licenseId must be a lower-case canonical UUID");
    }
    if (typeof licenseKey !== "string" || licenseKey.length === 0) throw OfflineError.config("licenseKey is required");
    if (!isSigningKeySet(trustedKeys) || trustedKeys.size === 0) {
      throw OfflineError.config("trustedKeys must hold at least one ML-DSA-87 key");
    }
    const tolerance = config.rollbackTolerance ?? DEFAULT_ROLLBACK_TOLERANCE_SECS;
    if (!Number.isInteger(tolerance) || tolerance < MIN_ROLLBACK_TOLERANCE_SECS || tolerance > MAX_ROLLBACK_TOLERANCE_SECS) {
      throw OfflineError.config(
        `rollbackTolerance must be a whole number of seconds from ${MIN_ROLLBACK_TOLERANCE_SECS} to ${MAX_ROLLBACK_TOLERANCE_SECS}`,
      );
    }
    const options = config.verifyOptions ?? {};
    if (options.expectedProductId !== undefined && options.expectedProductId !== productId) {
      throw OfflineError.config("verifyOptions.expectedProductId differs from productId");
    }
    if (config.fingerprint === undefined || config.fingerprint === null) throw OfflineError.config("fingerprint is required");
    if (typeof config.fingerprint !== "string" && !isHardwareFingerprint(config.fingerprint)) {
      throw OfflineError.config("fingerprint must be a string or a detected HardwareFingerprint");
    }
    for (const id of config.policyIds ?? []) {
      if (!isCanonicalUuid(id)) throw OfflineError.config("policyIds must be lower-case canonical UUIDs");
    }
    const resolved = resolveFingerprintInput(config.fingerprint, undefined);
    const meta = resolved.metadata.fingerprint as { scheme?: unknown; source?: unknown };
    this.#fingerprint = resolved.value;
    this.#scheme = typeof meta.scheme === "string" ? meta.scheme : "";
    this.#source = typeof meta.source === "string" ? meta.source : undefined;
    if (this.#fingerprint === "" || this.#scheme === "") throw OfflineError.config("the fingerprint is empty");
    // Everything the server would refuse in a request member is refused here, once, before any I/O.
    encodeOfflineRequestPayload({
      kind: "activate",
      accountId,
      productId,
      licenseId: null,
      machineId: null,
      fingerprint: this.#fingerprint,
      scheme: this.#scheme,
      source: this.#source,
      nonce: newOfflineNonce(),
      iat: 0,
      sdk: OFFLINE_SDK_ID,
    });
    if (config.pageBaseUrl !== undefined) normalizePageBaseUrl(config.pageBaseUrl);

    this.#accountId = accountId;
    this.#productId = productId;
    this.#licenseKey = licenseKey;
    this.#keys = trustedKeys;
    this.#licenseId = config.licenseId;
    this.#pageBaseUrl = config.pageBaseUrl;
    this.#policyIds = [...(config.policyIds ?? [])];
    this.#verifyOptions = {
      ...(options.requiredEntitlements === undefined ? {} : { requiredEntitlements: [...options.requiredEntitlements] }),
      ...(options.enforceLicenseState === undefined ? {} : { enforceLicenseState: options.enforceLicenseState }),
      ...(options.requireExpiry === undefined ? {} : { requireExpiry: options.requireExpiry }),
    };
    this.#tolerance = tolerance;
    this.#clock = config.clock ?? wallClock;
    this.#state = config.state ?? new FileStateBackend(defaultOfflineStateDir(accountId, productId));
    this.#sealer = new StateSealer(licenseKey, accountId, productId, this.#fingerprint);
  }

  /** The activator names its account and product and nothing else: the licence key is never shown. */
  toString(): string {
    return `OfflineActivator(account ${this.#accountId}, product ${this.#productId})`;
  }

  toJSON(): { accountId: string; productId: string } {
    return { accountId: this.#accountId, productId: this.#productId };
  }

  [NODE_INSPECT](): string {
    return this.toString();
  }

  [DENO_INSPECT](): string {
    return this.toString();
  }

  /** Runs `task` after every earlier call has settled, so one activator never interleaves a read-modify-write with another. */
  #serial<T>(task: () => Promise<T>): Promise<T> {
    const run = this.#queue.then(task, task);
    this.#queue = run.catch(() => undefined);
    return run;
  }

  /**
   * The waiting request, if it is live at `sys`: not past the server's 30 days
   * and not made more than 300 s after the later of `sys` and the stored mark.
   * Unlike `#trustedNow` this never throws, so a status call still answers while
   * the clock is behind.
   */
  #live(state: OfflineStateRecord, sys: number): PendingRecord | undefined {
    return livePending(state, sys, Math.max(sys, state.high_water, this.#memoHighWater));
  }

  /**
   * As {@link #serial}, and holding the backend's lock for the whole task, so a
   * read-modify-write cannot lose an update another process makes in between.
   */
  #mutate<T>(task: () => Promise<T>): Promise<T> {
    return this.#serial(() => this.#locked(task));
  }

  /**
   * Looks at the record without the lock, and only when `needsWrite` says a write
   * may follow takes the lock and runs `task`. A call that changes nothing then
   * never creates the state directory or a lock file. `task` runs the same
   * reads again under the lock, so a stale first look costs nothing.
   */
  #maybeMutate<T>(needsWrite: (state: OfflineStateRecord) => boolean, task: () => Promise<T>): Promise<T> {
    return this.#serial(async () => {
      if (!needsWrite(await this.#load())) return task();
      return this.#locked(task);
    });
  }

  async #locked<T>(task: () => Promise<T>): Promise<T> {
    const lock = this.#state.withLock;
    if (lock === undefined) return task();
    // A third-party lock is held to its contract: the task runs exactly once, and what the task did stands
    // whatever the lock reports afterwards (a failed release must not turn a committed write into an error).
    let outcome: { ok: true; value: T } | { ok: false; error: unknown } | undefined;
    let runs = 0;
    try {
      await lock.call(this.#state, async () => {
        runs += 1;
        if (runs > 1) throw OfflineError.backend("the state backend's withLock ran the task twice");
        try {
          outcome = { ok: true, value: await task() };
        } catch (error) {
          outcome = { ok: false, error };
          throw error;
        }
        return outcome.value;
      });
    } catch (error) {
      if (outcome === undefined) throw backendFailure("could not lock the offline state", error);
    }
    if (runs > 1) throw OfflineError.backend("the state backend's withLock ran the task twice");
    if (outcome === undefined) throw OfflineError.backend("the state backend's withLock did not run the task");
    if (!outcome.ok) throw outcome.error;
    return outcome.value;
  }

  /** One read of the system clock. */
  #now(): number {
    const value = this.#clock();
    if (typeof value !== "number" || !Number.isFinite(value)) throw OfflineError.config("clock must return a finite number of seconds");
    const seconds = Math.floor(value);
    // The sealed record stores whole seconds as safe non-negative integers; a clock outside that would write a record it cannot read back.
    if (!Number.isSafeInteger(seconds) || seconds < 0) throw OfflineError.config("clock must return Unix seconds that are not negative");
    return seconds;
  }

  async #load(): Promise<OfflineStateRecord> {
    let blob: Uint8Array | undefined;
    try {
      blob = await this.#state.load();
    } catch (error) {
      throw backendFailure("could not load the offline state", error);
    }
    return blob === undefined ? emptyState() : this.#sealer.open(blob);
  }

  /**
   * Stores `state`. The time mark only ever rises here, except when `resetMark`
   * is set (a successful import): then `state.high_water` is stored as it is,
   * even if lower.
   */
  async #save(state: OfflineStateRecord, resetMark: boolean): Promise<void> {
    const next: OfflineStateRecord = {
      ...state,
      writes: state.writes + 1,
      high_water: resetMark ? state.high_water : Math.max(state.high_water, this.#memoHighWater),
    };
    const sealed = await this.#sealer.seal(next);
    try {
      await this.#state.store(sealed);
    } catch (error) {
      throw backendFailure("could not store the offline state", error);
    }
    this.#memoHighWater = resetMark ? next.high_water : Math.max(this.#memoHighWater, next.high_water);
  }

  /**
   * `max(system time, high-water mark)`, or `CLOCK_ROLLBACK` when the system
   * clock is behind the mark by more than the tolerance. `sys` is the one clock
   * read of the public call that asks, so two checks inside it cannot disagree.
   */
  #trustedNow(state: OfflineStateRecord, sys: number): number {
    const highWater = Math.max(state.high_water, this.#memoHighWater);
    if (sys + this.#tolerance < highWater) throw OfflineError.clockRollback(sys, highWater);
    return Math.max(sys, highWater);
  }

  /**
   * The time offline verification trusts, in Unix seconds: the later of the
   * system clock and the highest time this machine has seen. A system clock set
   * back by more than the rollback tolerance is `CLOCK_ROLLBACK`.
   */
  trustedNow(): Promise<number> {
    return this.#serial(async () => this.#trustedNow(await this.#load(), this.#now()));
  }

  /**
   * Reports the offline state without verifying the bundle's signature or
   * expiry. A damaged record is `STATE_TAMPERED`, and an installed bundle that
   * was revoked is `OFFLINE_BUNDLE_REVOKED`. Call it at start-up instead of creating a new request: a
   * request already waiting is shown again by {@link pendingRequest}.
   */
  status(): Promise<OfflineStatus> {
    return this.#serial(async () => {
      const state = await this.#load();
      if (state.installed !== undefined && state.tombstones.includes(state.installed.jti)) throw OfflineError.bundleRevoked();
      const pending = this.#live(state, this.#now());
      const receiptOutstanding = state.receipts.length > 0;
      const stateName: OfflineStateName =
        state.installed !== undefined
          ? "installed"
          : pending !== undefined
            ? "pending"
            : receiptOutstanding || state.tombstones.length > 0
              ? "tombstoned"
              : "none";
      return {
        state: stateName,
        ...(pending === undefined ? {} : { pendingKind: pending.kind }),
        ...(state.installed === undefined || state.installed.exp === 0 ? {} : { expiresAt: state.installed.exp }),
        receiptOutstanding,
      };
    });
  }

  #showAgain(kind: OfflineRequestKind, text: string): OfflineRequest {
    return requestFromText(kind, text, this.#fingerprint, this.#accountId, this.#pageBaseUrl);
  }

  /**
   * The activation or renewal request that is waiting for its bundle, exactly as
   * it was created (same text, same nonce), so a restart between creating the
   * request and importing the answer loses nothing. A request waits 30 days, the
   * server's own freshness window.
   *
   * @throws {OfflineError} `OFFLINE_NO_PENDING_REQUEST` when none is waiting or the last one expired.
   */
  pendingRequest(): Promise<OfflineRequest> {
    return this.#serial(async () => {
      const state = await this.#load();
      const pending = this.#live(state, this.#now());
      if (pending === undefined) throw OfflineError.noPendingRequest();
      return this.#showAgain(pending.kind, pending.text);
    });
  }

  /** Drops the waiting activation or renewal request, so the next `createRequest` makes a new one. Does nothing when none is waiting. */
  discardPending(): Promise<void> {
    return this.#maybeMutate((state) => state.pending !== undefined, async () => {
      const state = await this.#load();
      if (state.pending === undefined) return;
      const { pending: _dropped, ...rest } = state;
      await this.#save(rest, false);
    });
  }

  /**
   * Every deactivation receipt still waiting to be delivered, oldest first,
   * exactly as created. Empty when there is none.
   */
  pendingReceipts(): Promise<OfflineReceipt[]> {
    const list = (state: OfflineStateRecord): OfflineReceipt[] =>
      state.receipts.map((r) => ({
        request: this.#showAgain("deactivate", r.text),
        jti: r.jti,
        licenseId: r.license_id,
        machineId: r.machine_id,
        createdAt: r.created,
      }));
    return this.#serial(async () => {
      const state = await this.#load();
      if (!this.#needsRefresh(state)) return list({ ...state, receipts: this.#knownReceipts(state) });
      try {
        return await this.#locked(async () => list(await this.#refreshReceipts(await this.#load())));
      } catch (error) {
        // A lock that cannot be taken must not hide a receipt: show the re-minted one, unsaved.
        if (!(error instanceof OfflineError) || error.kind !== "backend") throw error;
        return list(await this.#refreshReceipts(state, false));
      }
    });
  }

  /** The receipts as they should be shown: an unsaved re-mint wins over the stored copy it replaced. */
  #knownReceipts(state: OfflineStateRecord): ReceiptRecord[] {
    // A receipt that is no longer in the record (cleared, or reset) has nothing left to show again.
    for (const jti of this.#reminted.keys()) {
      if (!state.receipts.some((r) => r.jti === jti)) this.#reminted.delete(jti);
    }
    return state.receipts.map((r) => {
      const unsaved = this.#reminted.get(r.jti);
      return unsaved !== undefined && unsaved.created > r.created ? unsaved : r;
    });
  }

  /** Aged on the trusted time: a clock turned back must not keep a receipt past the server's window. */
  #isStaleReceipt(r: { created: number }, state: OfflineStateRecord): boolean {
    const trusted = Math.max(this.#now(), state.high_water, this.#memoHighWater);
    return trusted - r.created > RECEIPT_MAX_AGE_SECS || r.created - trusted > PENDING_FUTURE_SKEW_SECS;
  }

  #needsRefresh(state: OfflineStateRecord): boolean {
    return this.#knownReceipts(state).some((r) => this.#isStaleReceipt(r, state));
  }

  async #refreshReceipts(state: OfflineStateRecord, persist = true): Promise<OfflineStateRecord> {
    const trusted = Math.max(this.#now(), state.high_water, this.#memoHighWater);
    // A re-minted receipt that could not be stored is still the one to show, so the window holds one re-mint.
    const known = this.#knownReceipts(state);
    const stale = (r: { created: number }): boolean => this.#isStaleReceipt(r, state);
    if (!known.some(stale)) return { ...state, receipts: known };
    const receipts = known.map((r) =>
      stale(r)
        ? { ...r, text: encodeOfflineRequest(this.#fields("deactivate", r.license_id, r.machine_id, undefined, trusted)).text, created: trusted }
        : r,
    );
    const next = { ...state, receipts };
    try {
      if (!persist) throw OfflineError.backend("not persisted");
      await this.#save(next, false);
      this.#reminted.clear();
    } catch {
      // The receipt is the customer's way to free a seat: show it, and try to store it on the next write.
      for (const r of receipts) this.#reminted.set(r.jti, r);
    }
    return next;
  }

  /**
   * Forgets the receipt of the bundle with this `jti`. Call it once that receipt
   * has reached the server (the page confirmed the seat is free). Does nothing
   * when there is no such receipt.
   */
  clearDeactivationReceipt(jti: string): Promise<void> {
    return this.#maybeMutate((state) => state.receipts.some((r) => r.jti === jti), async () => {
      const state = await this.#load();
      const receipts = state.receipts.filter((r) => r.jti !== jti);
      if (receipts.length === state.receipts.length) return;
      await this.#save({ ...state, receipts }, false);
    });
  }

  #fields(
    kind: OfflineRequestKind,
    licenseId: string | null,
    machineId: string | null,
    machine: OfflineMachineInfo | undefined,
    iat: number,
  ): OfflineRequestFields {
    return {
      kind,
      accountId: this.#accountId,
      productId: this.#productId,
      licenseId,
      machineId,
      fingerprint: this.#fingerprint,
      scheme: this.#scheme,
      source: this.#source,
      machine,
      nonce: newOfflineNonce(),
      iat,
      sdk: OFFLINE_SDK_ID,
    };
  }

  /**
   * Builds an activation or renewal request and records it as the pending one.
   *
   * Idempotent: while a request of the same kind is already pending, that same
   * request is returned (`machine` is not consulted again), so a caller that
   * restarts does not strand the bundle the customer is about to bring back;
   * {@link discardPending} drops one explicitly. A renewal needs an installed
   * bundle (`STATE_MISSING` otherwise) and an activation is refused while one is
   * installed (`OFFLINE_ALREADY_INSTALLED`): renew it or deactivate it first, so
   * a seat is never silently stranded. Deactivation has its own call,
   * {@link createDeactivationReceipt}.
   *
   * Outstanding deactivation receipts are never touched.
   *
   * An activation can start from a damaged state record (`STATE_TAMPERED`):
   * that is the recovery path. It starts from an empty record, exactly as if the
   * file had been deleted: the time mark (also the in-process one), the
   * revoked-bundle list and every outstanding receipt are gone (a lost receipt
   * means the vendor frees that seat in the console). The server's own
   * `offline_ttl` and seat limits bound the rollback this allows. Nothing else
   * resets a damaged record by itself.
   */
  createRequest(kind: "activate" | "renew", machine?: OfflineMachineInfo): Promise<OfflineRequest> {
    return this.#mutate(async () => {
      if (kind !== "activate" && kind !== "renew") {
        throw OfflineError.config("createRequest builds activate and renew requests; use createDeactivationReceipt for deactivate");
      }
      let state: OfflineStateRecord;
      try {
        state = await this.#load();
      } catch (error) {
        if (kind !== "activate" || !(error instanceof OfflineError) || error.kind !== "state-tampered") throw error;
        state = emptyState();
        this.#memoHighWater = 0;
      }
      if (kind === "activate" && state.installed !== undefined) throw OfflineError.alreadyInstalled();
      const now = this.#now();
      const waiting = this.#live(state, now);
      if (waiting !== undefined && waiting.kind === kind) return this.#showAgain(kind, waiting.text);
      let licenseId: string | null = this.#licenseId ?? null;
      let machineId: string | null = null;
      if (kind === "renew") {
        if (state.installed === undefined) throw OfflineError.stateMissing("a renewal needs an installed bundle");
        licenseId = state.installed.license_id;
        machineId = state.installed.machine_id;
      }
      const fields = this.#fields(kind, licenseId, machineId, machine, now);
      const { text, digest } = encodeOfflineRequest(fields);
      await this.#save({ ...state, pending: { kind, nonce: fields.nonce, digest, text, created: now } }, false);
      return this.#showAgain(kind, text);
    });
  }

  /**
   * Hands this machine's seat back. With a bundle installed it first records the
   * deactivation locally (the bundle's id joins the revoked list, the bundle is
   * removed and the licence stops verifying) and only then returns the receipt,
   * so a crash in between leaves the licence disabled, never the seat held. The
   * customer carries the receipt to the offline activation page, which releases
   * the seat.
   *
   * Receipts are a list, one per deactivated bundle, because replacing an
   * undelivered receipt would strand its seat. At most 16 wait at once; one more
   * is `OFFLINE_RECEIPT_LIMIT` and leaves the installed bundle alone. With
   * nothing installed the most recent outstanding receipt is returned again, and
   * with no receipt either it is `STATE_MISSING`. A renewal still pending is
   * dropped, since nothing is left to renew.
   */
  createDeactivationReceipt(): Promise<OfflineRequest> {
    return this.#mutate(async () => {
      const loaded = await this.#load();
      const state = loaded.installed === undefined ? await this.#refreshReceipts(loaded) : loaded;
      const installed = state.installed;
      if (installed === undefined) {
        const last = state.receipts.at(-1);
        if (last === undefined) throw OfflineError.stateMissing("there is no installed bundle to deactivate");
        return this.#showAgain("deactivate", last.text);
      }
      if (state.receipts.length >= MAX_OUTSTANDING_RECEIPTS) throw OfflineError.receiptLimit();
      const now = this.#now();
      const { text } = encodeOfflineRequest(this.#fields("deactivate", installed.license_id, installed.machine_id, undefined, now));
      const { installed: _removed, pending, ...rest } = withTombstone(state, installed.jti);
      const next: OfflineStateRecord = {
        ...rest,
        receipts: [
          ...state.receipts,
          { jti: installed.jti, text, license_id: installed.license_id, machine_id: installed.machine_id, created: now },
        ],
        ...(pending === undefined || pending.kind === "renew" ? {} : { pending }),
      };
      await this.#save(next, false);
      return this.#showAgain("deactivate", text);
    });
  }

  /** Step 3 up to the device: the bundle is for this account, product, machine and (when set) licence. */
  #checkAgainstConfig(payload: OfflineBundlePayload): void {
    const at = payload.data.attributes;
    if (!constantTimeEqual(at.account_id, this.#accountId)) {
      throw OfflineError.bundleMalformed("the bundle belongs to another account");
    }
    if (!constantTimeEqual(at.product_id, this.#productId)) {
      throw OfflineError.bundleMalformed("the bundle belongs to another product");
    }
    if (!constantTimeEqual(at.fingerprint, this.#fingerprint)) throw CheckoutError.fingerprintMismatch();
    if (this.#licenseId !== undefined && !constantTimeEqual(at.license_id, this.#licenseId)) {
      throw CheckoutError.licenseMismatch("the bundle is for another license");
    }
  }

  /** Steps 1 to 3 on a bundle text; `liveOnly` is true for an import. */
  #open(text: string, liveOnly: boolean): { payload: OfflineBundlePayload; canonical: string } {
    const envelope = verifyBundleEnvelope(text, this.#keys, liveOnly);
    const payload = decodeBundlePayload(envelope);
    this.#checkAgainstConfig(payload);
    return { payload, canonical: armourBundle(envelope.enc, envelope.sig) };
  }

  /** Step 7, plus the consistency checks between the signed envelope and the two files it carries. */
  async #verifyPair(payload: OfflineBundlePayload, now: number): Promise<VerifiedOffline> {
    const at = payload.data.attributes;
    const options: LicenseVerifyOptions = {
      ...this.#verifyOptions,
      expectedProductId: this.#productId,
      requireEncrypted: true,
      now,
      ...(this.#policyIds.length === 0 ? {} : { expectedPolicyIds: this.#policyIds }),
    };
    const pair = await verifyLicenseAndMachine(
      at.license_file,
      at.machine_file,
      this.#licenseKey,
      this.#fingerprint,
      this.#keys,
      options,
    );
    if (this.#licenseId !== undefined && !constantTimeEqual(pair.license.license.id, this.#licenseId)) {
      throw CheckoutError.licenseMismatch("the license file is for another license");
    }
    if (
      !constantTimeEqual(pair.license.license.id, at.license_id) ||
      !constantTimeEqual(pair.machine.machine.id, at.machine_id)
    ) {
      throw OfflineError.bundleMalformed("the bundle names other ids than its files");
    }
    const exp = pair.machine.claims.exp;
    if (exp !== payload.meta.exp) throw OfflineError.bundleMalformed("the bundle expiry is not its machine file's");
    return {
      license: pair.license,
      machine: pair.machine,
      bundle: {
        kind: at.kind,
        jti: payload.meta.jti,
        keyId: payload.meta.kid,
        licenseId: at.license_id,
        machineId: at.machine_id,
        issuedAt: payload.meta.iat,
        ...(exp === undefined ? {} : { expiresAt: exp }),
      },
    };
  }

  /**
   * Installs the bundle that answers the pending request.
   *
   * The order is fixed and strict: the envelope signature is checked against the
   * compiled-in key set before anything inside it is decoded; then the bundle is
   * matched to the pending request (nonce and digest, constant time), screened
   * for replay and for being older than the installed one, checked against the
   * trusted time, and its licence and machine files go through the pair verifier
   * with encryption required. Only then is the new state stored, atomically, and
   * the verified result returned.
   *
   * Errors: `OFFLINE_BUNDLE_INVALID`, `OFFLINE_NO_PENDING_REQUEST`,
   * `OFFLINE_NONCE_MISMATCH`, `OFFLINE_BUNDLE_REVOKED`, `OFFLINE_BUNDLE_OUTDATED`,
   * `OFFLINE_ALREADY_INSTALLED`, `STATE_TAMPERED`, and whatever the pair verifier
   * throws (`PRODUCT_MISMATCH`, `FINGERPRINT_MISMATCH`, an expired file,
   * `FILE_NOT_YET_VALID`, ...).
   *
   * Only a live (non-retired) key of `trustedKeys` may have signed the bundle; a
   * bundle already installed is later accepted from any key of the set.
   *
   * The same write removes every pending deactivation receipt of the bundle's
   * `machine_id`: it said this device had disabled itself, which stops being true
   * here. Receipts of other machines stay.
   *
   * The time used is `max(system clock, bundle iat)` and the stored time mark is
   * set to it, even when that lowers it: importing a renewal is how a device
   * recovers from a clock that was once set far forward (`CLOCK_ROLLBACK` on
   * every start).
   */
  importBundle(bundleText: string): Promise<VerifiedOffline> {
    return this.#mutate(async () => {
      const { payload, canonical } = this.#open(bundleText, true);
      const at = payload.data.attributes;
      const state = await this.#load();
      // Revoked first: a deactivated bundle replayed later must say so, not "no request pending".
      if (state.tombstones.some((jti) => constantTimeEqual(jti, payload.meta.jti))) throw OfflineError.bundleRevoked();
      const sys = this.#now();
      const pending = this.#live(state, sys);
      if (pending === undefined) throw OfflineError.noPendingRequest();
      if (
        pending.kind !== at.kind ||
        !constantTimeEqual(pending.nonce, at.request_nonce) ||
        !constantTimeEqual(pending.digest, at.request_digest) ||
        payload.meta.iat < pending.created - PENDING_IAT_SKEW_SECS
      ) {
        // A bundle issued before the request existed cannot be its answer.
        throw OfflineError.nonceMismatch();
      }
      if (at.kind === "activate" && state.installed !== undefined) throw OfflineError.alreadyInstalled();
      if (at.kind === "renew") {
        const installed = state.installed;
        if (installed === undefined) throw OfflineError.stateMissing("a renewal needs an installed bundle");
        if (
          !constantTimeEqual(installed.license_id, at.license_id) ||
          !constantTimeEqual(installed.machine_id, at.machine_id) ||
          payload.meta.iat <= installed.iat
        ) {
          throw OfflineError.bundleOutdated();
        }
      }
      // A fresh server-signed bundle is the evidence for the time, so an import does not consult the
      // stored mark: it is the way out of a stuck CLOCK_ROLLBACK. A bundle issued ahead of the system
      // clock is still refused.
      if (payload.meta.iat > sys + BUNDLE_ISSUED_SKEW_SECS) throw CheckoutError.fileNotYetValid(payload.meta.iat);
      const now = Math.max(sys, payload.meta.iat);
      const verified = await this.#verifyPair(payload, now);
      const { pending: _answered, ...rest } = state;
      await this.#save(
        {
          ...rest,
          // "This device has disabled itself" is false once it adopts the machine again (A40): such a
          // receipt must not be submittable, so it goes in the same write that installs the bundle.
          receipts: state.receipts.filter((r) => r.machine_id !== at.machine_id),
          installed: {
            bundle: canonical,
            jti: payload.meta.jti,
            iat: payload.meta.iat,
            exp: verified.bundle.expiresAt ?? 0,
            license_id: at.license_id,
            machine_id: at.machine_id,
          },
          high_water: now,
        },
        true,
      );
      return verified;
    });
  }

  /**
   * Re-verifies the installed bundle: call it at every start and before every
   * gated feature. It repeats the signature, account, product and machine checks
   * and verifies the files at the trusted time, so an expired bundle is an
   * expiry error and a system clock set back is `CLOCK_ROLLBACK`. Nothing
   * installed is `STATE_MISSING`.
   *
   * A success raises the stored time mark to the system time (written at most
   * once a minute). If that write fails the call fails too: a mark that cannot be
   * kept is a clock check that silently stopped working.
   *
   * Every call repeats two ML-DSA-87 verifications and the two files'
   * decryption (a few milliseconds natively, tens in pure JavaScript) and is not
   * cached: verify at start and at feature boundaries, not in a hot loop.
   */
  verifyInstalled(): Promise<VerifiedOffline> {
    return this.#serial(async () => {
      const state = await this.#load();
      const installed = state.installed;
      if (installed === undefined) throw OfflineError.stateMissing("no bundle is installed");
      if (state.tombstones.includes(installed.jti)) throw OfflineError.bundleRevoked();
      const { payload } = this.#open(installed.bundle, false);
      const sys = this.#now(); // the one clock read of this call
      const now = this.#trustedNow(state, sys);
      if (payload.meta.iat > now + BUNDLE_ISSUED_SKEW_SECS) throw CheckoutError.fileNotYetValid(payload.meta.iat);
      const verified = await this.#verifyPair(payload, now);
      if (sys - state.high_water >= HIGH_WATER_PERSIST_SECS) {
        return (await this.#raiseMark(installed.jti, sys)) ?? verified;
      }
      this.#memoHighWater = Math.max(this.#memoHighWater, sys);
      return verified;
    });
  }

  /**
   * Raises the stored time mark to `sys`. The record verified a moment ago may
   * have changed since (a deactivation in another process), so under the lock it
   * is read again and only its mark is raised: writing the stale copy back would
   * resurrect a revoked bundle and lose a receipt.
   */
  #raiseMark(verifiedJti: string, sys: number): Promise<VerifiedOffline | undefined> {
    return this.#locked(async () => {
      const fresh = await this.#load();
      if (fresh.tombstones.includes(verifiedJti)) throw OfflineError.bundleRevoked();
      const installed = fresh.installed;
      if (installed === undefined) throw OfflineError.stateMissing("the installed bundle was removed while it was being verified");
      let again: VerifiedOffline | undefined;
      if (installed.jti !== verifiedJti) {
        // A renewal landed in between and is the bundle now installed: report that one, verified once, not the old one.
        if (fresh.tombstones.includes(installed.jti)) throw OfflineError.bundleRevoked();
        const { payload } = this.#open(installed.bundle, false);
        again = await this.#verifyPair(payload, this.#trustedNow(fresh, sys));
      }
      await this.#save({ ...fresh, high_water: Math.max(fresh.high_water, sys) }, false);
      return again;
    });
  }
}
