/**
 * The sealed offline-activation state record, docs/sdk.md §19.5.
 *
 * One record per (account, product), sealed with AES-256-GCM under
 * `HKDF-SHA256(ikm = licence key, salt = "tamga:offline-state-v1",
 * info = account_id ‖ 0x00 ‖ product_id ‖ 0x00 ‖ fingerprint)`, a fresh 12-byte
 * nonce per write and `"tamga-offline-state/v1"` as AAD. The plaintext layout
 * is this SDK's own (no other SDK reads it) but holds `v`, `pending`,
 * `installed`, `high_water`, `tombstones`, `receipts` and `writes`.
 *
 * The seal stops third parties and casual edits. It does not stop the licence
 * holder, who holds the key it derives from: see "Residual risks" in the README.
 */

import { decryptAesGcm, encryptAesGcm } from "../crypto/aesGcm.js";
import { deriveOfflineStateKey, OFFLINE_STATE_AAD } from "../crypto/hkdf.js";
import { isCanonicalUuid, utf8 } from "./encoding.js";
import { OfflineError } from "./errors.js";

const AAD = utf8(OFFLINE_STATE_AAD);
const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;
const RECORD_VERSION = 1;

/** How many revoked bundle ids are remembered. */
export const MAX_TOMBSTONES = 16;
/** How many deactivation receipts may wait to be delivered. */
export const MAX_OUTSTANDING_RECEIPTS = 16;
/** How long a request waits for its bundle: the server's own freshness window. */
export const PENDING_REQUEST_MAX_AGE_SECS = 30 * 24 * 3600;
/** How far before its request a bundle's `iat` may lie. */
export const PENDING_IAT_SKEW_SECS = 300;

/**
 * Where the sealed record lives. A backend only keeps opaque, already
 * encrypted and authenticated bytes and gives them back; plug the operating
 * system's keychain (or any store) in by implementing this. A store the user
 * cannot copy or restore from a backup closes the "restore an older state
 * file" gap a plain file leaves.
 *
 * Calls on one activator are serialised; two activators (or processes) sharing
 * one store are not coordinated.
 */
export interface StateBackend {
  /** The stored record, or `undefined` when nothing has been stored yet. */
  load(): Promise<Uint8Array | undefined>;
  /**
   * Replaces the record. It must be atomic: after a crash a later `load` returns
   * the old record or the new one, never a mixture.
   */
  store(data: Uint8Array): Promise<void>;
  /**
   * Optional: runs `task` while holding an exclusive lock that every writer of
   * this store (this process or another) takes, and releases it when `task`
   * settles. The activator wraps every read-modify-write of the record in it, so
   * two processes sharing one store cannot lose each other's update. A store
   * that two writers can reach (a file, a keychain item) should implement it; an
   * in-memory store gets its own mutex.
   *
   * Contract: run `task` exactly once, after the lock is held, and return what
   * it returns (a rejection of `task` must propagate). `load` and `store` are
   * called from inside `task`, so they must not take this lock again. An error
   * while releasing, after `task` has finished, does not undo what `task` wrote
   * and is not reported. A store without this method gets in-process
   * serialisation only: two processes (or two activators) sharing it can lose
   * each other's update.
   */
  withLock?<T>(task: () => Promise<T>): Promise<T>;
}

/**
 * Keeps the record in memory only. For tests and examples: a real application
 * loses its trusted-time mark with the process.
 */
export class MemoryStateBackend implements StateBackend {
  #data: Uint8Array | undefined;
  #tail: Promise<unknown> = Promise.resolve();

  load(): Promise<Uint8Array | undefined> {
    return Promise.resolve(this.#data === undefined ? undefined : new Uint8Array(this.#data));
  }

  store(data: Uint8Array): Promise<void> {
    this.#data = new Uint8Array(data);
    return Promise.resolve();
  }

  withLock<T>(task: () => Promise<T>): Promise<T> {
    const run = this.#tail.then(task, task);
    this.#tail = run.catch(() => undefined);
    return run;
  }
}

/** The activation or renewal request waiting for its answer. */
export interface PendingRecord {
  kind: "activate" | "renew";
  nonce: string;
  digest: string;
  text: string;
  created: number;
}

/** A deactivation request that still has to reach the server, keyed by the released bundle's jti. */
export interface ReceiptRecord {
  jti: string;
  text: string;
  license_id: string;
  machine_id: string;
  created: number;
}

/** The bundle in force, kept as the signed text so every start re-verifies it instead of trusting a stored verdict. */
export interface InstalledRecord {
  bundle: string;
  jti: string;
  license_id: string;
  machine_id: string;
  iat: number;
  /** `0` when the bundle never expires. */
  exp: number;
}

/** The plaintext of the sealed record. */
export interface OfflineStateRecord {
  v: 1;
  pending?: PendingRecord;
  installed?: InstalledRecord;
  receipts: ReceiptRecord[];
  tombstones: string[];
  high_water: number;
  writes: number;
}

/** An empty record: nothing requested, nothing installed. */
export function emptyState(): OfflineStateRecord {
  return { v: RECORD_VERSION, receipts: [], tombstones: [], high_water: 0, writes: 0 };
}

/** How far after the trusted time a pending request may have been created and still count. */
export const PENDING_FUTURE_SKEW_SECS = 300;
/** A stored deactivation receipt older than this is re-minted when it is shown again. */
export const RECEIPT_MAX_AGE_SECS = 7 * 24 * 3600;

/**
 * The pending request, unless it has waited longer than the server accepts one
 * for, or was created more than 300 s after `now` (made while the clock ran
 * ahead: it would otherwise block every later import with a nonce mismatch).
 * Age is measured on the system clock `now`; "ahead" on `trusted`, the later of
 * the system clock and the stored time mark (so a clock that was set back, whose
 * requests are still made at its own time, does not age them out).
 */
export function livePending(state: OfflineStateRecord, now: number, trusted: number = now): PendingRecord | undefined {
  const pending = state.pending;
  if (pending === undefined) return undefined;
  if (now - pending.created > PENDING_REQUEST_MAX_AGE_SECS) return undefined;
  if (pending.created - trusted > PENDING_FUTURE_SKEW_SECS) return undefined;
  return pending;
}

/** The state with `jti` appended to the revoked list (only the last {@link MAX_TOMBSTONES} are kept). */
export function withTombstone(state: OfflineStateRecord, jti: string): OfflineStateRecord {
  return { ...state, tombstones: [...state.tombstones, jti].slice(-MAX_TOMBSTONES) };
}

type Json = Record<string, unknown>;

function isRecord(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function tampered(detail: string): never {
  throw OfflineError.stateTampered(detail);
}

function onlyKeys(value: Json, allowed: readonly string[], what: string): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) tampered(`unexpected member in ${what}`);
  }
}

function text(value: unknown, what: string): string {
  if (typeof value !== "string") tampered(`${what} is not text`);
  return value as string;
}

function count(value: unknown, what: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) tampered(`${what} is not a count`);
  return value as number;
}

function decodePending(value: unknown): PendingRecord {
  if (!isRecord(value)) return tampered("pending is not an object");
  onlyKeys(value, ["kind", "nonce", "digest", "text", "created"], "pending");
  if (value.kind !== "activate" && value.kind !== "renew") return tampered("unknown pending kind");
  return {
    kind: value.kind,
    nonce: text(value.nonce, "pending nonce"),
    digest: text(value.digest, "pending digest"),
    text: text(value.text, "pending text"),
    created: count(value.created, "pending created"),
  };
}

function decodeInstalled(value: unknown): InstalledRecord {
  if (!isRecord(value)) return tampered("installed is not an object");
  onlyKeys(value, ["bundle", "jti", "license_id", "machine_id", "iat", "exp"], "installed");
  return {
    bundle: text(value.bundle, "installed bundle"),
    jti: text(value.jti, "installed jti"),
    license_id: text(value.license_id, "installed license_id"),
    machine_id: text(value.machine_id, "installed machine_id"),
    iat: count(value.iat, "installed iat"),
    exp: count(value.exp, "installed exp"),
  };
}

function decodeReceipt(value: unknown): ReceiptRecord {
  if (!isRecord(value)) return tampered("a receipt is not an object");
  onlyKeys(value, ["jti", "text", "license_id", "machine_id", "created"], "receipt");
  const license_id = text(value.license_id, "receipt license_id");
  const machine_id = text(value.machine_id, "receipt machine_id");
  if (!isCanonicalUuid(license_id) || !isCanonicalUuid(machine_id)) return tampered("a receipt names a malformed id");
  return {
    jti: text(value.jti, "receipt jti"),
    text: text(value.text, "receipt text"),
    license_id,
    machine_id,
    created: count(value.created, "receipt created"),
  };
}

/** Strictly decodes a record's plaintext. Every failure is `STATE_TAMPERED`. */
export function decodeState(plain: Uint8Array): OfflineStateRecord {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plain));
  } catch {
    return tampered("malformed record");
  }
  if (!isRecord(parsed)) return tampered("the record is not an object");
  onlyKeys(parsed, ["v", "pending", "installed", "receipts", "tombstones", "high_water", "writes"], "the record");
  if (parsed.v !== RECORD_VERSION) return tampered("unsupported record version");
  const receipts = parsed.receipts ?? [];
  const tombstones = parsed.tombstones ?? [];
  if (!Array.isArray(receipts) || !Array.isArray(tombstones)) return tampered("a list is not a list");
  if (receipts.length > MAX_OUTSTANDING_RECEIPTS) return tampered("too many receipts");
  if (tombstones.length > MAX_TOMBSTONES) return tampered("too many tombstones");
  const state: OfflineStateRecord = {
    v: RECORD_VERSION,
    receipts: receipts.map(decodeReceipt),
    tombstones: tombstones.map((jti) => text(jti, "a tombstone")),
    high_water: count(parsed.high_water, "high_water"),
    writes: count(parsed.writes, "writes"),
  };
  if (parsed.pending !== undefined && parsed.pending !== null) state.pending = decodePending(parsed.pending);
  if (parsed.installed !== undefined && parsed.installed !== null) state.installed = decodeInstalled(parsed.installed);
  return state;
}

/** Seals and opens the record under the key derived for one (account, product, machine). */
export class StateSealer {
  readonly #key: Uint8Array;

  constructor(licenseKey: string, accountId: string, productId: string, fingerprint: string) {
    this.#key = deriveOfflineStateKey(licenseKey, accountId, productId, fingerprint);
  }

  /** `nonce ‖ ciphertext ‖ tag` with a fresh random nonce. */
  async seal(state: OfflineStateRecord): Promise<Uint8Array> {
    const { nonce, ciphertextAndTag } = await encryptAesGcm(utf8(JSON.stringify(state)), this.#key, AAD);
    const sealed = new Uint8Array(nonce.length + ciphertextAndTag.length);
    sealed.set(nonce, 0);
    sealed.set(ciphertextAndTag, nonce.length);
    return sealed;
  }

  /** Decrypts and strictly decodes a record. Every failure is `STATE_TAMPERED`. */
  async open(blob: Uint8Array): Promise<OfflineStateRecord> {
    if (blob.length < NONCE_LENGTH + TAG_LENGTH) throw OfflineError.stateTampered("record too short");
    let plain: Uint8Array;
    try {
      plain = await decryptAesGcm(blob.subarray(0, NONCE_LENGTH), blob.subarray(NONCE_LENGTH), this.#key, AAD);
    } catch {
      throw OfflineError.stateTampered("the record does not open");
    }
    return decodeState(plain);
  }
}
