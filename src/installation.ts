/**
 * Installation identity: a random id created once and kept with the
 * application's data, from which a fingerprint is derived, plus the heartbeat
 * sequence the server rolls on every ping.
 *
 * Both live in one opaque blob, so a copy of the application's data carries both
 * and the server can see that two copies are running.
 */

import { sha256 } from "@noble/hashes/sha2.js";

import { InstallationIdentityError, TamgaError } from "./errors.js";
import { withFileLock } from "./internal/fileLock.js";
import { nodeFileSystem } from "./internal/nodeRuntime.js";
import { randomBytes, toHex } from "./internal/randomHex.js";
import type { Machine } from "./models/machine.js";
import type { StateBackend } from "./offline/state.js";

/** `metadata.fingerprint.scheme` of an installation fingerprint. */
export const INSTALLATION_SCHEME = "tamga-install-v1";
/** `metadata.fingerprint.source` of an installation fingerprint. */
export const INSTALLATION_SOURCE = "installation-id";

/**
 * Where the identity blob lives: the offline module's {@link StateBackend}
 * (`load`, `store`, `withLock`). `withLock` is optional only for a storage that
 * a single process uses: processes sharing one record without a working
 * cross-process lock present the same sequence value and are reported as
 * clones. Do not point an {@link InstallationIdentity} and an
 * `OfflineActivator` at the same record.
 */
export type InstallationStorage = StateBackend;

/** A fingerprint derived from an installation id. Pass it to `activateMachine`. */
export class InstallationFingerprint {
  /** 64 lowercase hex characters: the fingerprint sent to the server. */
  readonly value: string;

  constructor(value: string) {
    this.value = value;
  }

  metadata(): { fingerprint: { scheme: string; source: string } } {
    return { fingerprint: { scheme: INSTALLATION_SCHEME, source: INSTALLATION_SOURCE } };
  }
}

/** `lowercase_hex(SHA-256("tamga-install-v1:" + installationId))`. */
export function installationFingerprint(installationId: string): InstallationFingerprint {
  return new InstallationFingerprint(toHex(sha256(new TextEncoder().encode(`${INSTALLATION_SCHEME}:${installationId}`))));
}

/** The server's verdict on a presented sequence value. */
export type SequenceStatus =
  | "ENROLLED"
  | "OK"
  | "DUPLICATE"
  | "REGRESSED"
  | "UNKNOWN"
  | "RESET"
  | (string & {});

/** The answer to a heartbeat that carried the sequence. */
export interface HeartbeatSequence {
  machine: Machine;
  /** `undefined` when the server answered without a sequence (an older server). */
  sequenceStatus: SequenceStatus | undefined;
}

/** The plaintext of the stored blob. */
export interface InstallationRecord {
  installationId: string;
  sequence: string | null;
}

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const MAX_SEQUENCE_LENGTH = 128;

function newInstallationId(): string {
  const b = randomBytes(16);
  b[6] = ((b[6] as number) & 0x0f) | 0x40;
  b[8] = ((b[8] as number) & 0x3f) | 0x80;
  const hex = toHex(b);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

let bootNonce: string | undefined;

/**
 * Random per process, kept in memory only. A change of boot alone is not a
 * clone signal: the server looks for sequence conflicts, a repeated or older
 * value presented by a boot other than the one that advanced it.
 */
export function processBootNonce(): string {
  bootNonce ??= toHex(randomBytes(16));
  return bootNonce;
}

export function isSequenceValue(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= MAX_SEQUENCE_LENGTH;
}

function decode(data: Uint8Array): InstallationRecord {
  const corrupt = () =>
    new InstallationIdentityError(
      "corrupt",
      "the stored installation identity is not readable; restore it, or delete it to create a new identity (a new machine to the server)",
    );
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(data));
  } catch {
    throw corrupt();
  }
  const record = parsed as { v?: unknown; installation_id?: unknown; sequence?: unknown } | null;
  if (
    record === null ||
    typeof record !== "object" ||
    record.v !== 1 ||
    typeof record.installation_id !== "string" ||
    !UUID_V4.test(record.installation_id) ||
    !(record.sequence === null || isSequenceValue(record.sequence))
  ) {
    throw corrupt();
  }
  return { installationId: record.installation_id, sequence: record.sequence };
}

function encode(record: InstallationRecord): Uint8Array {
  return new TextEncoder().encode(
    JSON.stringify({ v: 1, installation_id: record.installationId, sequence: record.sequence }),
  );
}

/**
 * One plain file, written atomically with mode 0600, with a lock file beside it
 * that serialises processes. Node, Deno and Bun only.
 */
class FileInstallationStorage implements StateBackend {
  /** Set while this object holds the lock. */
  #owned: (() => Promise<boolean>) | undefined;

  constructor(private readonly path: string) {}

  async load(): Promise<Uint8Array | undefined> {
    try {
      return new Uint8Array(await fileSystem().readFile(this.path));
    } catch (error) {
      if ((error as { code?: string }).code === "ENOENT") return undefined;
      throw error;
    }
  }

  withLock<T>(task: () => Promise<T>): Promise<T> {
    return withFileLock(fileSystem(), `${this.path}.lock`, async (owned) => {
      this.#owned = owned;
      try {
        return await task();
      } finally {
        this.#owned = undefined;
      }
    });
  }

  store(data: Uint8Array): Promise<void> {
    return this.write(data, (temp) => fileSystem().rename(temp, this.path));
  }

  /**
   * Writes the first record; `false` when one is already there, which is then
   * left as it is. A volume that cannot hard link (FAT, exFAT, some network
   * shares) gets a check and a rename instead: exclusive only against writers
   * that take the lock.
   */
  async create(data: Uint8Array): Promise<boolean> {
    const fs = fileSystem();
    let created = true;
    await this.write(data, async (temp) => {
      try {
        await fs.link(temp, this.path);
      } catch (error) {
        if ((error as { code?: string }).code === "EEXIST" || (await this.load()) !== undefined) created = false;
        else return fs.rename(temp, this.path);
      }
      await fs.rm(temp, { force: true });
    });
    return created;
  }

  private async write(data: Uint8Array, publish: (temp: string) => Promise<void>): Promise<void> {
    const fs = fileSystem();
    const temp = `${this.path}.${toHex(randomBytes(6))}.tmp`;
    try {
      const handle = await fs.open(temp, "wx", 0o600);
      try {
        await handle.writeFile(data);
        await handle.sync();
      } finally {
        await handle.close();
      }
      if (this.#owned && !(await this.#owned())) {
        throw new TamgaError(`another process took over ${this.path}.lock; nothing was written`);
      }
      await publish(temp);
    } catch (error) {
      await fs.rm(temp, { force: true });
      throw error;
    }
  }
}

function fileSystem() {
  const fs = nodeFileSystem();
  if (fs === undefined) {
    throw new TamgaError("there is no file system in this runtime: pass your own InstallationStorage");
  }
  return fs;
}

/**
 * The identity of one installation of the application.
 *
 * Keep the storage with the application's data (its database, its volume), not
 * with the container: the identity must survive a redeploy, and a copy of the
 * data must carry it. Calls are serialised within this object, and inside
 * `storage.withLock` when the storage has one; a sequenced heartbeat holds that
 * lock from reading the value until the next one is saved. Several processes
 * (cluster workers, a CLI beside a daemon) may share one identity only through
 * such a storage, as {@link InstallationIdentity.fromFile} is.
 */
export class InstallationIdentity {
  #tail: Promise<unknown> = Promise.resolve();
  readonly #storage: InstallationStorage;

  constructor(storage: InstallationStorage) {
    if (typeof storage?.load !== "function" || typeof storage.store !== "function") {
      throw new TamgaError("InstallationIdentity needs a storage with load() and store()");
    }
    this.#storage = storage;
  }

  /**
   * An identity kept in the file `path` (its directory must exist). Node, Deno
   * and Bun; a browser has no durable trusted storage, so pass your own
   * {@link InstallationStorage} to the constructor there.
   */
  static fromFile(path: string): InstallationIdentity {
    fileSystem();
    return new InstallationIdentity(new FileInstallationStorage(path));
  }

  /** The installation id, created and stored on the first call. */
  async id(): Promise<string> {
    return this.exclusive(async (record) => record.installationId);
  }

  /** The fingerprint to activate this installation with. */
  async fingerprint(): Promise<InstallationFingerprint> {
    return installationFingerprint(await this.id());
  }

  /**
   * Runs `task` with the stored record (creating it first if there is none) and
   * `save`, which replaces the record. The process stays alive until it settles,
   * unless `background` is set: a scheduler's wait for the lock must not keep an
   * application from exiting.
   *
   * @internal
   */
  exclusive<T>(
    task: (record: InstallationRecord, save: (next: InstallationRecord) => Promise<void>) => Promise<T>,
    background = false,
  ): Promise<T> {
    const save = async (next: InstallationRecord) => {
      try {
        await this.#storage.store(encode(next));
      } catch (error) {
        throw new InstallationIdentityError("storage", `could not save the installation identity: ${String(error)}`, error);
      }
    };
    const load = async () => {
      try {
        return await this.#storage.load();
      } catch (error) {
        throw new InstallationIdentityError("storage", `could not load the installation identity: ${String(error)}`, error);
      }
    };
    const create = async (): Promise<InstallationRecord> => {
      const record = { installationId: newInstallationId(), sequence: null };
      const storage = this.#storage;
      if (!(storage instanceof FileInstallationStorage)) {
        await save(record);
        return record;
      }
      let created: boolean;
      try {
        created = await storage.create(encode(record));
      } catch (error) {
        throw new InstallationIdentityError("storage", `could not save the installation identity: ${String(error)}`, error);
      }
      if (created) return record;
      const theirs = await load();
      if (theirs === undefined) throw new InstallationIdentityError("storage", "the installation identity vanished");
      return decode(theirs);
    };
    const locked = async () => {
      const data = await load();
      return task(data === undefined || data === null ? await create() : decode(data), save);
    };
    const run = async () => {
      if (!this.#storage.withLock) return locked();
      let entered = false;
      try {
        return await this.#storage.withLock(() => {
          entered = true;
          return locked();
        });
      } catch (error) {
        if (entered || error instanceof InstallationIdentityError) throw error;
        throw new InstallationIdentityError("storage", `could not lock the installation identity: ${String(error)}`, error);
      }
    };
    const result = this.#tail.then(run, run);
    this.#tail = result.catch(() => undefined);
    if (background) return result;
    // The lock's own timers never hold the process, so a direct call does, also while queued.
    const hold = setInterval(() => undefined, 60_000);
    return result.finally(() => clearInterval(hold));
  }
}
