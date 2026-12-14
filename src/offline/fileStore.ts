/**
 * The file-backed store behind {@link import("./fileBackend.js").FileStateBackend},
 * with the host injected so every platform branch is testable on one machine.
 *
 * Guarantees (docs/sdk.md §19.5, Storage):
 *
 * - A write goes to a temporary file in the same directory, is fsynced, and is
 *   renamed over the record, so an interrupted write leaves the previous record
 *   intact. Once the rename landed the record is stored: the directory fsync
 *   after it is best effort and never turns a landed write into an error.
 * - On Windows a rename refused for a moment (a virus scanner or indexer holds
 *   the target) is retried 5 times, 50 ms apart.
 * - Unix: a directory this backend creates is 0700 and the file 0600. A
 *   directory that already exists is never re-chmodded: its mode is the
 *   caller's.
 * - Leftover temp files of this backend that are older than 60 s are swept on
 *   write; nothing else is ever deleted.
 * - Reads are capped at 2 MiB and open with no-follow semantics (`O_NOFOLLOW`,
 *   then the open handle is compared with the `lstat` result). A file that is
 *   oversize, not a regular file or a symlink is `STATE_TAMPERED`; a directory
 *   or other non-regular entry at the path is never deleted, and `store` names
 *   the path and asks for its removal.
 */

import type { Stats } from "node:fs";

import { OfflineError } from "./errors.js";
import type { OfflineNodeRuntime } from "./nodeFs.js";

/** The one file of the backend. */
export const STATE_FILE_NAME = "offline-state.bin";
/** Reads are capped here: a sealed record is a few KB, so more is not one. */
export const MAX_STATE_FILE_BYTES = 2 * 1024 * 1024;
/** A leftover temp file must be at least this old (seconds) to be swept. */
export const STALE_TEMP_AGE_SECS = 60;
/** How often, and how long apart, a transient rename failure is retried. */
export const RENAME_ATTEMPTS = 5;
export const RENAME_RETRY_DELAY_MS = 50;

const TEMP_PREFIX = ".state-";
const TEMP_SUFFIX = ".tmp";
const TRANSIENT_WINDOWS_CODES = new Set(["EPERM", "EACCES", "EBUSY"]);

/** Seams a test replaces; production uses the defaults. */
export interface FileStoreHooks {
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  /** Runs between `load`'s `lstat` and `open`, where a test swaps the file. */
  afterLstat?: () => void;
}

function errnoCode(error: unknown): string | undefined {
  return typeof error === "object" && error !== null ? ((error as { code?: string }).code) : undefined;
}

/** The record file of one directory. */
export class FileStore {
  readonly #runtime: OfflineNodeRuntime;
  readonly #dir: string;
  readonly #file: string;
  readonly #hooks: FileStoreHooks;

  constructor(runtime: OfflineNodeRuntime, dir: string, hooks: FileStoreHooks = {}) {
    if (typeof dir !== "string" || dir.length === 0) throw OfflineError.config("the state directory is empty");
    this.#runtime = runtime;
    this.#dir = dir;
    this.#file = runtime.path.join(dir, STATE_FILE_NAME);
    this.#hooks = hooks;
  }

  /** The record file's path (for messages). */
  get path(): string {
    return this.#file;
  }

  load(): Uint8Array | undefined {
    const { fs } = this.#runtime;
    let before: Stats;
    try {
      before = fs.lstatSync(this.#file);
    } catch (error) {
      const code = errnoCode(error);
      if (code === "ENOENT" || code === "ENOTDIR") return undefined;
      throw OfflineError.backend("could not read the state file", error);
    }
    if (!before.isFile()) throw OfflineError.stateTampered("the state file is not a regular file");
    this.#hooks.afterLstat?.();
    let fd: number;
    try {
      fd = fs.openSync(this.#file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
    } catch (error) {
      if (errnoCode(error) === "ELOOP") throw OfflineError.stateTampered("the state file is a symbolic link");
      throw OfflineError.backend("could not read the state file", error);
    }
    try {
      const opened = fs.fstatSync(fd);
      // The handle must be the very file that was checked, or it is not the state file.
      if (!opened.isFile() || opened.dev !== before.dev || opened.ino !== before.ino) {
        throw OfflineError.stateTampered("the state file changed while it was being read");
      }
      if (opened.size > MAX_STATE_FILE_BYTES) throw OfflineError.stateTampered("the state file is too large");
      return this.#readAll(fd);
    } catch (error) {
      if (error instanceof OfflineError) throw error;
      throw OfflineError.backend("could not read the state file", error);
    } finally {
      try {
        fs.closeSync(fd);
      } catch {
        // A failed close of a read-only handle changes nothing.
      }
    }
  }

  #readAll(fd: number): Uint8Array {
    const { fs } = this.#runtime;
    const buffer = new Uint8Array(MAX_STATE_FILE_BYTES + 1);
    let length = 0;
    while (length < buffer.length) {
      const read = fs.readSync(fd, buffer, length, buffer.length - length, null);
      if (read === 0) break;
      length += read;
    }
    if (length > MAX_STATE_FILE_BYTES) throw OfflineError.stateTampered("the state file is too large");
    return buffer.slice(0, length);
  }

  async store(data: Uint8Array): Promise<void> {
    const { fs, path } = this.#runtime;
    try {
      fs.mkdirSync(this.#dir, { recursive: true, mode: 0o700 });
    } catch (error) {
      throw OfflineError.backend("could not create the state directory", error);
    }
    try {
      const existing = fs.lstatSync(this.#file);
      if (!existing.isFile()) {
        throw OfflineError.backend(`${this.#file} is not a regular file; remove it and try again`);
      }
    } catch (error) {
      if (error instanceof OfflineError) throw error;
      const code = errnoCode(error);
      if (code !== "ENOENT") throw OfflineError.backend("could not inspect the state file", error);
    }
    this.#sweepStaleTemps();
    const temp = path.join(this.#dir, `${TEMP_PREFIX}${this.#randomSuffix()}${TEMP_SUFFIX}`);
    this.#writeTemp(temp, data);
    try {
      await this.#renameWithRetry(temp);
    } catch (error) {
      this.#removeQuietly(temp);
      throw OfflineError.backend("could not replace the state file", error);
    }
    this.#syncDirectoryBestEffort();
  }

  #randomSuffix(): string {
    return Array.from(globalThis.crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  #writeTemp(temp: string, data: Uint8Array): void {
    const { fs } = this.#runtime;
    let fd: number;
    try {
      fd = fs.openSync(temp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
    } catch (error) {
      throw OfflineError.backend("could not create a temporary state file", error);
    }
    try {
      let written = 0;
      while (written < data.length) written += fs.writeSync(fd, data, written, data.length - written);
      fs.fsyncSync(fd);
    } catch (error) {
      try {
        fs.closeSync(fd);
      } catch {
        // The write already failed; its error is the one to report.
      }
      this.#removeQuietly(temp);
      throw OfflineError.backend("could not write the state file", error);
    }
    try {
      fs.closeSync(fd);
    } catch (error) {
      this.#removeQuietly(temp);
      throw OfflineError.backend("could not write the state file", error);
    }
  }

  async #renameWithRetry(temp: string): Promise<void> {
    const { fs, platform } = this.#runtime;
    const sleep = this.#hooks.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
    for (let attempt = 1; ; attempt++) {
      try {
        fs.renameSync(temp, this.#file);
        return;
      } catch (error) {
        const transient = platform === "win32" && TRANSIENT_WINDOWS_CODES.has(errnoCode(error) ?? "");
        if (!transient || attempt >= RENAME_ATTEMPTS) throw error;
        await sleep(RENAME_RETRY_DELAY_MS);
      }
    }
  }

  /** Flushes the rename itself where a directory can be opened and synced; Windows cannot. */
  #syncDirectoryBestEffort(): void {
    const { fs, platform } = this.#runtime;
    if (platform === "win32") return;
    try {
      const fd = fs.openSync(this.#dir, fs.constants.O_RDONLY);
      try {
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
    } catch {
      // Best effort by contract: the record is already stored once the rename landed.
    }
  }

  /** Removes this backend's temp files that a crashed write left behind. Failures are ignored. */
  #sweepStaleTemps(): void {
    const { fs, path } = this.#runtime;
    const now = (this.#hooks.now ?? Date.now)();
    let names: string[];
    try {
      names = fs.readdirSync(this.#dir);
    } catch {
      return;
    }
    for (const name of names) {
      if (!name.startsWith(TEMP_PREFIX) || !name.endsWith(TEMP_SUFFIX)) continue;
      const full = path.join(this.#dir, name);
      try {
        const info = fs.lstatSync(full);
        if (!info.isFile() || now - info.mtimeMs < STALE_TEMP_AGE_SECS * 1000) continue;
        fs.unlinkSync(full);
      } catch {
        // A leftover is clutter, never a wrong record.
      }
    }
  }

  #removeQuietly(file: string): void {
    try {
      this.#runtime.fs.unlinkSync(file);
    } catch {
      // Nothing more to do for a temp file that is already gone.
    }
  }
}
