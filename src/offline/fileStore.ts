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
 * - Reads are capped at 2 MiB and judged on the opened handle only (`O_NOFOLLOW`
 *   and `O_NONBLOCK`, then `fstat` of the handle), so a file a concurrent store
 *   renames over the path is not mistaken for tampering. A file that is
 *   oversize, not a regular file or a symlink is `STATE_TAMPERED`; a directory
 *   or other non-regular entry at the path is never deleted, and `store` names
 *   the path and asks for its removal.
 */

import type { Stats } from "node:fs";
import { OfflineError } from "./errors.js";
import type { OfflineNodeRuntime } from "./nodeFs.js";

/**
 * The one file of the backend. Each SDK names its own, because the sealed
 * layout is that SDK's own: two SDKs sharing a directory would otherwise open
 * each other's record and report it as tampered.
 */
export const STATE_FILE_NAME = "offline-state-js-v1.bin";
/** Reads are capped here: a sealed record is a few KB, so more is not one. */
export const MAX_STATE_FILE_BYTES = 2 * 1024 * 1024;
/** A leftover temp file must be at least this old (seconds) to be swept. */
export const STALE_TEMP_AGE_SECS = 60;
/** How often, and how long apart, a transient rename failure is retried. */
export const RENAME_ATTEMPTS = 5;
export const RENAME_RETRY_DELAY_MS = 50;
/** The advisory lock file next to the record, and how it is waited for and broken. */
export const LOCK_FILE_NAME = "offline-state.lock";
export const LOCK_TIMEOUT_MS = 10_000;
export const LOCK_POLL_MS = 25;
/** A lock this old belongs to a process that died holding it. Holders keep it for milliseconds. */
export const LOCK_STALE_MS = 30_000;

const TEMP_PREFIX = ".state-";
const TEMP_SUFFIX = ".tmp";
const TRANSIENT_WINDOWS_CODES = new Set(["EPERM", "EACCES", "EBUSY"]);

/** Seams a test replaces; production uses the defaults. */
export interface FileStoreHooks {
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  /** Runs right after `load` opened the file, where a test swaps it for a concurrent store's. */
  afterOpen?: () => void;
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
    // Absolute from here on, so a later chdir cannot move the record.
    this.#dir = runtime.path.resolve(dir);
    this.#file = runtime.path.join(this.#dir, STATE_FILE_NAME);
    this.#hooks = hooks;
  }

  /** The record file's path (for messages). */
  get path(): string {
    return this.#file;
  }

  load(): Uint8Array | undefined {
    const { fs, platform } = this.#runtime;
    // Without O_NOFOLLOW (Windows) a link is spotted by a separate check; it is the only use of lstat here.
    if (fs.constants.O_NOFOLLOW === undefined && platform === "win32" && this.#isSymlink()) {
      throw OfflineError.stateTampered("the state file is a symbolic link");
    }
    let fd: number;
    try {
      // No-follow, and non-blocking where the platform has it, so a FIFO placed at the path cannot hang a caller.
      fd = fs.openSync(
        this.#file,
        fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0),
      );
    } catch (error) {
      const code = errnoCode(error);
      if (code === "ENOENT" || code === "ENOTDIR") return undefined;
      // An open error alone proves nothing (a flaky FUSE or network mount fails opens at random):
      // only an lstat that sees a link or a directory makes it tampering, which would trigger the
      // activate recovery that overwrites the record.
      if (code === "ELOOP" || code === "EISDIR") {
        const kind = this.#entryKind();
        if (kind === "link") throw OfflineError.stateTampered("the state file is a symbolic link");
        if (kind === "directory") throw OfflineError.stateTampered("the state file is a directory");
      }
      throw OfflineError.backend("could not read the state file", error);
    }
    this.#hooks.afterOpen?.();
    try {
      // Every check is on the opened handle: a store that renames a new record over the path in the
      // meantime is a legitimate writer, and the handle still reads one complete record.
      const opened = fs.fstatSync(fd);
      if (!opened.isFile()) throw OfflineError.stateTampered("the state file is not a regular file");
      if (opened.size > MAX_STATE_FILE_BYTES) throw OfflineError.stateTampered("the state file is too large");
      return this.#readAll(fd, opened.size);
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

  #entryKind(): "link" | "directory" | "other" {
    try {
      const info = this.#runtime.fs.lstatSync(this.#file);
      return info.isSymbolicLink() ? "link" : info.isDirectory() ? "directory" : "other";
    } catch {
      return "other";
    }
  }

  #isSymlink(): boolean {
    try {
      return this.#runtime.fs.lstatSync(this.#file).isSymbolicLink();
    } catch {
      return false;
    }
  }

  /** Reads the `size` bytes fstat reported, plus one to notice a file that grew; never more than the cap. */
  #readAll(fd: number, size: number): Uint8Array {
    const { fs } = this.#runtime;
    const buffer = new Uint8Array(Math.min(size, MAX_STATE_FILE_BYTES) + 1);
    let length = 0;
    while (length < buffer.length) {
      const read = fs.readSync(fd, buffer, length, buffer.length - length, null);
      if (read === 0) break;
      length += read;
    }
    if (length > MAX_STATE_FILE_BYTES || length > size) throw OfflineError.stateTampered("the state file is too large");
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
      // A link is replaced by the rename, never followed; anything else is not ours to replace.
      if (!existing.isFile() && !existing.isSymbolicLink()) {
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

  /**
   * Runs `task` while holding the exclusive lock file `offline-state.lock`
   * beside the record: created with `O_EXCL`, holding a random token, polled
   * every 25 ms for up to 10 s, taken over when it is older than 30 s (its
   * holder died), and removed afterwards only if it still holds our token. A
   * lock path that is not a regular file is never touched. A stale lock is broken
   * under a guard file, see {@link FileStore.#breakStaleLock}. The state directory
   * must be on a local filesystem: lock ages are file mtimes read against this
   * machine's clock, and a network filesystem with skewed clocks or weak
   * `O_EXCL` semantics can break a live lock or keep a dead one.
   */
  async withLock<T>(task: () => Promise<T>): Promise<T> {
    const { fs, path, platform } = this.#runtime;
    // The wait is timed on a monotonic clock; only a lock's age is read off the wall clock (it is a file mtime).
    const wall = this.#hooks.now ?? Date.now;
    const monotonic = this.#hooks.now ?? (() => performance.now());
    const sleep = this.#hooks.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
    try {
      fs.mkdirSync(this.#dir, { recursive: true, mode: 0o700 });
    } catch (error) {
      throw OfflineError.backend("could not create the state directory", error);
    }
    const lock = path.join(this.#dir, LOCK_FILE_NAME);
    const token = this.#randomSuffix();
    const started = monotonic();
    for (;;) {
      try {
        this.#createLock(lock, token);
        break;
      } catch (error) {
        if (error instanceof OfflineError) throw error;
        const code = errnoCode(error);
        const busy = code === "EEXIST" || (platform === "win32" && TRANSIENT_WINDOWS_CODES.has(code ?? ""));
        if (!busy) throw OfflineError.backend("could not lock the state", error);
      }
      // Checked on every pass, whatever happens below, so no path can loop without a deadline.
      if (monotonic() - started >= LOCK_TIMEOUT_MS) {
        throw OfflineError.backend(`could not lock the state: ${lock} is held by another process; remove it if none is running`);
      }
      let seen: Stats | undefined;
      try {
        seen = fs.lstatSync(lock);
      } catch {
        seen = undefined; // released (or never visible, as on a directory that refuses us): wait, then try again
      }
      if (seen !== undefined && !seen.isFile()) throw OfflineError.backend(`${lock} is not a regular file; remove it and try again`);
      if (seen !== undefined && wall() - seen.mtimeMs > LOCK_STALE_MS && this.#breakStaleLock(lock, seen, wall)) continue;
      await sleep(LOCK_POLL_MS);
    }
    try {
      return await task();
    } finally {
      this.#releaseLock(lock, token);
    }
  }

  /** Removes the lock only if it is still the regular file this call created, read without following a link. */
  #releaseLock(lock: string, token: string): void {
    const { fs } = this.#runtime;
    try {
      const fd = fs.openSync(lock, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
      let mine = false;
      try {
        if (fs.fstatSync(fd).isFile()) {
          const buffer = new Uint8Array(token.length + 1);
          const read = fs.readSync(fd, buffer, 0, buffer.length, null);
          mine = new TextDecoder().decode(buffer.subarray(0, read)) === token;
        }
      } finally {
        fs.closeSync(fd);
      }
      if (mine) fs.unlinkSync(lock);
    } catch {
      // A lock that cannot be removed is broken as stale by the next holder; the work already landed.
    }
  }

  /** Creates the lock file holding `token`; a failed write leaves nothing behind. Throws what the open throws. */
  #createLock(lock: string, token: string): void {
    const { fs } = this.#runtime;
    // O_EXCL already refuses a link at the path; O_NOFOLLOW says so for the platforms that have it.
    const fd = fs.openSync(lock, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW ?? 0), 0o600);
    try {
      if (!fs.fstatSync(fd).isFile()) throw OfflineError.backend(`${lock} is not a regular file; remove it and try again`);
      fs.writeSync(fd, token);
    } catch (error) {
      this.#closeQuietly(fd);
      this.#removeQuietly(lock);
      throw error instanceof OfflineError ? error : OfflineError.backend("could not lock the state", error);
    }
    fs.closeSync(fd);
  }

  /**
   * Breaks the lock `seen` that was judged stale. Breakers are serialised by an
   * `O_EXCL` guard file (`offline-state.lock.break`, which itself is removable once
   * older than {@link LOCK_STALE_MS}: its breaker crashed), and under the guard the
   * lock is looked at again: only the very file that was judged (same inode and
   * mtime) is unlinked. A lock that was replaced meanwhile is a live holder's and
   * is left alone; there is no moment at which the lock path is empty on purpose,
   * so no other waiter can take a lock while this one is being broken. True when
   * the stale lock is gone.
   */
  #breakStaleLock(lock: string, seen: Stats, wall: () => number): boolean {
    const { fs } = this.#runtime;
    const guard = `${lock}.break`;
    try {
      this.#closeQuietly(fs.openSync(guard, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW ?? 0), 0o600));
    } catch {
      this.#removeIfOlderThanStale(guard, wall);
      return false;
    }
    try {
      const now = fs.lstatSync(lock);
      if (!now.isFile() || now.ino !== seen.ino || now.mtimeMs !== seen.mtimeMs) return false;
      fs.unlinkSync(lock);
      return true;
    } catch {
      return false; // gone, or not ours to remove
    } finally {
      this.#removeQuietly(guard);
    }
  }

  /** A guard (or any lock-side file) that outlived {@link LOCK_STALE_MS} belongs to a process that died. */
  #removeIfOlderThanStale(file: string, wall: () => number): void {
    try {
      const info = this.#runtime.fs.lstatSync(file);
      if (info.isFile() && wall() - info.mtimeMs > LOCK_STALE_MS) this.#runtime.fs.unlinkSync(file);
    } catch {
      // Already gone.
    }
  }

  #closeQuietly(fd: number): void {
    try {
      this.#runtime.fs.closeSync(fd);
    } catch {
      // The earlier error is the one to report.
    }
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
