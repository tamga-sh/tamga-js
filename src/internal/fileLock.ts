/**
 * A cross-process lock file for the installation identity. The holder refreshes
 * the file's mtime, so a lock held across a slow request stays alive and a lock
 * left by a dead process is taken over. Local file systems only.
 */

import type * as NodeFsPromises from "node:fs/promises";

import { InstallationIdentityError } from "../errors.js";
import { randomBytes, toHex } from "./randomHex.js";

export interface FileLockTimings {
  /** Longest wait for another holder. */
  timeoutMs: number;
  /** A lock not refreshed for this long belongs to a dead process. */
  staleMs: number;
  refreshMs: number;
  pollMs: number;
}

export const FILE_LOCK_TIMINGS: FileLockTimings = { timeoutMs: 120_000, staleMs: 30_000, refreshMs: 2_000, pollMs: 50 };

const BUSY_ON_WINDOWS = new Set(["EPERM", "EACCES", "EBUSY"]);

function errorCode(error: unknown): string {
  return (error as { code?: string } | null)?.code ?? "";
}

const failed = (message: string, cause?: unknown) => new InstallationIdentityError("storage", message, cause);

/** A waiter or a refresh must not keep the process alive on its own. */
function unref<T>(timer: T): T {
  (timer as { unref?: () => void }).unref?.();
  return timer;
}

/**
 * Runs `task` while this caller alone holds `lock`. A holder suspended for
 * longer than `staleMs` is taken over, so `task` asks `owned()` before it writes.
 */
export async function withFileLock<T>(
  fs: typeof NodeFsPromises,
  lock: string,
  task: (owned: () => Promise<boolean>) => Promise<T>,
  timings: FileLockTimings = FILE_LOCK_TIMINGS,
): Promise<T> {
  const token = toHex(randomBytes(8));
  const windows = (globalThis as { process?: { platform?: string } }).process?.platform === "win32";
  const started = Date.now();
  for (;;) {
    try {
      await fs.writeFile(lock, token, { flag: "wx", mode: 0o600 });
      break;
    } catch (error) {
      const code = errorCode(error);
      if (code !== "EEXIST" && !(windows && BUSY_ON_WINDOWS.has(code))) {
        throw failed(`could not create the lock ${lock}: ${String(error)}`, error);
      }
    }
    if (Date.now() - started >= timings.timeoutMs) {
      throw failed(`${lock} is held by another process; remove it if none is running`);
    }
    await breakIfStale(fs, lock, timings.staleMs);
    await new Promise((resolve) => unref(setTimeout(resolve, timings.pollMs)));
  }
  const refresh = unref(
    setInterval(() => {
      const now = new Date();
      // A missed refresh only matters if they all fail, and then the lock ages out.
      fs.utimes(lock, now, now).catch(() => undefined);
    }, timings.refreshMs),
  );
  try {
    return await task(() => holds(fs, lock, token));
  } finally {
    clearInterval(refresh);
    await release(fs, lock, token);
  }
}

async function holds(fs: typeof NodeFsPromises, lock: string, token: string): Promise<boolean> {
  try {
    return new TextDecoder().decode(await fs.readFile(lock)) === token;
  } catch {
    return false;
  }
}

async function release(fs: typeof NodeFsPromises, lock: string, token: string): Promise<void> {
  try {
    if (await holds(fs, lock, token)) await fs.rm(lock, { force: true });
  } catch {
    // A lock that cannot be removed goes stale and is taken over; the work has already landed.
  }
}

/** Breakers are serialised by a guard file, so only the very lock judged stale is removed. */
async function breakIfStale(fs: typeof NodeFsPromises, lock: string, staleMs: number): Promise<void> {
  const age = async (file: string) => {
    try {
      return await fs.lstat(file);
    } catch {
      return undefined;
    }
  };
  const seen = await age(lock);
  if (seen === undefined) return;
  if (!seen.isFile()) throw failed(`${lock} is not a regular file; remove it and try again`);
  if (Date.now() - seen.mtimeMs <= staleMs) return;
  const guard = `${lock}.break`;
  try {
    await fs.writeFile(guard, "", { flag: "wx", mode: 0o600 });
  } catch {
    const old = await age(guard);
    if (old !== undefined && Date.now() - old.mtimeMs > staleMs) await fs.rm(guard, { force: true });
    return;
  }
  try {
    const now = await age(lock);
    if (now !== undefined && now.ino === seen.ino && now.mtimeMs === seen.mtimeMs) await fs.rm(lock, { force: true });
  } finally {
    await fs.rm(guard, { force: true });
  }
}
