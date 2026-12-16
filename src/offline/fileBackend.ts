/**
 * {@link FileStateBackend}: the default {@link StateBackend}, one sealed file in
 * a directory the application owns. Node.js only (see `nodeFs.ts`).
 */

import { OfflineError } from "./errors.js";
import { FileStore } from "./fileStore.js";
import { offlineNodeRuntime, type OfflineNodeRuntime } from "./nodeFs.js";
import { isCanonicalUuid } from "./encoding.js";
import type { StateBackend } from "./state.js";

/**
 * Keeps the sealed record in one file (`offline-state-js-v1.bin`) in `dir`.
 *
 * A write goes to a temporary file in the same directory, is fsynced and
 * renamed over the record, so an interrupted write leaves the previous record
 * intact; leftover temp files older than a minute are swept on the next write.
 * The file is 0600 and a directory it creates is 0700 (Unix; Windows applies the
 * directory's ACL). A directory that already exists is never re-chmodded: its
 * mode is yours. A directory or other non-regular entry at the state path is
 * damage (`STATE_TAMPERED` on read) that the backend never deletes: a write
 * fails naming the path and asking for its removal. Reads refuse a symbolic
 * link, anything that is not a regular file, and anything over 2 MiB. A symbolic
 * link at the path is replaced by a write (the link itself, never its target), which
 * is how a recovery from one succeeds. Writers coordinate through the lock file
 * `offline-state.lock` beside the record (`withLock`).
 *
 * Only Node.js has this backend. On Deno, Bun and in browsers pass your own
 * {@link StateBackend}. A plain file does not stop someone who can restore an
 * older copy of it: a keychain- or TPM-backed backend does.
 */
export class FileStateBackend implements StateBackend {
  readonly #store: FileStore;

  /**
   * Touches nothing on disk: the directory is created by the first `store`.
   *
   * @throws {OfflineError} `config` when `dir` is empty, or this runtime has no file system.
   */
  constructor(dir: string) {
    const runtime = offlineNodeRuntime();
    if (runtime === undefined) {
      throw OfflineError.config("FileStateBackend needs Node.js; pass your own StateBackend in this runtime");
    }
    this.#store = new FileStore(runtime, dir);
  }

  load(): Promise<Uint8Array | undefined> {
    return Promise.resolve().then(() => this.#store.load());
  }

  store(data: Uint8Array): Promise<void> {
    return this.#store.store(data);
  }

  withLock<T>(task: () => Promise<T>): Promise<T> {
    return this.#store.withLock(task);
  }
}

interface DefaultDirEnv {
  readonly platform: string;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly homedir: () => string;
  readonly path: Pick<OfflineNodeRuntime["path"], "join" | "isAbsolute">;
}

/** {@link defaultOfflineStateDir} with the host spelled out, so every platform is testable anywhere. */
export function defaultOfflineStateDirFor(host: DefaultDirEnv, accountId: string, productId: string): string {
  if (!isCanonicalUuid(accountId) || !isCanonicalUuid(productId)) {
    throw OfflineError.config("account and product ids must be lower-case canonical UUIDs");
  }
  const { platform, env, homedir, path } = host;
  if (platform === "ios" || platform === "android") {
    throw OfflineError.config(`${platform} has no default state directory: pass a StateBackend or a directory`);
  }
  if (platform === "win32") {
    const base = env.LOCALAPPDATA;
    if (base === undefined || base === "") throw OfflineError.config("LOCALAPPDATA is not set: pass a state directory");
    return path.join(base, "tamga", accountId, productId);
  }
  if (platform !== "darwin") {
    const xdg = env.XDG_DATA_HOME;
    if (xdg !== undefined && path.isAbsolute(xdg)) return path.join(xdg, "tamga", accountId, productId);
  }
  let home: string;
  try {
    home = homedir();
  } catch {
    home = "";
  }
  if (home === "") throw OfflineError.config("no home directory: pass a state directory");
  return platform === "darwin"
    ? path.join(home, "Library", "Application Support", "tamga", accountId, productId)
    : path.join(home, ".local", "share", "tamga", accountId, productId);
}

/**
 * Where {@link FileStateBackend} keeps the record when the application names no
 * directory: Linux `$XDG_DATA_HOME/tamga/<account>/<product>` (falling back to
 * `~/.local/share`), macOS `~/Library/Application Support/tamga/…`, Windows
 * `%LOCALAPPDATA%\tamga\…`. There is none on iOS and Android, or outside
 * Node.js: pass a directory (on Android, the app's no-backup files directory,
 * so a backup restore cannot bring an old record back) or a backend.
 */
export function defaultOfflineStateDir(accountId: string, productId: string): string {
  const runtime = offlineNodeRuntime();
  if (runtime === undefined) {
    throw OfflineError.config("there is no default state directory in this runtime: pass a StateBackend");
  }
  return defaultOfflineStateDirFor(
    { platform: runtime.platform, env: runtime.env, homedir: () => runtime.os.homedir(), path: runtime.path },
    accountId,
    productId,
  );
}
