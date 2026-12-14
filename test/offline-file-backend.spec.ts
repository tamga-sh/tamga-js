import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { OfflineError } from "../src/offline/errors.js";
import { defaultOfflineStateDirFor, FileStateBackend } from "../src/offline/fileBackend.js";
import {
  FileStore,
  LOCK_FILE_NAME,
  LOCK_POLL_MS,
  LOCK_STALE_MS,
  LOCK_TIMEOUT_MS,
  MAX_STATE_FILE_BYTES,
  RENAME_ATTEMPTS,
  RENAME_RETRY_DELAY_MS,
  STATE_FILE_NAME,
} from "../src/offline/fileStore.js";
import type { OfflineNodeRuntime } from "../src/offline/nodeFs.js";

const posix = process.platform !== "win32";
const ACCOUNT = "01936f3e-0000-7000-8000-00000000a001";
const PRODUCT = "01936f3e-0000-7000-8000-00000000d001";

let root: string;

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "tamga-offline-"));
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

function runtime(overrides: Partial<OfflineNodeRuntime> = {}): OfflineNodeRuntime {
  return { fs, path, os, platform: process.platform, env: process.env, ...overrides };
}

function errno(code: string): NodeJS.ErrnoException {
  return Object.assign(new Error(code), { code });
}

async function failure(promise: Promise<unknown>): Promise<OfflineError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(OfflineError);
    return error as OfflineError;
  }
  throw new Error("expected a rejection");
}

function codeOf(action: () => unknown): string | undefined {
  try {
    action();
  } catch (error) {
    return (error as OfflineError).code;
  }
  return "no error";
}

describe("FileStateBackend", () => {
  it("loads nothing before the first store and creates nothing on construction", async () => {
    const dir = path.join(root, "state");
    const backend = new FileStateBackend(dir);
    expect(await backend.load()).toBeUndefined();
    expect(fs.existsSync(dir)).toBe(false);
  });

  it("stores and loads bytes, replacing the previous record", async () => {
    const backend = new FileStateBackend(path.join(root, "a", "b"));
    await backend.store(Uint8Array.from([1, 2, 3]));
    await backend.store(Uint8Array.from([4, 5]));
    expect(await backend.load()).toEqual(Uint8Array.from([4, 5]));
  });

  it("keeps an empty record apart from a missing one", async () => {
    const backend = new FileStateBackend(root);
    await backend.store(new Uint8Array(0));
    expect(await backend.load()).toEqual(new Uint8Array(0));
  });

  it("refuses an empty directory", () => {
    expect(() => new FileStateBackend("")).toThrow(OfflineError);
  });

  it.runIf(posix)("creates the directory 0700 and the file 0600", async () => {
    const dir = path.join(root, "x", "y");
    await new FileStateBackend(dir).store(Uint8Array.from([1]));
    expect(fs.statSync(dir).mode & 0o777).toBe(0o700);
    expect(fs.statSync(path.join(dir, STATE_FILE_NAME)).mode & 0o777).toBe(0o600);
  });

  it.runIf(posix)("does not re-chmod a directory that already exists", async () => {
    fs.chmodSync(root, 0o750);
    await new FileStateBackend(root).store(Uint8Array.from([1]));
    expect(fs.statSync(root).mode & 0o777).toBe(0o750);
  });

  it("leaves no temporary file behind after a write", async () => {
    await new FileStateBackend(root).store(Uint8Array.from([1]));
    expect(fs.readdirSync(root)).toEqual([STATE_FILE_NAME]);
  });

  it("names its file for this SDK, so two SDKs in one directory never read each other's record (A43)", async () => {
    expect(STATE_FILE_NAME).toBe("offline-state-js-v1.bin");
    await new FileStateBackend(root).store(Uint8Array.from([1]));
    expect(fs.readdirSync(root)).toEqual(["offline-state-js-v1.bin"]);
  });

  it("does not read another SDK's record that lies in the same directory (A43)", async () => {
    fs.writeFileSync(path.join(root, "offline-state-rust-v1.bin"), Buffer.from([7, 7, 7]));
    expect(await new FileStateBackend(root).load()).toBeUndefined();
  });
});

describe("hostile entries at the state path", () => {
  it.runIf(posix)("reports a symbolic link as STATE_TAMPERED and never follows it", async () => {
    const secret = path.join(root, "secret");
    fs.writeFileSync(secret, "do not read");
    fs.symlinkSync(secret, path.join(root, STATE_FILE_NAME));
    expect((await failure(new FileStateBackend(root).load())).code).toBe("STATE_TAMPERED");
    expect(fs.readFileSync(secret, "utf8")).toBe("do not read");
  });

  it.runIf(posix)("reports a dangling symbolic link as STATE_TAMPERED", async () => {
    fs.symlinkSync(path.join(root, "nowhere"), path.join(root, STATE_FILE_NAME));
    expect((await failure(new FileStateBackend(root).load())).code).toBe("STATE_TAMPERED");
  });

  it("reports a directory as STATE_TAMPERED on load", async () => {
    fs.mkdirSync(path.join(root, STATE_FILE_NAME));
    expect((await failure(new FileStateBackend(root).load())).code).toBe("STATE_TAMPERED");
  });

  it("fails a store over a directory, names the path, asks for its removal and never deletes it", async () => {
    const entry = path.join(root, STATE_FILE_NAME);
    fs.mkdirSync(entry);
    fs.writeFileSync(path.join(entry, "keep"), "x");
    const error = await failure(new FileStateBackend(root).store(Uint8Array.from([1])));
    expect(error.code).not.toBe("STATE_TAMPERED");
    expect(error.message).toContain(entry);
    expect(error.message).toMatch(/remove/i);
    expect(fs.readFileSync(path.join(entry, "keep"), "utf8")).toBe("x");
  });

  it("reports an oversize file as STATE_TAMPERED without reading it into memory", async () => {
    fs.writeFileSync(path.join(root, STATE_FILE_NAME), Buffer.alloc(MAX_STATE_FILE_BYTES + 1));
    expect((await failure(new FileStateBackend(root).load())).code).toBe("STATE_TAMPERED");
  });

  it("accepts a file of exactly the cap", async () => {
    fs.writeFileSync(path.join(root, STATE_FILE_NAME), Buffer.alloc(MAX_STATE_FILE_BYTES, 7));
    expect((await new FileStateBackend(root).load())?.length).toBe(MAX_STATE_FILE_BYTES);
  });

  it.runIf(posix)("does not call a file replaced by a concurrent store tampering (A22): the opened handle is what counts", () => {
    const file = path.join(root, STATE_FILE_NAME);
    fs.writeFileSync(file, "genuine");
    const elsewhere = path.join(root, "other");
    fs.writeFileSync(elsewhere, "swapped");
    const store = new FileStore(runtime(), root, {
      afterOpen: () => {
        if (fs.existsSync(elsewhere)) fs.renameSync(elsewhere, file);
      },
    });
    expect(Buffer.from(store.load() as Uint8Array).toString()).toBe("genuine");
    expect(Buffer.from(store.load() as Uint8Array).toString()).toBe("swapped");
  });

  it.runIf(posix)("reports a FIFO as STATE_TAMPERED without blocking on it", () => {
    const fifo = path.join(root, STATE_FILE_NAME);
    const made = spawnSync("mkfifo", [fifo]);
    expect(made.status).toBe(0);
    expect(codeOf(() => new FileStore(runtime(), root).load())).toBe("STATE_TAMPERED");
  });

  it.runIf(posix)("spots a link by lstat where the platform has no O_NOFOLLOW (Windows)", () => {
    fs.writeFileSync(path.join(root, "secret"), "x");
    fs.symlinkSync(path.join(root, "secret"), path.join(root, STATE_FILE_NAME));
    const windows = { ...fs, constants: { ...fs.constants, O_NOFOLLOW: undefined } } as unknown as typeof fs;
    expect(codeOf(() => new FileStore(runtime({ fs: windows, platform: "win32" }), root).load())).toBe("STATE_TAMPERED");
    expect(new FileStore(runtime({ fs: windows, platform: "win32" }), path.join(root, "empty")).load()).toBeUndefined();
  });

  it("maps EISDIR from the open to STATE_TAMPERED and any other open failure to a backend error", () => {
    const failing = (code: string): typeof fs =>
      ({ ...fs, openSync: () => { throw errno(code); } }) as unknown as typeof fs;
    fs.mkdirSync(path.join(root, STATE_FILE_NAME)); // EISDIR is tampering only because lstat sees a directory (A30b)
    expect(codeOf(() => new FileStore(runtime({ fs: failing("EISDIR") }), root).load())).toBe("STATE_TAMPERED");
    fs.rmdirSync(path.join(root, STATE_FILE_NAME));
    expect(() => new FileStore(runtime({ fs: failing("EACCES") }), root).load()).toThrow(/could not read/);
  });

  it("reports a parent that is a file as missing, not as damage", () => {
    const blocker = path.join(root, "file");
    fs.writeFileSync(blocker, "x");
    expect(new FileStore(runtime(), path.join(blocker, "sub")).load()).toBeUndefined();
  });
});

describe("a symbolic link or special file at the state path on store (A30)", () => {
  it.runIf(posix)("replaces a symbolic link itself, never following it, so recovery works", async () => {
    const target = path.join(root, "target");
    fs.writeFileSync(target, "precious");
    const entry = path.join(root, STATE_FILE_NAME);
    fs.symlinkSync(target, entry);
    const backend = new FileStateBackend(root);
    expect((await failure(backend.load())).code).toBe("STATE_TAMPERED");
    await backend.store(Uint8Array.from([7, 7]));
    expect(fs.lstatSync(entry).isFile()).toBe(true);
    expect(fs.readFileSync(target, "utf8")).toBe("precious");
    expect(await backend.load()).toEqual(Uint8Array.from([7, 7]));
  });

  it.runIf(posix)("replaces a dangling link as well", async () => {
    fs.symlinkSync(path.join(root, "nowhere"), path.join(root, STATE_FILE_NAME));
    await new FileStateBackend(root).store(Uint8Array.from([1]));
    expect(fs.existsSync(path.join(root, "nowhere"))).toBe(false);
    expect(fs.lstatSync(path.join(root, STATE_FILE_NAME)).isFile()).toBe(true);
  });

  it.runIf(posix)("refuses a FIFO, names its path and never deletes it", async () => {
    const fifo = path.join(root, STATE_FILE_NAME);
    expect(spawnSync("mkfifo", [fifo]).status).toBe(0);
    const error = await failure(new FileStateBackend(root).store(Uint8Array.from([1])));
    expect(error.message).toContain(fifo);
    expect(fs.lstatSync(fifo).isFIFO()).toBe(true);
  });
});

describe("the state directory is absolute (A32)", () => {
  it("resolves a relative directory when the backend is built", () => {
    const store = new FileStore(runtime(), path.join("relative", "dir"));
    expect(path.isAbsolute(store.path)).toBe(true);
    expect(store.path).toBe(path.resolve("relative", "dir", STATE_FILE_NAME));
  });
});

describe("the advisory lock (A27)", () => {
  const lockPath = (): string => path.join(root, LOCK_FILE_NAME);

  it("is held for the task and gone afterwards, also when the task fails", async () => {
    const store = new FileStore(runtime(), root);
    await store.withLock(async () => {
      expect(fs.statSync(lockPath()).isFile()).toBe(true);
    });
    expect(fs.existsSync(lockPath())).toBe(false);
    await expect(store.withLock(() => Promise.reject(new Error("boom")))).rejects.toThrow("boom");
    expect(fs.existsSync(lockPath())).toBe(false);
  });

  it("creates the directory 0700 when it is the first thing to be asked", async () => {
    const dir = path.join(root, "fresh");
    await new FileStore(runtime(), dir).withLock(async () => undefined);
    expect(fs.statSync(dir).isDirectory()).toBe(true);
  });

  it("excludes a second holder: two stores never run their tasks at the same time", async () => {
    const a = new FileStore(runtime(), root);
    const b = new FileStore(runtime(), root);
    let inside = 0;
    let overlap = false;
    const task = async (): Promise<void> => {
      inside += 1;
      if (inside > 1) overlap = true;
      await new Promise((resolve) => setTimeout(resolve, 20));
      inside -= 1;
    };
    await Promise.all([a.withLock(task), b.withLock(task), a.withLock(task), b.withLock(task)]);
    expect(overlap).toBe(false);
  });

  it("waits for a foreign lock, polling, and gives up with a backend error that names the file", async () => {
    fs.writeFileSync(lockPath(), "someone-else");
    let now = Date.now();
    const sleeps: number[] = [];
    const store = new FileStore(runtime(), root, {
      now: () => now,
      sleep: (ms) => {
        sleeps.push(ms);
        now += ms;
        return Promise.resolve();
      },
    });
    const error = await failure(store.withLock(async () => undefined));
    expect(error.message).toContain(lockPath());
    expect(sleeps.every((ms) => ms === LOCK_POLL_MS)).toBe(true);
    expect(sleeps.length * LOCK_POLL_MS).toBeGreaterThanOrEqual(LOCK_TIMEOUT_MS - LOCK_POLL_MS);
    expect(fs.readFileSync(lockPath(), "utf8")).toBe("someone-else");
  });

  it("takes over a lock that is older than the stale limit", async () => {
    fs.writeFileSync(lockPath(), "crashed");
    const old = new Date(Date.now() - LOCK_STALE_MS - 1000);
    fs.utimesSync(lockPath(), old, old);
    let ran = false;
    await new FileStore(runtime(), root).withLock(async () => {
      ran = true;
    });
    expect(ran).toBe(true);
    expect(fs.existsSync(lockPath())).toBe(false);
  });

  it("does not remove a lock that another holder took after ours was broken", async () => {
    const store = new FileStore(runtime(), root);
    await store.withLock(async () => {
      fs.rmSync(lockPath());
      fs.writeFileSync(lockPath(), "the-new-holder");
    });
    expect(fs.readFileSync(lockPath(), "utf8")).toBe("the-new-holder");
  });

  it("refuses a lock path that is a directory, and never deletes it", async () => {
    fs.mkdirSync(lockPath());
    const error = await failure(new FileStore(runtime(), root).withLock(async () => undefined));
    expect(error.message).toContain(lockPath());
    expect(fs.statSync(lockPath()).isDirectory()).toBe(true);
  });

  it("is exposed by FileStateBackend", async () => {
    let ran = false;
    await new FileStateBackend(root).withLock(async () => {
      ran = true;
    });
    expect(ran).toBe(true);
  });

  it("never turns a failed unlock into an error", async () => {
    const wrapped = { ...fs, unlinkSync: () => { throw errno("EBUSY"); } } as unknown as typeof fs;
    await expect(new FileStore(runtime({ fs: wrapped }), root).withLock(async () => 5)).resolves.toBe(5);
  });
});

describe("temporary files", () => {
  const stale = (name: string, ageSeconds: number): string => {
    const file = path.join(root, name);
    fs.writeFileSync(file, "leftover");
    const when = new Date(Date.now() - ageSeconds * 1000);
    fs.utimesSync(file, when, when);
    return file;
  };

  it("sweeps this backend's own temp files older than 60 s, and only those", async () => {
    const old = stale(".state-deadbeef.tmp", 120);
    const young = stale(".state-cafe0000.tmp", 5);
    const foreign = stale("unrelated.tmp", 3600);
    const other = stale(".state-notours.bak", 3600);
    await new FileStateBackend(root).store(Uint8Array.from([1]));
    expect(fs.existsSync(old)).toBe(false);
    expect(fs.existsSync(young)).toBe(true);
    expect(fs.existsSync(foreign)).toBe(true);
    expect(fs.existsSync(other)).toBe(true);
  });

  it.runIf(posix)("never deletes a directory that looks like a temp file", async () => {
    const dir = path.join(root, ".state-aaaa.tmp");
    fs.mkdirSync(dir);
    const when = new Date(Date.now() - 3600_000);
    fs.utimesSync(dir, when, when);
    await new FileStateBackend(root).store(Uint8Array.from([1]));
    expect(fs.existsSync(dir)).toBe(true);
  });

  it("removes its own temp file when the rename fails, and reports a backend error", async () => {
    const failing = { ...fs, renameSync: () => { throw errno("EXDEV"); } } as unknown as typeof fs;
    const store = new FileStore(runtime({ fs: failing }), root);
    const error = await failure(store.store(Uint8Array.from([1])));
    expect(error.code).not.toBe("STATE_TAMPERED");
    expect(fs.readdirSync(root)).toEqual([]);
  });
});

describe("the rename on Windows", () => {
  function flaky(failures: number, code: string): { runtime: OfflineNodeRuntime; calls: () => number } {
    let calls = 0;
    const wrapped = {
      ...fs,
      renameSync: (from: string, to: string) => {
        calls += 1;
        if (calls <= failures) throw errno(code);
        fs.renameSync(from, to);
      },
    } as unknown as typeof fs;
    return { runtime: runtime({ fs: wrapped, platform: "win32" }), calls: () => calls };
  }

  it.each(["EPERM", "EBUSY", "EACCES"])("retries %s and lands the write", async (code) => {
    const { runtime: rt, calls } = flaky(RENAME_ATTEMPTS - 1, code);
    const sleep = vi.fn(() => Promise.resolve());
    await new FileStore(rt, root, { sleep }).store(Uint8Array.from([9]));
    expect(calls()).toBe(RENAME_ATTEMPTS);
    expect(sleep).toHaveBeenCalledTimes(RENAME_ATTEMPTS - 1);
    expect(sleep).toHaveBeenCalledWith(RENAME_RETRY_DELAY_MS);
    expect(fs.readFileSync(path.join(root, STATE_FILE_NAME))).toEqual(Buffer.from([9]));
  });

  it("gives up after 5 attempts and removes the temp file", async () => {
    const { runtime: rt, calls } = flaky(100, "EPERM");
    const error = await failure(new FileStore(rt, root, { sleep: () => Promise.resolve() }).store(Uint8Array.from([9])));
    expect(calls()).toBe(RENAME_ATTEMPTS);
    expect(error.message).toMatch(/replace the state file/);
    expect(fs.readdirSync(root)).toEqual([]);
  });

  it("does not retry other errors", async () => {
    const { runtime: rt, calls } = flaky(100, "ENOSPC");
    await failure(new FileStore(rt, root, { sleep: () => Promise.resolve() }).store(Uint8Array.from([9])));
    expect(calls()).toBe(1);
  });

  it("does not retry on another platform", async () => {
    const { runtime: rt, calls } = flaky(100, "EPERM");
    await failure(new FileStore({ ...rt, platform: "linux" }, root, { sleep: () => Promise.resolve() }).store(Uint8Array.from([9])));
    expect(calls()).toBe(1);
  });
});

describe("the directory fsync", () => {
  it("never turns a landed write into an error", async () => {
    const wrapped = {
      ...fs,
      openSync: (target: string, flags: number, mode?: number) => {
        if (target === root && flags === fs.constants.O_RDONLY) throw errno("EACCES");
        return fs.openSync(target, flags, mode);
      },
    } as unknown as typeof fs;
    await new FileStore(runtime({ fs: wrapped }), root).store(Uint8Array.from([3]));
    expect(fs.readFileSync(path.join(root, STATE_FILE_NAME))).toEqual(Buffer.from([3]));
  });

  it("is skipped on Windows", async () => {
    const opened: string[] = [];
    const wrapped = {
      ...fs,
      openSync: (target: string, flags: number, mode?: number) => {
        opened.push(target);
        return fs.openSync(target, flags, mode);
      },
    } as unknown as typeof fs;
    await new FileStore(runtime({ fs: wrapped, platform: "win32" }), root, { sleep: () => Promise.resolve() }).store(Uint8Array.from([3]));
    expect(opened).not.toContain(root);
  });
});

describe("a write that fails halfway", () => {
  it("leaves the previous record intact and no temp file", async () => {
    const store = new FileStore(runtime(), root);
    await store.store(Uint8Array.from([1, 1, 1]));
    const wrapped = {
      ...fs,
      fsyncSync: () => {
        throw errno("EIO");
      },
    } as unknown as typeof fs;
    const broken = new FileStore(runtime({ fs: wrapped }), root);
    expect((await failure(broken.store(Uint8Array.from([2, 2])))).message).toMatch(/write the state file/);
    expect(store.load()).toEqual(Uint8Array.from([1, 1, 1]));
    expect(fs.readdirSync(root)).toEqual([STATE_FILE_NAME]);
  });
});

describe("the default state directory", () => {
  const host = (platform: string, env: Record<string, string>, home = "/home/u"): Parameters<typeof defaultOfflineStateDirFor>[0] => ({
    platform,
    env,
    homedir: () => home,
    path: platform === "win32" ? path.win32 : path.posix,
  });

  it("is $XDG_DATA_HOME/tamga/<account>/<product> on Linux", () => {
    expect(defaultOfflineStateDirFor(host("linux", { XDG_DATA_HOME: "/data" }), ACCOUNT, PRODUCT)).toBe(`/data/tamga/${ACCOUNT}/${PRODUCT}`);
  });

  it("falls back to ~/.local/share on Linux, also for a relative XDG_DATA_HOME", () => {
    expect(defaultOfflineStateDirFor(host("linux", {}), ACCOUNT, PRODUCT)).toBe(`/home/u/.local/share/tamga/${ACCOUNT}/${PRODUCT}`);
    expect(defaultOfflineStateDirFor(host("linux", { XDG_DATA_HOME: "relative" }), ACCOUNT, PRODUCT)).toBe(
      `/home/u/.local/share/tamga/${ACCOUNT}/${PRODUCT}`,
    );
  });

  it("is ~/Library/Application Support/tamga/... on macOS, whatever XDG says", () => {
    expect(defaultOfflineStateDirFor(host("darwin", { XDG_DATA_HOME: "/data" }), ACCOUNT, PRODUCT)).toBe(
      `/home/u/Library/Application Support/tamga/${ACCOUNT}/${PRODUCT}`,
    );
  });

  it("is %LOCALAPPDATA%\\tamga\\... on Windows and needs LOCALAPPDATA", () => {
    expect(defaultOfflineStateDirFor(host("win32", { LOCALAPPDATA: "C:\\Users\\u\\AppData\\Local" }), ACCOUNT, PRODUCT)).toBe(
      `C:\\Users\\u\\AppData\\Local\\tamga\\${ACCOUNT}\\${PRODUCT}`,
    );
    expect(() => defaultOfflineStateDirFor(host("win32", {}), ACCOUNT, PRODUCT)).toThrow(OfflineError);
  });

  it.each(["ios", "android"])("has none on %s", (platform) => {
    expect(() => defaultOfflineStateDirFor(host(platform, {}), ACCOUNT, PRODUCT)).toThrow(/pass a StateBackend/);
  });

  it("needs a home directory", () => {
    expect(() => defaultOfflineStateDirFor(host("linux", {}, ""), ACCOUNT, PRODUCT)).toThrow(OfflineError);
    expect(() =>
      defaultOfflineStateDirFor({ ...host("linux", {}), homedir: () => { throw new Error("no home"); } }, ACCOUNT, PRODUCT),
    ).toThrow(OfflineError);
  });

  it.each([["../x", PRODUCT], [ACCOUNT, "x/../y"], [ACCOUNT.toUpperCase(), PRODUCT]])(
    "refuses ids that are not lower-case UUIDs, so they cannot climb out of the directory (%s, %s)",
    (account, product) => {
      expect(() => defaultOfflineStateDirFor(host("linux", {}), account, product)).toThrow(OfflineError);
    },
  );
});

/** An fs whose named method throws `code` on every call, or on the n-th call only when `onlyCall` is set. */
function breaking(method: string, code: string | unknown, onlyCall?: number): typeof fs {
  let calls = 0;
  const original = (fs as unknown as Record<string, (...args: unknown[]) => unknown>)[method] as (...args: unknown[]) => unknown;
  return {
    ...fs,
    [method]: (...args: unknown[]) => {
      calls += 1;
      if (onlyCall === undefined || calls === onlyCall) throw typeof code === "string" ? errno(code) : code;
      return original(...args);
    },
  } as unknown as typeof fs;
}

describe("read and write faults", () => {
  it("reports a failing fstat as a backend error and closes the handle", () => {
    fs.writeFileSync(path.join(root, STATE_FILE_NAME), "x");
    expect(() => new FileStore(runtime({ fs: breaking("fstatSync", "EIO") }), root).load()).toThrow(/could not read the state file/);
  });

  it("reports a file that grows past the cap while it is read as tampering", () => {
    fs.writeFileSync(path.join(root, STATE_FILE_NAME), "x");
    const growing = {
      ...fs,
      readSync: (_fd: number, buffer: Uint8Array, offset: number, length: number) => {
        buffer.fill(1, offset, offset + length);
        return length;
      },
    } as unknown as typeof fs;
    expect(codeOf(() => new FileStore(runtime({ fs: growing }), root).load())).toBe("STATE_TAMPERED");
  });

  it("reads where the platform has neither O_NOFOLLOW nor O_NONBLOCK", () => {
    fs.writeFileSync(path.join(root, STATE_FILE_NAME), "abc");
    const bare = { ...fs, constants: { ...fs.constants, O_NOFOLLOW: undefined, O_NONBLOCK: undefined } } as unknown as typeof fs;
    expect(new FileStore(runtime({ fs: bare }), root).load()).toEqual(Uint8Array.from([97, 98, 99]));
  });

  it("names a directory that cannot be created, on store and on lock", async () => {
    const rt = runtime({ fs: breaking("mkdirSync", "EACCES") });
    expect((await failure(new FileStore(rt, root).store(Uint8Array.from([1])))).message).toContain("state directory");
    expect((await failure(new FileStore(rt, root).withLock(async () => 1))).message).toContain("state directory");
  });

  it("reports a state file that cannot be inspected, and one that is not an Error", async () => {
    const error = await failure(new FileStore(runtime({ fs: breaking("lstatSync", "EACCES") }), root).store(Uint8Array.from([1])));
    expect(error.message).toContain("could not inspect");
    // A thrown non-object has no errno code, so it is not ENOENT either.
    await failure(new FileStore(runtime({ fs: breaking("lstatSync", 42) }), root).store(Uint8Array.from([1])));
  });

  it("reports a temporary file that cannot be created", async () => {
    const wrapped = breaking("openSync", "EMFILE");
    expect((await failure(new FileStore(runtime({ fs: wrapped }), root).store(Uint8Array.from([1])))).message).toContain("temporary");
  });

  it("removes the temporary file when the write fails, even if closing it fails too", async () => {
    const wrapped = { ...breaking("writeSync", "ENOSPC"), closeSync: () => { throw errno("EIO"); } } as unknown as typeof fs;
    const error = await failure(new FileStore(runtime({ fs: wrapped }), root).store(Uint8Array.from([1, 2])));
    expect(error.message).toContain("could not write");
    expect(fs.readdirSync(root).filter((name) => name.endsWith(".tmp"))).toEqual([]);
  });

  it("removes the temporary file when the final close fails", async () => {
    const wrapped = breaking("closeSync", "EIO", 1);
    const error = await failure(new FileStore(runtime({ fs: wrapped }), root).store(Uint8Array.from([1])));
    expect(error.message).toContain("could not write");
    expect(fs.readdirSync(root).filter((name) => name.endsWith(".tmp"))).toEqual([]);
  });

  it("waits with the real timer between rename retries on Windows", async () => {
    const wrapped = breaking("renameSync", "EPERM", 1);
    await new FileStore(runtime({ fs: wrapped, platform: "win32" }), root).store(Uint8Array.from([5]));
    expect(fs.readFileSync(path.join(root, STATE_FILE_NAME))).toEqual(Buffer.from([5]));
  });
});

describe("lock faults", () => {
  it("reports a lock file that cannot be created for another reason than a busy one", async () => {
    const wrapped = breaking("openSync", "EACCES");
    expect((await failure(new FileStore(runtime({ fs: wrapped }), root).withLock(async () => 1))).message).toContain("could not lock");
  });

  it("treats a transient Windows error as a busy lock and retries", async () => {
    const wrapped = breaking("openSync", "EPERM", 1);
    await expect(new FileStore(runtime({ fs: wrapped, platform: "win32" }), root, { sleep: () => Promise.resolve() }).withLock(async () => 7)).resolves.toBe(7);
  });

  it("starts over when the lock vanishes between the failed create and the stat", async () => {
    let first = true;
    const wrapped = {
      ...fs,
      openSync: (target: string, flags: number, mode?: number) => {
        if (first && String(target).endsWith(LOCK_FILE_NAME)) {
          first = false;
          throw errno("EEXIST");
        }
        return fs.openSync(target, flags, mode);
      },
    } as unknown as typeof fs;
    await expect(new FileStore(runtime({ fs: wrapped }), root).withLock(async () => "ok")).resolves.toBe("ok");
  });

  it("waits with the real timer, not only the injected one", async () => {
    fs.writeFileSync(path.join(root, LOCK_FILE_NAME), "held");
    setTimeout(() => fs.rmSync(path.join(root, LOCK_FILE_NAME)), 60);
    await expect(new FileStore(runtime(), root).withLock(async () => "got it")).resolves.toBe("got it");
  });
});

describe("faults without an errno code", () => {
  it("does not treat a code-less error as a busy lock or a transient rename on Windows", async () => {
    const lock = breaking("openSync", new Error("no code"));
    await failure(new FileStore(runtime({ fs: lock, platform: "win32" }), root).withLock(async () => 1));
    const rename = breaking("renameSync", new Error("no code"));
    await expect(new FileStore(runtime({ fs: rename, platform: "win32" }), root).store(Uint8Array.from([1]))).rejects.toThrow("could not replace the state file");
  });

  it("stores even when the directory cannot be listed for stale temporary files", async () => {
    await new FileStore(runtime({ fs: breaking("readdirSync", "EACCES") }), root).store(Uint8Array.from([2]));
    expect(fs.readFileSync(path.join(root, STATE_FILE_NAME))).toEqual(Buffer.from([2]));
  });
});

describe("lock file safety (A35)", () => {
  const lockPath = (): string => path.join(root, LOCK_FILE_NAME);

  it.runIf(posix)("creates the lock without following a link, mode 0600", async () => {
    const flags: number[] = [];
    const spy = {
      ...fs,
      openSync: (target: string, flag: number, m?: number) => {
        if (String(target).endsWith(LOCK_FILE_NAME)) flags.push(flag);
        return fs.openSync(target, flag, m);
      },
    } as unknown as typeof fs;
    let held = 0;
    await new FileStore(runtime({ fs: spy }), root).withLock(async () => {
      held = fs.statSync(lockPath()).mode & 0o777;
    });
    expect(flags[0]! & fs.constants.O_NOFOLLOW).toBe(fs.constants.O_NOFOLLOW);
    expect(flags[0]! & fs.constants.O_EXCL).toBe(fs.constants.O_EXCL);
    expect(held).toBe(0o600);
  });

  it.runIf(posix)("does not follow a link planted at the lock path when it releases", async () => {
    const elsewhere = path.join(root, "elsewhere");
    await new FileStore(runtime(), root).withLock(async () => {
      fs.writeFileSync(elsewhere, fs.readFileSync(lockPath()));
      fs.rmSync(lockPath());
      fs.symlinkSync(elsewhere, lockPath());
    });
    expect(fs.lstatSync(lockPath()).isSymbolicLink()).toBe(true);
    expect(fs.existsSync(elsewhere)).toBe(true);
  });

  it.runIf(posix)("refuses a link at the lock path and leaves it alone", async () => {
    fs.symlinkSync(path.join(root, "nowhere"), lockPath());
    const error = await failure(new FileStore(runtime(), root).withLock(async () => 1));
    expect(error.message).toContain(lockPath());
    expect(fs.lstatSync(lockPath()).isSymbolicLink()).toBe(true);
  });

  it("does not break a stale lock that was replaced by a live one after it was inspected", async () => {
    fs.writeFileSync(lockPath(), "stale");
    const old = new Date(Date.now() - LOCK_STALE_MS - 5000);
    fs.utimesSync(lockPath(), old, old);
    let replaced = false;
    const racing = {
      ...fs,
      lstatSync: (target: string, ...rest: unknown[]) => {
        const info = (fs.lstatSync as (...a: unknown[]) => fs.Stats)(target, ...rest);
        if (!replaced && String(target).endsWith(LOCK_FILE_NAME)) {
          replaced = true;
          fs.rmSync(lockPath());
          fs.writeFileSync(lockPath(), "the-live-holder");
        }
        return info;
      },
    } as unknown as typeof fs;
    let now = Date.now();
    const store = new FileStore(runtime({ fs: racing }), root, { now: () => now, sleep: (ms) => { now += ms; return Promise.resolve(); } });
    await failure(store.withLock(async () => 1));
    expect(fs.readFileSync(lockPath(), "utf8")).toBe("the-live-holder");
  });
});

describe("the lock loop never spins (JSEC-1, JSEC-3, JSEC-8)", () => {
  const lockPath = (): string => path.join(root, LOCK_FILE_NAME);

  it("gives up after the timeout when a Windows directory is not writable and the lock never shows", async () => {
    let opens = 0;
    const wrapped = {
      ...fs,
      openSync: () => {
        opens += 1;
        // A loop that does not wait would reach this on its own: fail the test instead of hanging it.
        if (opens > 2000) throw new Error("the loop is spinning");
        throw errno("EPERM"); // EPERM means busy on Windows, and the lock file does not exist
      },
    } as unknown as typeof fs;
    let now = 1_000_000;
    const store = new FileStore(runtime({ fs: wrapped, platform: "win32" }), root, {
      now: () => now,
      sleep: (ms) => {
        now += ms;
        return Promise.resolve();
      },
    });
    const error = await failure(store.withLock(async () => 1));
    expect(error.message).toContain("held by another process");
    expect(opens).toBeLessThan(LOCK_TIMEOUT_MS / LOCK_POLL_MS + 5);
  });

  describe("breaking a stale lock (R2-JSEC-1)", () => {
    const guardPath = (): string => `${lockPath()}.break`;
    const makeStale = (file: string): void => {
      fs.writeFileSync(file, "crashed");
      const old = new Date(Date.now() - LOCK_STALE_MS - 5000);
      fs.utimesSync(file, old, old);
    };
    const fakeTime = (): { now: () => number; sleep: (ms: number) => Promise<void> } => {
      let t = Date.now();
      return { now: () => t, sleep: (ms) => ((t += ms), Promise.resolve()) };
    };

    it("does not break a lock that another waiter replaced after this one judged it stale", async () => {
      makeStale(lockPath());
      let tookItOver = false;
      let thirdPartyBlocked: string | undefined;
      const racing = {
        ...fs,
        openSync: (target: string, flags: number, mode?: number) => {
          if (!tookItOver && String(target) === guardPath()) {
            tookItOver = true;
            // Waiter two breaks the stale lock and takes a fresh one, between this waiter's judgement and its guard.
            fs.rmSync(lockPath());
            fs.writeFileSync(lockPath(), "waiter-two");
            // Waiter three cannot slip in: the lock path is never empty.
            try {
              fs.closeSync(fs.openSync(lockPath(), fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600));
            } catch (error) {
              thirdPartyBlocked = (error as NodeJS.ErrnoException).code;
            }
          }
          return fs.openSync(target, flags, mode);
        },
      } as unknown as typeof fs;
      let ran = false;
      const time = fakeTime();
      await failure(new FileStore(runtime({ fs: racing }), root, time).withLock(async () => void (ran = true)));
      expect(tookItOver).toBe(true);
      expect(thirdPartyBlocked).toBe("EEXIST");
      expect(ran).toBe(false);
      expect(fs.readFileSync(lockPath(), "utf8")).toBe("waiter-two");
      expect(fs.existsSync(guardPath())).toBe(false);
    });

    it("takes the lock after the other waiter releases it, never before", async () => {
      makeStale(lockPath());
      let replaced = false;
      const events: string[] = [];
      const racing = {
        ...fs,
        openSync: (target: string, flags: number, mode?: number) => {
          if (!replaced && String(target) === guardPath()) {
            replaced = true;
            fs.rmSync(lockPath());
            fs.writeFileSync(lockPath(), "waiter-two");
          }
          return fs.openSync(target, flags, mode);
        },
      } as unknown as typeof fs;
      let t = Date.now();
      let sleeps = 0;
      const store = new FileStore(runtime({ fs: racing }), root, {
        now: () => t,
        sleep: (ms) => {
          t += ms;
          sleeps += 1;
          if (sleeps === 3) {
            events.push("waiter two releases");
            fs.rmSync(lockPath());
          }
          return Promise.resolve();
        },
      });
      await store.withLock(async () => void events.push("task"));
      expect(events).toEqual(["waiter two releases", "task"]);
    });

    it("leaves the lock alone while another breaker holds the guard", async () => {
      makeStale(lockPath());
      fs.writeFileSync(guardPath(), "other-breaker");
      const time = fakeTime();
      await failure(new FileStore(runtime(), root, time).withLock(async () => 1));
      expect(fs.readFileSync(lockPath(), "utf8")).toBe("crashed");
      expect(fs.readFileSync(guardPath(), "utf8")).toBe("other-breaker");
    });

    it("removes a guard left by a crashed breaker once it is old, and then breaks the lock", async () => {
      makeStale(lockPath());
      makeStale(guardPath());
      let ran = false;
      await new FileStore(runtime(), root, fakeTime()).withLock(async () => void (ran = true));
      expect(ran).toBe(true);
      expect(fs.existsSync(guardPath())).toBe(false);
      expect(fs.existsSync(lockPath())).toBe(false);
    });

    it("breaks an untouched stale lock and leaves no guard behind", async () => {
      makeStale(lockPath());
      await new FileStore(runtime(), root, fakeTime()).withLock(async () => 1);
      expect(fs.readdirSync(root).filter((name) => name.startsWith(LOCK_FILE_NAME))).toEqual([]);
    });
  });

  it("removes the lock again when writing its token fails", async () => {
    const wrapped = breaking("writeSync", "ENOSPC");
    await failure(new FileStore(runtime({ fs: wrapped }), root).withLock(async () => 1));
    expect(fs.existsSync(lockPath())).toBe(false);
  });

  it.runIf(posix)("refuses a FIFO at the lock path without blocking on it", async () => {
    expect(spawnSync("mkfifo", [lockPath()]).status).toBe(0);
    const error = await failure(new FileStore(runtime(), root).withLock(async () => 1));
    expect(error.message).toContain(lockPath());
    expect(fs.lstatSync(lockPath()).isFIFO()).toBe(true);
  });
});

describe("lock creation on a platform without O_NOFOLLOW and with a failing fstat", () => {
  it("works without O_NOFOLLOW and O_NONBLOCK", async () => {
    const bare = { ...fs, constants: { ...fs.constants, O_NOFOLLOW: undefined, O_NONBLOCK: undefined } } as unknown as typeof fs;
    await expect(new FileStore(runtime({ fs: bare }), root).withLock(async () => "ok")).resolves.toBe("ok");
    expect(fs.existsSync(path.join(root, LOCK_FILE_NAME))).toBe(false);
  });

  it("reports a lock file that turns out not to be a regular file, and leaves nothing behind", async () => {
    const odd = { ...fs, fstatSync: () => ({ isFile: () => false }) } as unknown as typeof fs;
    const error = await failure(new FileStore(runtime({ fs: odd }), root).withLock(async () => 1));
    expect(error.message).toContain("not a regular file");
    expect(fs.existsSync(path.join(root, LOCK_FILE_NAME))).toBe(false);
  });

  it("wraps an fstat failure on the new lock", async () => {
    const error = await failure(new FileStore(runtime({ fs: breaking("fstatSync", "EIO") }), root).withLock(async () => 1));
    expect(error.message).toContain("could not lock");
  });

  it("gives up on a stale lock it cannot remove, instead of spinning", async () => {
    fs.writeFileSync(path.join(root, LOCK_FILE_NAME), "crashed");
    const old = new Date(Date.now() - LOCK_STALE_MS - 5000);
    fs.utimesSync(path.join(root, LOCK_FILE_NAME), old, old);
    let now = Date.now();
    const store = new FileStore(runtime({ fs: breaking("unlinkSync", "EPERM") }), root, { now: () => now, sleep: (ms) => { now += ms; return Promise.resolve(); } });
    await failure(store.withLock(async () => 1));
  });
});

describe("an open error is tampering only when lstat confirms the entry is not a regular file (A30b)", () => {
  const openFailing = (code: string): typeof fs =>
    ({ ...fs, openSync: (target: string, ...rest: unknown[]) => {
      if (String(target).endsWith(STATE_FILE_NAME)) throw errno(code);
      return (fs.openSync as (...a: unknown[]) => number)(target, ...rest);
    } }) as unknown as typeof fs;

  it.each(["ENXIO", "ENODEV", "EOPNOTSUPP", "EIO", "ELOOP", "EISDIR"])("reports %s on a regular state file as a backend error", (code) => {
    fs.writeFileSync(path.join(root, STATE_FILE_NAME), "sealed-record");
    let error: unknown;
    try {
      new FileStore(runtime({ fs: openFailing(code) }), root).load();
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(OfflineError);
    expect((error as OfflineError).kind).toBe("backend");
  });

  it.runIf(posix)("still reports a link (ELOOP) and a directory (EISDIR) as tampering when lstat agrees", () => {
    fs.symlinkSync(path.join(root, "nowhere"), path.join(root, STATE_FILE_NAME));
    expect(codeOf(() => new FileStore(runtime(), root).load())).toBe("STATE_TAMPERED");
    fs.unlinkSync(path.join(root, STATE_FILE_NAME)); // rmSync follows a dangling link on some Node versions
    fs.mkdirSync(path.join(root, STATE_FILE_NAME));
    expect(codeOf(() => new FileStore(runtime(), root).load())).toBe("STATE_TAMPERED");
  });

  it("never lets createRequest('activate') overwrite a record that merely failed to open", async () => {
    const { OfflineActivator } = await import("../src/offline/activator.js");
    const { TestSigningKey } = await import("../src/testing/key.js");
    const { testKeySet } = await import("../src/testing/keySet.js");
    const { TEST_DEFAULTS } = await import("../src/testing/payloads.js");
    const file = path.join(root, STATE_FILE_NAME);
    fs.writeFileSync(file, "the installed bundle and receipts live here");
    const store = new FileStore(runtime({ fs: openFailing("ENXIO") }), root);
    const activator = new OfflineActivator({
      accountId: TEST_DEFAULTS.accountId,
      productId: TEST_DEFAULTS.productId,
      licenseKey: "K-1",
      trustedKeys: testKeySet(TestSigningKey.generate()),
      fingerprint: "fp-1",
      state: { load: () => Promise.resolve(store.load()), store: (data) => store.store(data) },
    });
    const error = await failure(activator.createRequest("activate"));
    expect(error.kind).toBe("backend");
    expect(fs.readFileSync(file, "utf8")).toBe("the installed bundle and receipts live here");
  });
});
