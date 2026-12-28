/** Failure paths of the identity lock, the identity file and verified downloads. */

import * as fsPromises from "node:fs/promises";
import { mkdir, mkdtemp, readdir, rm, utimes, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  ArtifactIntegrityError,
  InstallationIdentity,
  TamgaClient,
  TamgaNetworkError,
  type InstallationStorage,
} from "../src/index.js";
import { withFileLock } from "../src/internal/fileLock.js";
import { nodeFileSystem as browserFileSystem } from "../src/internal/nodeRuntime.browser.js";
import { nodeFileSystem } from "../src/internal/nodeRuntime.js";
import { jsonApi, mockSequence } from "./helpers/mockFetch.js";

/** The very object the SDK reaches through `process.getBuiltinModule`, so it can be spied on. */
const builtinFs = createRequire(import.meta.url)("node:fs/promises") as typeof fsPromises;
const VECTOR_ID = "2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00";
const RECORD = JSON.stringify({ v: 1, installation_id: VECTOR_ID, sequence: null });
const TIMINGS = { timeoutMs: 100, staleMs: 60_000, refreshMs: 5, pollMs: 5 };

const refused = (code: string) => Object.assign(new Error(`refused ${code}`), { code });

let dir: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "tamga-err-"));
});

afterEach(async () => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
  await rm(dir, { recursive: true, force: true });
});

const client = (timeoutMs?: number) =>
  new TamgaClient({
    accountId: "acct",
    baseUrl: "https://api.test",
    auth: { kind: "license", key: "k" },
    ...(timeoutMs === undefined ? {} : { timeoutMs }),
  });

const pinged = (sequence: string, status = "OK") =>
  jsonApi({
    data: { id: "m-1", type: "machines", attributes: {} },
    meta: { sequence, sequence_status: status },
  });

describe("runtimes without a file system", () => {
  it("has none in the browser build", () => {
    expect(browserFileSystem()).toBeUndefined();
  });

  it("refuses a file identity and a file download", async () => {
    vi.spyOn(process, "getBuiltinModule").mockReturnValue(undefined as never);
    expect(() => InstallationIdentity.fromFile(join(dir, "id"))).toThrow("no file system");
    mockSequence(
      jsonApi({
        data: { id: "a", type: "artifacts", attributes: { checksum: "0".repeat(64), redirectUrl: "https://s.test/a" } },
      }),
      new Response("x"),
    );
    await expect(client().downloadArtifact("a", join(dir, "a.bin"))).rejects.toThrow("needs a file system");
  });

  it("has none where builtin modules cannot be asked for", () => {
    const original = process.getBuiltinModule;
    process.getBuiltinModule = undefined as never;
    try {
      expect(nodeFileSystem()).toBeUndefined();
    } finally {
      process.getBuiltinModule = original;
    }
  });
});

describe("identity file failures", () => {
  it("reports a file that cannot be read", async () => {
    const path = join(dir, "id");
    await mkdir(path);
    await expect(InstallationIdentity.fromFile(path).id()).rejects.toMatchObject({ kind: "storage" });
  });

  it("creates by rename where hard links are refused", async () => {
    vi.spyOn(builtinFs, "link").mockRejectedValue(refused("EPERM"));
    const path = join(dir, "id");
    const id = await InstallationIdentity.fromFile(path).id();
    expect(await InstallationIdentity.fromFile(path).id()).toBe(id);
    expect(await readdir(dir)).toEqual(["id"]);
  });

  it("adopts a record written while the link was failing", async () => {
    const path = join(dir, "id");
    vi.spyOn(builtinFs, "link").mockImplementation(async () => {
      await writeFile(path, RECORD);
      throw refused("EPERM");
    });
    expect(await InstallationIdentity.fromFile(path).id()).toBe(VECTOR_ID);
  });

  it("reports a record that vanishes during creation", async () => {
    vi.spyOn(builtinFs, "link").mockRejectedValue(refused("EEXIST"));
    await expect(InstallationIdentity.fromFile(join(dir, "id")).id()).rejects.toThrow("vanished");
  });

  it("reports a record that can be neither linked nor renamed", async () => {
    vi.spyOn(builtinFs, "link").mockRejectedValue(refused("EPERM"));
    vi.spyOn(builtinFs, "rename").mockRejectedValue(refused("EACCES"));
    await expect(InstallationIdentity.fromFile(join(dir, "id")).id()).rejects.toThrow("could not save");
    expect(await readdir(dir)).toEqual([]);
  });
});

describe("custom storage failures", () => {
  const storage = (overrides: Partial<InstallationStorage>): InstallationStorage => ({
    load: () => Promise.resolve(new TextEncoder().encode(RECORD)),
    store: () => Promise.resolve(),
    ...overrides,
  });

  it("types a failing load", async () => {
    const identity = new InstallationIdentity(storage({ load: () => Promise.reject(new Error("db down")) }));
    await expect(identity.id()).rejects.toMatchObject({ kind: "storage", message: expect.stringContaining("db down") });
  });

  it("types a lock that cannot be taken", async () => {
    const identity = new InstallationIdentity(storage({ withLock: () => Promise.reject(new Error("no lock")) }));
    await expect(identity.id()).rejects.toMatchObject({ kind: "storage", message: expect.stringContaining("could not lock") });
  });

  it("leaves an error from after the task as it is", async () => {
    const identity = new InstallationIdentity(
      storage({
        withLock: async (task) => {
          await task();
          throw new Error("release failed");
        },
      }),
    );
    await expect(identity.id()).rejects.toThrow("release failed");
  });
});

describe("a direct call that takes long", () => {
  it("is held alive for as long as it takes", async () => {
    vi.useFakeTimers();
    let release: () => void = () => undefined;
    const identity = new InstallationIdentity({
      load: () => new Promise((resolve) => (release = () => resolve(new TextEncoder().encode(RECORD)))),
      store: () => Promise.resolve(),
    });
    const id = identity.id();
    await vi.advanceTimersByTimeAsync(130_000);
    expect(vi.getTimerCount()).toBe(1);
    release();
    await expect(id).resolves.toBe(VECTOR_ID);
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe("lock file", () => {
  const lock = () => join(dir, "id.lock");

  it("reports a lock that cannot be created", async () => {
    await expect(withFileLock(fsPromises, join(dir, "no", "such"), async () => 1)).rejects.toThrow("could not create");
    const uncoded = { ...fsPromises, writeFile: () => Promise.reject(null) };
    await expect(withFileLock(uncoded, lock(), async () => 1)).rejects.toMatchObject({ kind: "storage" });
  });

  it("retries a create that Windows refuses for a moment", async () => {
    const platform = Object.getOwnPropertyDescriptor(process, "platform") as PropertyDescriptor;
    Object.defineProperty(process, "platform", { value: "win32" });
    try {
      let attempts = 0;
      const fs = {
        ...fsPromises,
        writeFile: ((...args: Parameters<typeof writeFile>) =>
          ++attempts === 1 ? Promise.reject(refused("EPERM")) : writeFile(...args)) as typeof writeFile,
      };
      await expect(withFileLock(fs, lock(), async () => "done", TIMINGS)).resolves.toBe("done");
    } finally {
      Object.defineProperty(process, "platform", platform);
    }
  });

  it("tries again when the holder lets go between the refusal and the look", async () => {
    let attempts = 0;
    const fs = {
      ...fsPromises,
      writeFile: ((...args: Parameters<typeof writeFile>) =>
        ++attempts === 1 ? Promise.reject(refused("EEXIST")) : writeFile(...args)) as typeof writeFile,
    };
    await expect(withFileLock(fs, lock(), async () => "done", TIMINGS)).resolves.toBe("done");
  });

  it("refuses a lock path that is not a file", async () => {
    await mkdir(lock());
    await expect(withFileLock(fsPromises, lock(), async () => 1, TIMINGS)).rejects.toThrow("not a regular file");
  });

  it("keeps working when a refresh fails, and notices a lock that is gone", async () => {
    const fs = { ...fsPromises, utimes: () => Promise.reject(refused("EIO")) };
    const owned = await withFileLock(
      fs,
      lock(),
      async (holds) => {
        await new Promise((resolve) => setTimeout(resolve, 20));
        await rm(lock());
        return holds();
      },
      TIMINGS,
    );
    expect(owned).toBe(false);
  });

  it("waits behind another breaker and removes a breaker's leftover", async () => {
    const past = new Date(Date.now() - 600_000);
    await writeFile(lock(), "dead");
    await utimes(lock(), past, past);
    await writeFile(`${lock()}.break`, "");
    await expect(withFileLock(fsPromises, lock(), async () => 1, TIMINGS)).rejects.toThrow("held by another");
    await utimes(`${lock()}.break`, past, past);
    await expect(withFileLock(fsPromises, lock(), async () => 1, TIMINGS)).resolves.toBe(1);
    expect(await readdir(dir)).toEqual([]);
  });

  it("leaves a lock that was replaced while being broken", async () => {
    const past = new Date(Date.now() - 600_000);
    await writeFile(lock(), "dead");
    await utimes(lock(), past, past);
    let looks = 0;
    const fs = {
      ...fsPromises,
      lstat: (async (path: string) => {
        const info = await fsPromises.lstat(path);
        // Every second look sees a newer file: a live holder's.
        if (path === lock() && ++looks % 2 === 0) info.mtimeMs = Date.now();
        return info;
      }) as typeof fsPromises.lstat,
    };
    await expect(withFileLock(fs, lock(), async () => 1, TIMINGS)).rejects.toThrow("held by another");
    expect(await readdir(dir)).toEqual(["id.lock"]);
  });
});

describe("heartbeat edges", () => {
  const memory = (): InstallationStorage => {
    let data: Uint8Array | undefined;
    return {
      load: () => Promise.resolve(data),
      store: (next) => {
        data = next;
        return Promise.resolve();
      },
    };
  };

  it("skips a tick while the previous ping is still running", async () => {
    vi.useFakeTimers();
    let release: (response: Response) => void = () => undefined;
    const fetch = vi.fn(() => new Promise<Response>((resolve) => (release = resolve)));
    vi.stubGlobal("fetch", fetch);
    const stop = client().startHeartbeat("m-1", 1000, { identity: new InstallationIdentity(memory()) });
    await vi.advanceTimersByTimeAsync(3500);
    expect(fetch).toHaveBeenCalledTimes(1);
    release(pinged("s1"));
    stop();
  });

  it("survives a fallback ping that fails", async () => {
    vi.useFakeTimers();
    const fetch = vi.fn(() => Promise.reject(new Error("offline")));
    vi.stubGlobal("fetch", fetch);
    const seen: string[] = [];
    const identity = new InstallationIdentity({ load: () => Promise.reject(new Error("db")), store: async () => undefined });
    const stop = client().startHeartbeat("m-1", 1000, { identity, onSequenceError: (e) => seen.push(e.kind) });
    await vi.advanceTimersByTimeAsync(1100);
    stop();
    expect(seen).toEqual(["storage"]);
  });

  it("reports a callback failure where there are no process warnings", async () => {
    vi.useFakeTimers();
    mockSequence(pinged("s1", "DUPLICATE"));
    const reported = vi.fn();
    vi.stubGlobal("reportError", reported);
    const original = process.emitWarning;
    process.emitWarning = undefined as never;
    try {
      const stop = client().startHeartbeat("m-1", 1000, {
        identity: new InstallationIdentity(memory()),
        onSequenceStatus: () => {
          throw new Error("thrown");
        },
      });
      await vi.advanceTimersByTimeAsync(1100);
      stop();
    } finally {
      process.emitWarning = original;
    }
    expect(reported).toHaveBeenCalledOnce();
  });
});

describe("download failures", () => {
  const URL_ = "https://storage.test/app.bin?sig=secret";
  const artifact = (checksum: string) =>
    jsonApi({ data: { id: "art-1", type: "artifacts", attributes: { checksum, redirectUrl: URL_ } } });
  const stalled = (init: RequestInit) =>
    new Response(
      new ReadableStream<Uint8Array>({
        start(stream) {
          init.signal?.addEventListener("abort", () => stream.error(new Error("aborted")));
        },
      }),
    );

  it.each(["abc", "not base64 !!"])("calls the checksum %s unsupported", async (checksum) => {
    mockSequence(artifact(checksum));
    await expect(client().downloadArtifact("art-1", join(dir, "a"))).rejects.toMatchObject({
      kind: "checksum-unsupported",
    });
  });

  it("gives up after no data for the idle timeout", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(artifact("0".repeat(64)))
      .mockImplementationOnce((_url: string, init: RequestInit) => Promise.resolve(stalled(init)));
    vi.stubGlobal("fetch", fetch);
    await expect(client(30).downloadArtifact("art-1", join(dir, "a"))).rejects.toThrow("no data for 30ms");
    expect(await readdir(dir)).toEqual([]);
  });

  it("does not start a transfer for a signal already aborted", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(artifact("0".repeat(64)))
      .mockImplementationOnce((_url: string, init: RequestInit) =>
        init.signal?.aborted ? Promise.reject(new Error("aborted")) : Promise.resolve(new Response("x")),
      );
    vi.stubGlobal("fetch", fetch);
    const controller = new AbortController();
    fetch.mockClear();
    const pending = client().downloadArtifact("art-1", join(dir, "a"), { signal: controller.signal });
    controller.abort();
    await expect(pending).rejects.toThrow();
  });

  it("describes a network failure that is not an Error, with no idle timeout", async () => {
    const fetch = vi.fn().mockResolvedValueOnce(artifact("0".repeat(64))).mockRejectedValueOnce("reset");
    vi.stubGlobal("fetch", fetch);
    const failure = await client(0)
      .downloadArtifact("art-1", join(dir, "a"))
      .catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(TamgaNetworkError);
    expect((failure as Error).message).toBe("downloading https://storage.test/app.bin failed: reset");
  });

  it("names the cause of a network failure", async () => {
    const fetch = vi.fn().mockResolvedValueOnce(artifact("0".repeat(64))).mockRejectedValueOnce(new TypeError("dns"));
    vi.stubGlobal("fetch", fetch);
    await expect(client().downloadArtifact("art-1", join(dir, "a"))).rejects.toThrow("failed: dns");
  });

  it("reports the mismatch even when the caller's stream refuses to abort", async () => {
    mockSequence(artifact("0".repeat(64)), new Response("x"));
    const sink = new WritableStream<Uint8Array>({ abort: () => Promise.reject(new Error("stuck")) });
    await expect(client().downloadArtifact("art-1", sink)).rejects.toBeInstanceOf(ArtifactIntegrityError);
    mockSequence(artifact("nonsense"));
    const early = new WritableStream<Uint8Array>({ abort: () => Promise.reject(new Error("stuck")) });
    await expect(client().downloadArtifact("art-1", early)).rejects.toBeInstanceOf(ArtifactIntegrityError);
  });

  it("removes the partial file when it cannot be moved into place", async () => {
    const { createHash } = await import("node:crypto");
    mockSequence(artifact(createHash("sha256").update("x").digest("hex")), new Response("x"));
    await mkdir(join(dir, "taken"));
    await writeFile(join(dir, "taken", "child"), "");
    await expect(client().downloadArtifact("art-1", join(dir, "taken"))).rejects.toThrow();
    expect(await readdir(dir)).toEqual(["taken"]);
  });

  it("says when the partial file cannot be removed", async () => {
    mockSequence(artifact("0".repeat(64)), new Response("x"));
    vi.spyOn(builtinFs, "rm").mockRejectedValue(refused("EPERM"));
    await expect(client().downloadArtifact("art-1", join(dir, "a"))).rejects.toThrow("could not be removed");
  });
});
