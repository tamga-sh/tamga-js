import * as fsPromises from "node:fs/promises";
import { mkdtemp, readdir, readFile, rm, stat, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  installationFingerprint,
  InstallationIdentity,
  InstallationIdentityError,
  TamgaClient,
  type InstallationStorage,
} from "../src/index.js";
import { withFileLock } from "../src/internal/fileLock.js";
import { jsonApi, mockSequence, nthCall, sentJsonBody } from "./helpers/mockFetch.js";

const VECTOR_ID = "2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00";
const VECTOR_FINGERPRINT = "2b573eac3c2c555872209a38c5f52d28c0d74ec4d040e8a855039484e0b4b186";

function memory(initial?: string) {
  let data: Uint8Array | undefined = initial === undefined ? undefined : new TextEncoder().encode(initial);
  const storage: InstallationStorage = {
    load: () => Promise.resolve(data),
    store: (next) => {
      data = next;
      return Promise.resolve();
    },
  };
  return {
    storage,
    read: () => JSON.parse(new TextDecoder().decode(data)) as { installation_id: string; sequence: string | null },
  };
}

const record = (sequence: string | null) =>
  JSON.stringify({ v: 1, installation_id: VECTOR_ID, sequence });

const pinged = (sequence: string | undefined, status = "OK") =>
  jsonApi({
    data: { id: "m-1", type: "machines", attributes: {} },
    ...(sequence === undefined ? {} : { meta: { sequence, sequence_status: status } }),
  });

const client = () =>
  new TamgaClient({ accountId: "acct", baseUrl: "https://api.test", auth: { kind: "license", key: "k" } });

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("InstallationIdentity", () => {
  it("derives the fingerprint of the shared vector", () => {
    expect(installationFingerprint(VECTOR_ID).value).toBe(VECTOR_FINGERPRINT);
    expect(installationFingerprint(VECTOR_ID).metadata()).toEqual({
      fingerprint: { scheme: "tamga-install-v1", source: "installation-id" },
    });
  });

  it("creates a version 4 id once and keeps it", async () => {
    const { storage, read } = memory();
    const identity = new InstallationIdentity(storage);
    const [first, second] = await Promise.all([identity.id(), identity.id()]);
    expect(first).toBe(second);
    expect(first).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(read()).toEqual({ v: 1, installation_id: first, sequence: null });
    expect(await new InstallationIdentity(storage).id()).toBe(first);
  });

  it.each(["not json", JSON.stringify({ v: 1, installation_id: "x", sequence: null }), record("x".repeat(129))])(
    "never replaces a blob it cannot read: %s",
    async (blob) => {
      const { storage } = memory(blob);
      const store = vi.spyOn(storage, "store");
      const error = await new InstallationIdentity(storage).id().catch((e: unknown) => e);
      expect((error as InstallationIdentityError).kind).toBe("corrupt");
      expect(store).not.toHaveBeenCalled();
    },
  );

  it("needs a storage", () => {
    expect(() => new InstallationIdentity(undefined as never)).toThrow("load() and store()");
  });

  it("activates with the installation fingerprint and its provenance", async () => {
    const fetchMock = mockSequence(
      jsonApi({ data: { id: "m-1", type: "machines", attributes: {} } }),
      jsonApi({ data: { id: "lic-1", type: "licenses", attributes: {} }, meta: { valid: true, code: "VALID" } }),
    );
    const identity = new InstallationIdentity(memory(record(null)).storage);

    await client().activateMachine("lic-1", await identity.fingerprint(), { metadata: { env: "prod" } });

    const body = sentJsonBody(nthCall(fetchMock, 0)[1]) as { data: { attributes: Record<string, unknown> } };
    expect(body.data.attributes.fingerprint).toBe(VECTOR_FINGERPRINT);
    expect(body.data.attributes.metadata).toEqual({
      env: "prod",
      fingerprint: { scheme: "tamga-install-v1", source: "installation-id" },
    });
  });

  describe("fromFile", () => {
    let dir: string;
    beforeEach(async () => {
      dir = await mkdtemp(join(tmpdir(), "tamga-id-"));
    });
    afterEach(() => rm(dir, { recursive: true, force: true }));

    it("persists the identity in one private file and leaves no temp file", async () => {
      const path = join(dir, "installation");
      const id = await InstallationIdentity.fromFile(path).id();
      expect(await InstallationIdentity.fromFile(path).id()).toBe(id);
      expect(await readdir(dir)).toEqual(["installation"]);
      expect((await stat(path)).mode & 0o777).toBe(0o600);
    });

    it("reports an unreadable path as a storage error", async () => {
      await writeFile(join(dir, "file"), "");
      const error = await InstallationIdentity.fromFile(join(dir, "file", "installation"))
        .id()
        .catch((e: unknown) => e);
      expect((error as InstallationIdentityError).kind).toBe("storage");
    });
  });
});

describe("heartbeat sequence", () => {
  it("sends null first, then the saved value, with one boot nonce per process", async () => {
    const { storage, read } = memory();
    const fetchMock = mockSequence(pinged("s1", "ENROLLED"), pinged("s2"));
    const identity = new InstallationIdentity(storage);

    const first = await client().pingHeartbeatWithSequence("m-1", identity);
    expect(first.sequenceStatus).toBe("ENROLLED");
    expect(read().sequence).toBe("s1");
    await client().pingHeartbeatWithSequence("m-1", identity);
    expect(read().sequence).toBe("s2");

    const bodies = [0, 1].map(
      (i) => (sentJsonBody(nthCall(fetchMock, i)[1]) as { meta: { sequence: string | null; boot: string } }).meta,
    );
    expect(bodies.map((b) => b.sequence)).toEqual([null, "s1"]);
    expect(bodies[0]?.boot).toMatch(/^[A-Za-z0-9_-]{16,64}$/);
    expect(bodies[1]?.boot).toBe(bodies[0]?.boot);
  });

  it("serialises concurrent pings so each presents the previous answer", async () => {
    const fetchMock = mockSequence(pinged("s1"), pinged("s2"));
    const identity = new InstallationIdentity(memory().storage);
    const tamga = client();

    await Promise.all([
      tamga.pingHeartbeatWithSequence("m-1", identity),
      tamga.pingHeartbeatWithSequence("m-1", identity),
    ]);

    expect((sentJsonBody(nthCall(fetchMock, 1)[1]) as { meta: { sequence: string } }).meta.sequence).toBe("s1");
  });

  it("keeps the stored value when an older server answers without one", async () => {
    const { storage, read } = memory(record("s1"));
    mockSequence(pinged(undefined));
    const answer = await client().pingHeartbeatWithSequence("m-1", new InstallationIdentity(storage));
    expect(answer.sequenceStatus).toBeUndefined();
    expect(read().sequence).toBe("s1");
  });

  it("carries the server's answer when the new value cannot be saved", async () => {
    const storage: InstallationStorage = {
      load: () => Promise.resolve(new TextEncoder().encode(record("s1"))),
      store: () => Promise.reject(new Error("disk full")),
    };
    mockSequence(pinged("s2", "REGRESSED"));
    const error = (await client()
      .pingHeartbeatWithSequence("m-1", new InstallationIdentity(storage))
      .catch((e: unknown) => e)) as InstallationIdentityError;
    expect(error.kind).toBe("storage");
    expect(error.heartbeat?.sequenceStatus).toBe("REGRESSED");
  });

  it("sends no body without an identity", async () => {
    const fetchMock = mockSequence(pinged(undefined));
    await client().pingHeartbeat("m-1");
    expect(nthCall(fetchMock, 0)[1].body).toBeUndefined();
  });

  it("reports a non-OK status and a persistence failure from the scheduler", async () => {
    vi.useFakeTimers();
    let fail = false;
    const storage: InstallationStorage = {
      load: () => Promise.resolve(new TextEncoder().encode(record("s1"))),
      store: () => (fail ? Promise.reject(new Error("disk full")) : Promise.resolve()),
    };
    const fetchMock = mockSequence(pinged("s2", "DUPLICATE"), pinged("s3", "OK"), pinged("s4", "UNKNOWN"));
    const statuses: string[] = [];
    const errors: string[] = [];
    const tamga = client();
    tamga.startHeartbeat("m-1", 1000, {
      identity: new InstallationIdentity(storage),
      onSequenceStatus: (status) => statuses.push(status),
      onSequenceError: (error) => errors.push(error.kind),
    });

    await vi.advanceTimersByTimeAsync(1000);
    await vi.advanceTimersByTimeAsync(1000);
    fail = true;
    await vi.advanceTimersByTimeAsync(1000);
    tamga.dispose();

    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(statuses).toEqual(["DUPLICATE", "UNKNOWN"]);
    expect(errors).toEqual(["storage"]);
  });

  it("keeps ignoring other ping failures in the scheduler", async () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn().mockRejectedValue(new Error("offline"));
    vi.stubGlobal("fetch", fetchMock);
    const onSequenceError = vi.fn();
    const tamga = client();
    tamga.startHeartbeat("m-1", 1000, { identity: new InstallationIdentity(memory().storage), onSequenceError });
    await vi.advanceTimersByTimeAsync(2000);
    tamga.dispose();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(onSequenceError).not.toHaveBeenCalled();
  });
});

describe("identity files shared by processes", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "tamga-lock-"));
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it("creates one id when several identities start at once", async () => {
    const path = join(dir, "identity");
    const ids = await Promise.all(Array.from({ length: 8 }, () => InstallationIdentity.fromFile(path).id()));
    expect(new Set(ids).size).toBe(1);
    expect(await readdir(dir)).toEqual(["identity"]);
  });

  it("does not let two holders of one file present the same value", async () => {
    const path = join(dir, "identity");
    let issued = 0;
    const fetch = vi.fn(async (_url: unknown, _init?: RequestInit) => {
      await new Promise((resolve) => setTimeout(resolve, 20));
      issued += 1;
      return pinged(`s${issued}`).clone();
    });
    vi.stubGlobal("fetch", fetch);
    const sdk = client();
    await Promise.all(
      [1, 2, 3].map(() => sdk.pingHeartbeatWithSequence("m-1", InstallationIdentity.fromFile(path))),
    );
    const sent = fetch.mock.calls.map(
      ([, init]) => (JSON.parse(init?.body as string) as { meta: { sequence: string | null } }).meta.sequence,
    );
    expect(sent).toEqual([null, "s1", "s2"]);
  });

  it("takes over the lock of a dead process and keeps a live one", async () => {
    const lock = join(dir, "x.lock");
    const timings = { timeoutMs: 120, staleMs: 60, refreshMs: 10, pollMs: 5 };
    await writeFile(lock, "dead");
    const past = new Date(Date.now() - 10_000);
    await utimes(lock, past, past);
    await withFileLock(fsPromises, lock, async () => {
      await new Promise((resolve) => setTimeout(resolve, 100));
      await expect(withFileLock(fsPromises, lock, async () => 1, timings)).rejects.toMatchObject({ kind: "storage" });
    }, timings);
    expect(await readdir(dir)).toEqual([]);
  });

  it("pings without the sequence and reports when the identity cannot be read", async () => {
    vi.useFakeTimers();
    const fetch = mockSequence(pinged(undefined), pinged(undefined));
    const errors: InstallationIdentityError[] = [];
    const warning = vi.spyOn(process, "emitWarning").mockImplementation(() => undefined);
    const stop = client().startHeartbeat("m-1", 1000, {
      identity: new InstallationIdentity(memory("junk").storage),
      onSequenceError: (error) => {
        errors.push(error);
        return errors.length === 1 ? Promise.reject(new Error("rejected")) : undefined;
      },
    });
    await vi.advanceTimersByTimeAsync(2100);
    stop();
    expect(errors).toHaveLength(2);
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(nthCall(fetch, 0)[1].body).toBeUndefined();
    expect(warning).toHaveBeenCalledWith(expect.stringContaining("rejected"));
    warning.mockRestore();
  });

  it("survives a status callback that throws", async () => {
    vi.useFakeTimers();
    mockSequence(pinged("a", "DUPLICATE"), pinged("b", "DUPLICATE"));
    const warning = vi.spyOn(process, "emitWarning").mockImplementation(() => undefined);
    let calls = 0;
    const stop = client().startHeartbeat("m-1", 1000, {
      identity: new InstallationIdentity(memory().storage),
      onSequenceStatus: () => {
        calls += 1;
        throw new Error("thrown");
      },
    });
    await vi.advanceTimersByTimeAsync(2100);
    stop();
    expect(calls).toBe(2);
    expect(warning).toHaveBeenCalledTimes(2);
    warning.mockRestore();
  });
});

describe("lock loss and fallbacks", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "tamga-loss-"));
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it("does not save after the lock was taken over", async () => {
    const path = join(dir, "identity");
    const identity = InstallationIdentity.fromFile(path);
    await identity.id();
    const before = await readFile(path, "utf8");
    vi.stubGlobal("fetch", vi.fn(async () => {
      await writeFile(`${path}.lock`, "someone else");
      return pinged("s1");
    }));

    await expect(client().pingHeartbeatWithSequence("m-1", identity)).rejects.toMatchObject({
      kind: "storage",
      message: expect.stringContaining("took over"),
    });
    expect(await readFile(path, "utf8")).toBe(before);
    expect(await readFile(`${path}.lock`, "utf8")).toBe("someone else");
  });

  it("pings and warns when the identity cannot be read and nobody listens", async () => {
    vi.useFakeTimers();
    const fetch = mockSequence(pinged(undefined));
    const warning = vi.spyOn(process, "emitWarning").mockImplementation(() => undefined);
    const stop = client().startHeartbeat("m-1", 1000, {
      identity: new InstallationIdentity(memory("junk").storage),
    });
    await vi.advanceTimersByTimeAsync(1100);
    stop();
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(warning).toHaveBeenCalledWith(expect.stringContaining("not readable"));
    warning.mockRestore();
  });
});

describe("Tamga-Environment", () => {
  it("is sent when configured and absent otherwise", async () => {
    const fetchMock = mockSequence(pinged(undefined), pinged(undefined));
    await new TamgaClient({ accountId: "a", baseUrl: "https://api.test", environment: "sandbox" }).pingHeartbeat("m");
    await client().pingHeartbeat("m");
    expect(new Headers(nthCall(fetchMock, 0)[1].headers).get("Tamga-Environment")).toBe("sandbox");
    expect(new Headers(nthCall(fetchMock, 1)[1].headers).has("Tamga-Environment")).toBe(false);
  });

  it("refuses an empty value", () => {
    expect(() => new TamgaClient({ accountId: "a", baseUrl: "https://api.test", environment: " " })).toThrow();
  });
});
