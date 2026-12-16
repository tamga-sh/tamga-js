import { describe, expect, it } from "vitest";

import { OfflineError } from "../src/offline/errors.js";
import {
  decodeState,
  emptyState,
  livePending,
  MAX_TOMBSTONES,
  MemoryStateBackend,
  PENDING_REQUEST_MAX_AGE_SECS,
  StateSealer,
  withTombstone,
  type OfflineStateRecord,
} from "../src/offline/state.js";

const ACCOUNT = "01936f3e-0000-7000-8000-00000000a001";
const PRODUCT = "01936f3e-0000-7000-8000-00000000d001";
const LICENSE = "01936f3e-0000-7000-8000-00000000b001";
const MACHINE = "01936f3e-0000-7000-8000-00000000e001";

const sealer = (key = "TAMGA-KEY", fp = "fp"): StateSealer => new StateSealer(key, ACCOUNT, PRODUCT, fp);

function full(): OfflineStateRecord {
  return {
    ...emptyState(),
    pending: { kind: "activate", nonce: "n", digest: "d", text: "tor1.x", created: 100 },
    installed: { bundle: "b", jti: "j", license_id: LICENSE, machine_id: MACHINE, iat: 5, exp: 0 },
    receipts: [{ jti: "r", text: "tor1.y", license_id: LICENSE, machine_id: MACHINE, created: 7 }],
    tombstones: ["t1", "t2"],
    high_water: 1000,
    writes: 3,
  };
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

describe("the sealed record", () => {
  it("round-trips every member", async () => {
    const state = full();
    expect(await sealer().open(await sealer().seal(state))).toEqual(state);
  });

  it("is nonce || ciphertext || tag, with a fresh nonce for every seal", async () => {
    const a = await sealer().seal(emptyState());
    const b = await sealer().seal(emptyState());
    expect(a.subarray(0, 12)).not.toEqual(b.subarray(0, 12));
    expect(a).not.toEqual(b);
  });

  it("does not hold any member in the clear", async () => {
    const sealed = new TextDecoder("latin1").decode(await sealer().seal(full()));
    expect(sealed).not.toContain("tor1.");
    expect(sealed).not.toContain(LICENSE);
  });

  it.each([
    ["another licence key", () => sealer("OTHER-KEY")],
    ["another fingerprint", () => sealer("TAMGA-KEY", "other")],
    ["another account", () => new StateSealer("TAMGA-KEY", "01936f3e-0000-7000-8000-00000000a002", PRODUCT, "fp")],
    ["another product", () => new StateSealer("TAMGA-KEY", ACCOUNT, "01936f3e-0000-7000-8000-00000000d002", "fp")],
  ])("does not open under %s", async (_name, other) => {
    const sealed = await sealer().seal(full());
    expect((await failure(other().open(sealed))).code).toBe("STATE_TAMPERED");
  });

  it("flags one flipped bit anywhere as STATE_TAMPERED", async () => {
    const sealed = await sealer().seal(full());
    for (const index of [0, 11, 12, Math.floor(sealed.length / 2), sealed.length - 1]) {
      const copy = new Uint8Array(sealed);
      copy[index] = (copy[index] ?? 0) ^ 1;
      expect((await failure(sealer().open(copy))).code, `byte ${index}`).toBe("STATE_TAMPERED");
    }
  });

  it("flags a truncated or empty record as STATE_TAMPERED", async () => {
    const sealed = await sealer().seal(full());
    expect((await failure(sealer().open(sealed.subarray(0, 20)))).code).toBe("STATE_TAMPERED");
    expect((await failure(sealer().open(new Uint8Array(0)))).code).toBe("STATE_TAMPERED");
    expect((await failure(sealer().open(sealed.subarray(0, sealed.length - 1)))).code).toBe("STATE_TAMPERED");
  });

  it("never lets the licence key into the error", async () => {
    const error = await failure(sealer("SUPER-SECRET-KEY").open(new Uint8Array(64)));
    expect(error.message).not.toContain("SUPER-SECRET-KEY");
  });
});

describe("decodeState", () => {
  const enc = (value: unknown): Uint8Array => new TextEncoder().encode(JSON.stringify(value));
  const good = (): Record<string, unknown> => JSON.parse(JSON.stringify(full())) as Record<string, unknown>;

  it("reads a record without its optional members", () => {
    expect(decodeState(enc({ v: 1, high_water: 0, writes: 0 }))).toEqual(emptyState());
  });

  it.each([
    ["not JSON", new TextEncoder().encode("{")],
    ["not an object", enc([])],
    ["a newer version", enc({ ...good(), v: 2 })],
    ["an unknown member", enc({ ...good(), extra: 1 })],
    ["a non-count high water", enc({ ...good(), high_water: -1 })],
    ["a fractional writes", enc({ ...good(), writes: 1.5 })],
    ["a pending of another kind", enc({ ...good(), pending: { ...(good().pending as object), kind: "deactivate" } })],
    ["a pending that is not an object", enc({ ...good(), pending: 5 })],
    ["an installed with an unknown member", enc({ ...good(), installed: { ...(good().installed as object), x: 1 } })],
    ["an installed that is not an object", enc({ ...good(), installed: [] })],
    ["a receipt with a malformed id", enc({ ...good(), receipts: [{ ...(good().receipts as object[])[0], license_id: "x" }] })],
    ["a receipt that is not an object", enc({ ...good(), receipts: [1] })],
    ["too many receipts", enc({ ...good(), receipts: Array.from({ length: 17 }, () => (good().receipts as object[])[0]) })],
    ["too many tombstones", enc({ ...good(), tombstones: Array.from({ length: MAX_TOMBSTONES + 1 }, () => "t") })],
    ["a tombstone that is not text", enc({ ...good(), tombstones: [1] })],
    ["receipts that are not a list", enc({ ...good(), receipts: {} })],
    ["invalid UTF-8", Uint8Array.from([0xff, 0xfe])],
  ])("refuses %s as STATE_TAMPERED", (_name, bytes) => {
    try {
      decodeState(bytes);
      expect.unreachable();
    } catch (error) {
      expect((error as OfflineError).code).toBe("STATE_TAMPERED");
    }
  });
});

describe("record helpers", () => {
  it("keeps only the last 16 tombstones, newest last", () => {
    let state = emptyState();
    for (let i = 0; i < 20; i++) state = withTombstone(state, `j${i}`);
    expect(state.tombstones).toHaveLength(MAX_TOMBSTONES);
    expect(state.tombstones[0]).toBe("j4");
    expect(state.tombstones.at(-1)).toBe("j19");
  });

  it("does not mutate the record it is given", () => {
    const before = emptyState();
    withTombstone(before, "x");
    expect(before.tombstones).toEqual([]);
  });

  it("drops a pending request only once it is older than 30 days", () => {
    const state = full();
    expect(livePending(state, 100 + PENDING_REQUEST_MAX_AGE_SECS)).toBeDefined();
    expect(livePending(state, 100 + PENDING_REQUEST_MAX_AGE_SECS + 1)).toBeUndefined();
    expect(livePending(emptyState(), 0)).toBeUndefined();
  });

  it("drops a pending request created more than 300 s after the trusted time, and keeps one at exactly 300 s", () => {
    const state = full();
    expect(livePending(state, 100 - 300)).toBeDefined();
    expect(livePending(state, 100 - 301)).toBeUndefined();
  });

  it("measures age on the system time and 'ahead' on the trusted time", () => {
    const state = full();
    expect(livePending(state, 100 - 1000, 100)).toBeDefined();
    expect(livePending(state, 100 + PENDING_REQUEST_MAX_AGE_SECS + 1, 10 ** 9)).toBeUndefined();
  });
});

describe("MemoryStateBackend", () => {
  it("starts empty and returns what was stored, as a copy", async () => {
    const backend = new MemoryStateBackend();
    expect(await backend.load()).toBeUndefined();
    const data = Uint8Array.from([1, 2, 3]);
    await backend.store(data);
    data[0] = 9;
    const loaded = await backend.load();
    expect(loaded).toEqual(Uint8Array.from([1, 2, 3]));
    (loaded as Uint8Array)[1] = 9;
    expect(await backend.load()).toEqual(Uint8Array.from([1, 2, 3]));
  });
});

describe("MemoryStateBackend.withLock", () => {
  it("runs tasks one at a time in order and survives a failing task", async () => {
    const backend = new MemoryStateBackend();
    const order: string[] = [];
    const slow = backend.withLock(async () => {
      order.push("a-start");
      await new Promise((resolve) => setTimeout(resolve, 15));
      order.push("a-end");
      return 1;
    });
    const failing = backend.withLock(() => Promise.reject(new Error("boom")));
    const last = backend.withLock(async () => {
      order.push("c");
      return 3;
    });
    await expect(failing).rejects.toThrow("boom");
    expect(await slow).toBe(1);
    expect(await last).toBe(3);
    expect(order).toEqual(["a-start", "a-end", "c"]);
  });
});

describe("hostile JSON in a stored record", () => {
  it("treats a __proto__ member as an unknown key and never pollutes Object.prototype", () => {
    const text = '{"v":1,"high_water":0,"writes":0,"__proto__":{"polluted":true}}';
    let code: string | undefined;
    try {
      decodeState(new TextEncoder().encode(text));
    } catch (error) {
      code = (error as OfflineError).code;
    }
    expect(code).toBe("STATE_TAMPERED");
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it("does the same for a __proto__ member of a nested record", () => {
    const text = '{"v":1,"high_water":0,"writes":0,"receipts":[{"__proto__":{"polluted":true}}]}';
    expect(() => decodeState(new TextEncoder().encode(text))).toThrow(OfflineError);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });
});
