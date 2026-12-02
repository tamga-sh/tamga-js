/**
 * Reader selection on Windows and macOS, with the koffi loader controlled: the
 * installed, missing and installed-but-broken outcomes. Uses a mocked loader
 * because the real koffi is installed here; the packed-install CI job covers the
 * real "without koffi" case.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const loaded = vi.hoisted(() => ({ value: { ok: false, installed: false } as unknown }));

vi.mock("../src/hardware/koffi.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../src/hardware/koffi.js")>()),
  importKoffi: () => Promise.resolve(loaded.value),
  requireKoffi: () => loaded.value,
}));

import { createReader, createReaderSync } from "../src/hardware/runtime.js";

function fakePlatform(platform: string): void {
  vi.stubGlobal(
    "process",
    new Proxy(process, { get: (target, key) => (key === "platform" ? platform : Reflect.get(target, key)) }),
  );
}

beforeEach(() => {
  loaded.value = { ok: false, installed: false };
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe.each([
  ["win32", "os-machine-id"],
  ["darwin", "platform-uuid"],
] as const)("%s", (platform, source) => {
  it("says to install koffi when it is not installed", async () => {
    fakePlatform(platform);
    for (const reader of [await createReader(), createReaderSync()]) {
      expect(reader.platform).toBe(platform);
      expect(reader.read(source)).toEqual([
        { ok: false, reason: "not-on-this-platform", hint: expect.stringContaining("npm i koffi") },
      ]);
    }
  });

  it("reports an io-error when koffi is installed but will not load", async () => {
    fakePlatform(platform);
    loaded.value = { ok: false, installed: true };
    for (const reader of [await createReader(), createReaderSync()]) {
      expect(reader.read(source)).toEqual([
        {
          ok: false,
          reason: "io-error",
          osCode: "koffi-load-failed",
          hint: expect.stringContaining("failed to load"),
        },
      ]);
    }
  });

  it("builds the native reader when koffi loads", async () => {
    fakePlatform(platform);
    // A koffi whose every native call fails: the reader must turn that into an io-error, not throw.
    loaded.value = {
      ok: true,
      koffi: {
        load: () => {
          throw Object.assign(new Error("no library"), { code: "ERR_DLOPEN_FAILED" });
        },
      },
    };
    for (const reader of [await createReader(), createReaderSync()]) {
      expect(reader.platform).toBe(platform);
      expect(reader.read(source)).toEqual([{ ok: false, reason: "io-error", osCode: "ERR_DLOPEN_FAILED" }]);
    }
  });
});

describe("an unsupported operating system", () => {
  it("has no hardware source and a hint that says so", async () => {
    fakePlatform("freebsd");
    for (const reader of [await createReader(), createReaderSync()]) {
      expect(reader.platform).toBe("other");
      expect(reader.unavailableHint).toMatch(/Node\.js only/);
    }
  });
});
