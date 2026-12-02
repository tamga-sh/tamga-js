import { afterEach, describe, expect, it, vi } from "vitest";

import * as browserRuntime from "../src/hardware/runtime.browser.js";
import { createReader, createReaderSync, readerPlatform } from "../src/hardware/runtime.js";
import { UnavailableReader } from "../src/hardware/unavailable.js";

afterEach(() => {
  vi.unstubAllGlobals();
});

const EXPECTED =
  process.platform === "linux" || process.platform === "win32" || process.platform === "darwin"
    ? process.platform
    : "other";

describe("the Node runtime", () => {
  it("reports this machine's platform", () => {
    expect(readerPlatform()).toBe(EXPECTED);
  });

  it("builds a reader for this platform, in both the async and the sync variant", async () => {
    expect((await createReader()).platform).toBe(EXPECTED);
    expect(createReaderSync().platform).toBe(EXPECTED);
  });

  it("treats Deno as unsupported even though it presents a Node-shaped process", async () => {
    vi.stubGlobal("Deno", {});
    expect(readerPlatform()).toBe("other");
    const reader = await createReader();
    expect(reader.platform).toBe("other");
    expect(reader.unavailableHint).toMatch(/Node\.js only/);
    expect(createReaderSync().platform).toBe("other");
  });

  it("treats Bun as unsupported through process.versions.bun, and Deno through process.versions.deno", () => {
    for (const runtime of ["bun", "deno"]) {
      vi.stubGlobal(
        "process",
        new Proxy(process, {
          get: (target, key) =>
            key === "versions" ? { ...target.versions, [runtime]: "1.0.0" } : Reflect.get(target, key),
        }),
      );
      expect(readerPlatform()).toBe("other");
      expect(createReaderSync().unavailableHint).toMatch(/Node\.js only/);
      vi.unstubAllGlobals();
    }
  });

  it("is unsupported when there is no process at all, as in a browser worker", () => {
    vi.stubGlobal("process", undefined);
    expect(readerPlatform()).toBe("other");
    expect(createReaderSync().read("permanent-mac")).toEqual([
      expect.objectContaining({ ok: false, reason: "not-on-this-platform" }),
    ]);
  });
});

describe("the browser runtime", () => {
  it("has no platform and reads nothing, with a hint that says why", async () => {
    expect(browserRuntime.readerPlatform()).toBe("other");
    for (const reader of [await browserRuntime.createReader(), browserRuntime.createReaderSync()]) {
      expect(reader.unavailableHint).toMatch(/Node\.js only/);
      expect(reader.read("boot-disk-serial")).toEqual([
        { ok: false, reason: "not-on-this-platform", hint: reader.unavailableHint },
      ]);
    }
  });
});

describe("UnavailableReader", () => {
  const missingBridge = { reason: "not-on-this-platform", hint: "npm i koffi" } as const;
  const brokenBridge = { reason: "io-error", osCode: "koffi-load-failed", hint: "koffi failed" } as const;

  it("reports sources that exist on the platform with the hint", () => {
    expect(new UnavailableReader("darwin", missingBridge).read("platform-uuid")).toEqual([
      { ok: false, reason: "not-on-this-platform", hint: "npm i koffi" },
    ]);
  });

  it("carries the OS code of a broken bridge", () => {
    expect(new UnavailableReader("win32", brokenBridge).read("os-machine-id")).toEqual([
      { ok: false, reason: "io-error", osCode: "koffi-load-failed", hint: "koffi failed" },
    ]);
  });

  it("gives no hint for a source that does not exist on the platform at all", () => {
    expect(new UnavailableReader("darwin", missingBridge).read("os-machine-id")).toEqual([
      { ok: false, reason: "not-on-this-platform" },
    ]);
  });
});
