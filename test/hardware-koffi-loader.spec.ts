import { createRequire } from "node:module";

import { describe, expect, it } from "vitest";

import { importKoffi, requireKoffi } from "../src/hardware/koffi.js";

const notFound = (code: string) =>
  Object.assign(new Error("Cannot find package 'koffi' imported from /app/node_modules/@tamga/sdk/dist/index.js"), {
    code,
  });

describe("importKoffi", () => {
  it("loads the real koffi when it is installed", async () => {
    const loaded = await importKoffi();
    expect(loaded.ok).toBe(true);
  });

  it("unwraps the default export of an ESM import", async () => {
    const koffi = { load: () => ({}) };
    expect(await importKoffi(() => Promise.resolve({ default: koffi }))).toEqual({ ok: true, koffi });
  });

  it.each(["ERR_MODULE_NOT_FOUND", "MODULE_NOT_FOUND"])(
    "reports not installed for %s naming koffi",
    async (code) => {
      expect(
        await importKoffi(() => Promise.reject(notFound(code))),
      ).toEqual({ ok: false, installed: false });
    },
  );

  it("reports installed-but-broken when koffi's own native module is missing", async () => {
    const error = Object.assign(new Error("Cannot find the native Koffi module"), {});
    expect(await importKoffi(() => Promise.reject(error))).toEqual({ ok: false, installed: true });
  });

  it("does not mistake a missing nested dependency for koffi being absent", async () => {
    const error = Object.assign(new Error("Cannot find package 'other' imported from koffi"), {
      code: "ERR_MODULE_NOT_FOUND",
    });
    expect(await importKoffi(() => Promise.reject(error))).toEqual({ ok: false, installed: true });
  });

  it("reports installed-but-broken for a module that is not koffi's shape", async () => {
    expect(await importKoffi(() => Promise.resolve({ unrelated: true }))).toEqual({
      ok: false,
      installed: true,
    });
  });

  it("tolerates a rejection that is not an Error", async () => {
    expect(await importKoffi(() => Promise.reject("nope"))).toEqual({ ok: false, installed: true });
  });
});

describe("requireKoffi", () => {
  it("loads the real koffi when it is installed", () => {
    const loaded = requireKoffi(createRequire(import.meta.url));
    expect(loaded.ok).toBe(true);
  });

  it("reports not installed", () => {
    expect(
      requireKoffi(() => {
        throw notFound("MODULE_NOT_FOUND");
      }),
    ).toEqual({ ok: false, installed: false });
  });

  it("reports installed-but-broken", () => {
    expect(
      requireKoffi(() => {
        throw new Error("dlopen failed");
      }),
    ).toEqual({ ok: false, installed: true });
  });

  it("reports installed-but-broken for the wrong shape", () => {
    expect(requireKoffi(() => 42)).toEqual({ ok: false, installed: true });
  });
});
