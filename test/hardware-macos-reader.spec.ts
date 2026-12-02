import { describe, expect, it } from "vitest";

import { MacReader } from "../src/hardware/macos.js";
import { fakeKoffi, writeOut } from "./helpers/fakeKoffi.js";
import type { Handler } from "./helpers/fakeKoffi.js";

const CF_STRING_TYPE = 7;

interface MacState {
  /** Property values by key. A number means "not a CFString" (its CF type id). */
  properties: Map<string, string | number>;
  service: number;
  matchingNull: boolean;
  keyNull: boolean;
  copyFails: boolean;
  /** Live CF objects (created and not yet released). */
  liveObjects: Set<number>;
  releasedServices: number[];
  consumedMatching: number;
}

function newState(): MacState {
  return {
    properties: new Map([
      ["IOPlatformUUID", "11111111-2222-3333-4444-555555555555"],
      ["IOPlatformSerialNumber", "C02TESTSERIAL"],
    ]),
    service: 77,
    matchingNull: false,
    keyNull: false,
    copyFails: false,
    liveObjects: new Set(),
    releasedServices: [],
    consumedMatching: 0,
  };
}

function build(state: MacState) {
  let next = 1000;
  const keys = new Map<number, string>();
  const values = new Map<number, string | number>();
  const handlers: Record<string, Handler> = {
    IOServiceMatching: () => (state.matchingNull ? null : 5),
    IOServiceGetMatchingService: (_port, matching) => {
      if (matching === 5) state.consumedMatching++;
      return state.service;
    },
    IOObjectRelease: (service) => {
      state.releasedServices.push(service as number);
      return 0;
    },
    CFStringCreateWithCString: (_alloc, text) => {
      if (state.keyNull) return null;
      const id = next++;
      keys.set(id, text as string);
      state.liveObjects.add(id);
      return id;
    },
    IORegistryEntryCreateCFProperty: (_service, key) => {
      const value = state.properties.get(keys.get(key as number) ?? "");
      if (value === undefined) return null;
      const id = next++;
      values.set(id, value);
      state.liveObjects.add(id);
      return id;
    },
    CFGetTypeID: (value) => (typeof values.get(value as number) === "string" ? CF_STRING_TYPE : 99),
    CFStringGetTypeID: () => CF_STRING_TYPE,
    CFStringGetLength: (value) => String(values.get(value as number)).length,
    CFStringGetMaximumSizeForEncoding: (length) => (length as number) * 4,
    CFStringGetCString: (value, buffer, size) => {
      if (state.copyFails) return 0;
      const bytes = Buffer.from(`${values.get(value as number)}\0`, "utf8");
      if (bytes.length > (size as number)) return 0;
      writeOut(buffer, bytes);
      return 1;
    },
    CFRelease: (object) => {
      state.liveObjects.delete(object as number);
    },
  };
  return fakeKoffi(handlers);
}

describe("MacReader", () => {
  it("reads IOPlatformUUID as platform-uuid", () => {
    const state = newState();
    expect(new MacReader(build(state)).read("platform-uuid")).toEqual([
      { ok: true, raw: { kind: "text", text: "11111111-2222-3333-4444-555555555555" } },
    ]);
  });

  it("reads IOPlatformSerialNumber as smbios-serial", () => {
    const state = newState();
    expect(new MacReader(build(state)).read("smbios-serial")).toEqual([
      { ok: true, raw: { kind: "text", text: "C02TESTSERIAL" } },
    ]);
  });

  it("releases every CF object and the service on the success path, and hands the matching dictionary over", () => {
    const state = newState();
    new MacReader(build(state)).read("platform-uuid");
    expect(state.liveObjects.size).toBe(0);
    expect(state.releasedServices).toEqual([77]);
    expect(state.consumedMatching).toBe(1);
  });

  it("reports missing and still releases everything when the property does not exist", () => {
    const state = newState();
    state.properties.clear();
    expect(new MacReader(build(state)).read("platform-uuid")).toEqual([{ ok: false, reason: "missing" }]);
    expect(state.liveObjects.size).toBe(0);
    expect(state.releasedServices).toEqual([77]);
  });

  it("reports missing for a property that is not a string, and releases it", () => {
    const state = newState();
    state.properties.set("IOPlatformUUID", 12345);
    expect(new MacReader(build(state)).read("platform-uuid")).toEqual([{ ok: false, reason: "missing" }]);
    expect(state.liveObjects.size).toBe(0);
  });

  it("reports missing when there is no platform expert service", () => {
    const state = newState();
    state.service = 0;
    expect(new MacReader(build(state)).read("platform-uuid")).toEqual([{ ok: false, reason: "missing" }]);
    expect(state.releasedServices).toEqual([]);
  });

  it("reports missing, and releases everything, when the string cannot be copied out as UTF-8", () => {
    const state = newState();
    state.copyFails = true;
    expect(new MacReader(build(state)).read("platform-uuid")).toEqual([{ ok: false, reason: "missing" }]);
    expect(state.liveObjects.size).toBe(0);
    expect(state.releasedServices).toEqual([77]);
  });

  it("reports io-error when the key string cannot be created, and releases the service", () => {
    const state = newState();
    state.keyNull = true;
    expect(new MacReader(build(state)).read("platform-uuid")).toEqual([
      { ok: false, reason: "io-error", osCode: "CFStringCreateWithCString" },
    ]);
    expect(state.releasedServices).toEqual([77]);
  });

  it("reports io-error when the matching dictionary cannot be created", () => {
    const state = newState();
    state.matchingNull = true;
    expect(new MacReader(build(state)).read("platform-uuid")).toEqual([
      { ok: false, reason: "io-error", osCode: "IOServiceMatching" },
    ]);
  });

  it("reports missing for a string that holds a NUL, instead of cutting it short", () => {
    const state = newState();
    state.properties.set("IOPlatformSerialNumber", "ABC\0DEF");
    expect(new MacReader(build(state)).read("smbios-serial")).toEqual([{ ok: false, reason: "missing" }]);
    expect(state.liveObjects.size).toBe(0);
  });

  it("refuses a property longer than any real id", () => {
    const state = newState();
    state.properties.set("IOPlatformUUID", "x".repeat(5000));
    expect(new MacReader(build(state)).read("platform-uuid")).toEqual([{ ok: false, reason: "missing" }]);
    expect(state.liveObjects.size).toBe(0);
  });

  it.each(["os-machine-id", "boot-disk-serial", "permanent-mac", "smbios-system-uuid"] as const)(
    "reports %s as not on this platform",
    (source) => {
      expect(new MacReader(build(newState())).read(source)).toEqual([
        { ok: false, reason: "not-on-this-platform" },
      ]);
    },
  );

  it("turns a native-load failure into an io-error rather than throwing", () => {
    const reader = new MacReader({
      ...build(newState()),
      load: () => {
        throw Object.assign(new Error("no framework"), { code: "ERR_DLOPEN_FAILED" });
      },
    });
    expect(reader.read("platform-uuid")).toEqual([
      { ok: false, reason: "io-error", osCode: "ERR_DLOPEN_FAILED" },
    ]);
  });

  it("never puts the raw value into a failure", () => {
    const state = newState();
    state.copyFails = true;
    expect(
      JSON.stringify(new MacReader(build(state)).read("platform-uuid")),
    ).not.toContain("11111111");
  });
});
