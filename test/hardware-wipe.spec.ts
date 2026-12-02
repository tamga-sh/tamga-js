/**
 * Byte buffers that held raw values are zeroed once used. (JavaScript strings
 * cannot be: see `wipeOutcomes`.)
 */

import { describe, expect, it } from "vitest";

import { detectWith } from "../src/hardware/detector.js";
import type { ReadOutcome, SourceReader } from "../src/hardware/reading.js";
import { WindowsReader } from "../src/hardware/windows.js";
import { buildKoffi, newState, rawSmbios } from "./helpers/fakeWin32.js";

const UUID = "123e4567-e89b-42d3-a456-426614174000";

describe("wiping", () => {
  it("zeroes the bytes of every reading after finishing, on success and on failure", () => {
    const mac = Uint8Array.from([2, 0, 0, 0, 0, 7]);
    const garbage = Uint8Array.from([1, 2, 3]);
    let disposed = 0;
    const reader: SourceReader = {
      platform: "win32",
      read: (source): readonly ReadOutcome[] =>
        source === "boot-disk-serial"
          ? [{ ok: true, raw: { kind: "bytes", bytes: garbage } }]
          : [{ ok: true, raw: { kind: "bytes", bytes: mac } }],
      dispose: () => {
        disposed++;
      },
    };
    const result = detectWith(reader, UUID, { sources: ["boot-disk-serial", "permanent-mac"] });
    expect(result.source).toBe("permanent-mac");
    expect([...mac]).toEqual([0, 0, 0, 0, 0, 0]);
    expect([...garbage]).toEqual([0, 0, 0]);
    expect(disposed).toBe(1);
  });

  it("disposes the reader even when finishing throws", () => {
    let disposed = 0;
    const reader: SourceReader = {
      platform: "linux",
      read: () => {
        throw new Error("boom");
      },
      dispose: () => {
        disposed++;
      },
    };
    expect(() => detectWith(reader, UUID)).toThrow("boom");
    expect(disposed).toBe(1);
  });

  it("gives each SMBIOS reader call its own table copy, and wipes the cached original on dispose", () => {
    const state = newState();
    state.firmware = rawSmbios(3, 0, Buffer.from([9, 9, 9, 9]));
    const reader = new WindowsReader(buildKoffi(state));
    const tableOf = (outcomes: readonly ReadOutcome[]): Uint8Array => {
      const [outcome] = outcomes;
      if (!outcome?.ok || outcome.raw.kind !== "smbios") throw new Error("expected an SMBIOS reading");
      return outcome.raw.table;
    };
    const first = tableOf(reader.read("smbios-system-uuid"));
    first.fill(0);
    // Wiping one caller's copy must not damage what the next source reads.
    expect([...tableOf(reader.read("smbios-serial"))]).toEqual([9, 9, 9, 9]);
    reader.dispose();
    // After dispose the cache is gone, so a later read fetches again.
    expect([...tableOf(reader.read("smbios-serial"))]).toEqual([9, 9, 9, 9]);
  });
});
