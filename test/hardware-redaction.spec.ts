/**
 * No raw value ever reaches an error, a message, a stack, a `cause` chain, an
 * inspected object or JSON. The fakes below carry a recognisable marker as the
 * raw value (and in the messages of the errors their native calls throw), and
 * every failure path of the readers and the detector is checked for it.
 */

import { inspect } from "node:util";

import { describe, expect, it } from "vitest";

import { detectWith } from "../src/hardware/detector.js";
import { NoUsableSourceError } from "../src/hardware/errors.js";
import { MacReader } from "../src/hardware/macos.js";
import type { ReadOutcome, SourceReader } from "../src/hardware/reading.js";
import { WindowsReader } from "../src/hardware/windows.js";
import { fakeKoffi, writeOut } from "./helpers/fakeKoffi.js";
import { buildKoffi, newState } from "./helpers/fakeWin32.js";

const MARKER = "RAWSECRET-9F3A";
const UUID = "123e4567-e89b-42d3-a456-426614174000";

/** Everything an observer could read off a caught value, including its whole cause chain. */
function everything(value: unknown): string {
  const seen = new Set<unknown>();
  const parts: string[] = [];
  const visit = (current: unknown): void => {
    if (current === null || current === undefined || seen.has(current)) return;
    seen.add(current);
    parts.push(inspect(current, { depth: 8, showHidden: true }));
    try {
      parts.push(JSON.stringify(current) ?? "");
    } catch {
      // circular or unserialisable: inspect above covers it
    }
    if (current instanceof Error) {
      parts.push(current.message, current.stack ?? "", String(current));
      visit((current as { cause?: unknown }).cause);
    }
  };
  visit(value);
  return parts.join("\n");
}

function caught(run: () => unknown): unknown {
  try {
    run();
  } catch (error) {
    return error;
  }
  throw new Error("expected a throw");
}

describe("detector failure paths", () => {
  const readerOf = (outcomes: readonly ReadOutcome[]): SourceReader => ({ platform: "linux", read: () => outcomes });

  it.each([
    ["a placeholder", [{ ok: true, raw: { kind: "text", text: "None" } }]],
    ["an unusable value", [{ ok: true, raw: { kind: "text", text: `${MARKER}\u0001` } }]],
    ["a non-ASCII value", [{ ok: true, raw: { kind: "text", text: `${MARKER}é` } }]],
    ["an io-error", [{ ok: false, reason: "io-error", osCode: "EIO" }]],
  ] as const)("a NoUsableSourceError from %s never carries the value", (_name, outcomes) => {
    const error = caught(() => detectWith(readerOf(outcomes as unknown as ReadOutcome[]), UUID, { sources: ["boot-disk-serial"] }));
    expect(error).toBeInstanceOf(NoUsableSourceError);
    expect(everything(error)).not.toContain(MARKER);
  });

  it("a successful result shows the hash, the source and the strength, and not the value it came from", () => {
    const result = detectWith(
      readerOf([{ ok: true, raw: { kind: "text", text: MARKER } }]),
      UUID,
      { sources: ["boot-disk-serial"] },
    );
    expect(everything(result)).not.toContain(MARKER);
    expect(String(result)).not.toContain(MARKER);
  });

  it("an invalid namespace error does not echo what was passed", () => {
    const error = caught(() => detectWith(readerOf([]), `${MARKER}-not-a-uuid`));
    expect(everything(error)).not.toContain(MARKER);
  });
});

describe("Windows reader failure paths", () => {
  it("never puts a raw value or a native error's message into a failure", () => {
    const state = newState();
    state.guid = MARKER;
    state.serials = new Map([[0, MARKER]]);
    const base = buildKoffi(state);
    const throwing = {
      ...base,
      load: (path: string) => {
        const lib = base.load(path);
        return {
          func: (proto: string) => {
            const fn = lib.func(proto);
            // Every native call throws an error whose message carries the marker.
            return /RegQueryValueExW|DeviceIoControl/.test(proto)
              ? () => {
                  throw Object.assign(new Error(`failed on ${MARKER}`), { cause: new Error(MARKER) });
                }
              : fn;
          },
        };
      },
    };
    const reader = new WindowsReader(throwing);
    for (const source of ["os-machine-id", "boot-disk-serial"] as const) {
      const outcomes = reader.read(source);
      expect(everything(outcomes)).not.toContain(MARKER);
      expect(outcomes[0]).toMatchObject({ ok: false, reason: "io-error" });
    }
  });

  it("never carries the value through the success-then-reject path", () => {
    const state = newState();
    state.guid = MARKER;
    state.registryError = 1018;
    expect(everything(new WindowsReader(buildKoffi(state)).read("os-machine-id"))).not.toContain(MARKER);
  });
});

describe("macOS reader failure paths", () => {
  it("never puts a raw value or a native error's message into a failure", () => {
    const koffi = fakeKoffi({
      IOServiceMatching: () => 5,
      IOServiceGetMatchingService: () => 7,
      IOObjectRelease: () => 0,
      CFStringCreateWithCString: () => 11,
      IORegistryEntryCreateCFProperty: () => 13,
      CFGetTypeID: () => 1,
      CFStringGetTypeID: () => 1,
      CFStringGetLength: () => MARKER.length,
      CFStringGetMaximumSizeForEncoding: () => MARKER.length * 4,
      CFStringGetCString: (_value, buffer) => {
        writeOut(buffer, Buffer.from(`${MARKER}\0`));
        throw Object.assign(new Error(`copy failed for ${MARKER}`), { cause: new Error(MARKER) });
      },
      CFRelease: () => undefined,
    });
    const outcomes = new MacReader(koffi).read("platform-uuid");
    expect(outcomes[0]).toMatchObject({ ok: false, reason: "io-error" });
    expect(everything(outcomes)).not.toContain(MARKER);
  });
});
