/**
 * The ordered fallback and the failure pass-through of the finishing step, for
 * cases the shared vectors cannot express (they cannot materialise `EACCES`).
 */

import { describe, expect, it } from "vitest";

import { finalizeSource } from "../src/hardware/finalize.js";
import type { ReadOutcome } from "../src/hardware/reading.js";

const text = (value: string): ReadOutcome => ({ ok: true, raw: { kind: "text", text: value } });
const bytes = (...values: number[]): ReadOutcome => ({ ok: true, raw: { kind: "bytes", bytes: Uint8Array.from(values) } });

describe("ordered fallback", () => {
  it("reports permission-denied when the first existing candidate was refused and none is usable", () => {
    expect(
      finalizeSource("smbios-serial", [
        { ok: false, reason: "permission-denied" },
        { ok: false, reason: "missing", absent: true },
      ]),
    ).toEqual({ ok: false, reason: "permission-denied" });
  });

  it("falls through a refused candidate to a usable one", () => {
    expect(finalizeSource("smbios-serial", [{ ok: false, reason: "permission-denied" }, text("SN-1")])).toEqual({
      ok: true,
      value: "SN-1",
    });
  });

  it("carries the OS code of an io-error", () => {
    expect(finalizeSource("os-machine-id", [{ ok: false, reason: "io-error", osCode: "EIO" }])).toEqual({
      ok: false,
      reason: "io-error",
      osCode: "EIO",
    });
  });

  it("is missing when every candidate is absent, or there are none", () => {
    expect(finalizeSource("os-machine-id", [{ ok: false, reason: "missing", absent: true }])).toEqual({
      ok: false,
      reason: "missing",
    });
    expect(finalizeSource("os-machine-id", [])).toEqual({ ok: false, reason: "missing" });
  });

  it("passes not-on-this-platform and its hint straight through", () => {
    expect(
      finalizeSource("boot-disk-serial", [{ ok: false, reason: "not-on-this-platform", hint: "npm i koffi" }]),
    ).toEqual({ ok: false, reason: "not-on-this-platform", hint: "npm i koffi" });
  });

  it("has no value from a reading kind that does not belong to the source", () => {
    expect(finalizeSource("platform-uuid", [{ ok: true, raw: { kind: "udev", text: "E:ID_SERIAL_SHORT=SN-1\n" } }])).toEqual({
      ok: false,
      reason: "missing",
    });
    expect(
      finalizeSource("os-machine-id", [{ ok: true, raw: { kind: "smbios", major: 3, minor: 0, table: new Uint8Array() } }]),
    ).toEqual({ ok: false, reason: "missing" });
  });
});

describe("permanent-mac", () => {
  it("skips unusable interfaces and takes the first usable one, from text or bytes", () => {
    expect(finalizeSource("permanent-mac", [text("garbage"), text("00:00:00:00:00:00"), text("AA:BB:CC:DD:EE:01")])).toEqual({
      ok: true,
      value: "aa:bb:cc:dd:ee:01",
    });
    expect(finalizeSource("permanent-mac", [bytes(255, 255, 255, 255, 255, 255), bytes(2, 0, 0, 0, 0, 7)])).toEqual({
      ok: true,
      value: "02:00:00:00:00:07",
    });
  });

  it("is missing when nothing qualifies, and reports a listing that failed outright", () => {
    expect(finalizeSource("permanent-mac", [text("00:00:00:00:00:00")])).toEqual({ ok: false, reason: "missing" });
    expect(finalizeSource("permanent-mac", [{ ok: false, reason: "permission-denied" }])).toEqual({
      ok: false,
      reason: "permission-denied",
    });
    expect(finalizeSource("permanent-mac", [{ ok: false, reason: "missing", absent: true }])).toEqual({
      ok: false,
      reason: "missing",
    });
  });
});
