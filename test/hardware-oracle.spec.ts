/**
 * The Windows boot-disk oracle (`scripts/hardware-oracle.mjs`), checked two ways, on every OS:
 *
 * 1. a table of descriptor shapes, each with the class the contract calls for, against the
 *    oracle AND against the SDK's own parsers, so the two cannot disagree silently; and
 * 2. its placeholder list against the shared vectors and the code's own table, so the copy
 *    the smoke script relies on cannot drift.
 */

import { describe, expect, it } from "vitest";

import { expectedBootDiskClass, isPlaceholder as oracleIsPlaceholder, PLACEHOLDER_STRINGS as ORACLE_STRINGS } from "../scripts/hardware-oracle.mjs";
import { normaliseSerial } from "../src/hardware/parse/normalise.js";
import { isPlaceholder, PLACEHOLDER_STRINGS } from "../src/hardware/parse/placeholder.js";
import { gate } from "../src/hardware/parse/smbios.js";
import { descriptorSerial } from "../src/hardware/parse/windowsBuffers.js";
import { loadVector } from "./helpers/hardwareVectors.js";

const HEADER = 36;

/** A descriptor: a zeroed 36-byte header with SerialNumberOffset set, then `body` at byte 36 (or wherever `offset` points). */
function descriptor(body: number[], offset: number | "after-header" = "after-header", total?: number): Uint8Array {
  const bytes = new Uint8Array(total ?? HEADER + body.length);
  new DataView(bytes.buffer).setUint32(24, offset === "after-header" ? HEADER : offset, true);
  bytes.set(body, HEADER);
  return bytes;
}

/** Like {@link descriptor}, but with real, printable, terminated text planted at `at` inside the header. */
function withTextInHeader(at: number, text: string): Uint8Array {
  const bytes = descriptor(terminated("TAIL"), at);
  bytes.set(terminated(text), at);
  return bytes;
}

const ascii = (text: string): number[] => [...text].map((c) => c.charCodeAt(0));
const terminated = (text: string): number[] => [...ascii(text), 0];

type Expected = "value" | "missing" | "placeholder";

interface Shape {
  name: string;
  bytes: Uint8Array;
  expected: Expected;
  /** The serial, for the `value` class. */
  serial?: string;
}

const shapes: Shape[] = [
  { name: "a plain serial", bytes: descriptor(terminated("WD-12345678")), expected: "value", serial: "WD-12345678" },
  { name: "offset 0 (the disk reports no serial)", bytes: descriptor(terminated("SERIAL"), 0), expected: "missing" },
  { name: "offset 35, one below the header end", bytes: descriptor(terminated("SERIAL"), 35), expected: "missing" },
  { name: "offset 35 pointing at real text in the header (a reader that only rejects 0 would read it)", bytes: withTextInHeader(35, "HDR"), expected: "missing" },
  { name: "offset 30 pointing at real text in the header", bytes: withTextInHeader(30, "HDR"), expected: "missing" },
  { name: "offset 4, deep inside the header", bytes: descriptor(terminated("SERIAL"), 4), expected: "missing" },
  { name: "offset exactly 36 is the first legal one", bytes: descriptor(terminated("S36"), 36), expected: "value", serial: "S36" },
  { name: "offset equal to the length", bytes: descriptor([], HEADER), expected: "missing" },
  { name: "offset one past the length", bytes: descriptor(terminated("SERIAL"), HEADER + 7), expected: "missing" },
  { name: "offset 0xffffffff", bytes: descriptor(terminated("SERIAL"), 0xffffffff), expected: "missing" },
  { name: "no NUL before the end of the buffer", bytes: descriptor(ascii("UNTERMINATED")), expected: "missing" },
  { name: "the NUL is the very last byte (the shortest valid terminator)", bytes: descriptor(terminated("X1")), expected: "value", serial: "X1" },
  { name: "an empty string", bytes: descriptor([0]), expected: "missing" },
  { name: "blank after the ASCII trim: spaces", bytes: descriptor(terminated("    ")), expected: "missing" },
  { name: "blank after the ASCII trim: all six whitespace bytes", bytes: descriptor([0x20, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0]), expected: "missing" },
  { name: "ASCII whitespace around a serial is trimmed", bytes: descriptor([...ascii(" \t"), ...ascii("SN-1"), ...ascii(" \r\n"), 0]), expected: "value", serial: "SN-1" },
  { name: "interior space is kept", bytes: descriptor(terminated("A B")), expected: "value", serial: "A B" },
  { name: "a control byte inside", bytes: descriptor([...ascii("AB"), 0x1f, ...ascii("CD"), 0]), expected: "missing" },
  { name: "0x7f inside", bytes: descriptor([...ascii("AB"), 0x7f, 0]), expected: "missing" },
  { name: "0x80 inside", bytes: descriptor([...ascii("AB"), 0x80, 0]), expected: "missing" },
  { name: "0xff inside", bytes: descriptor([...ascii("AB"), 0xff, 0]), expected: "missing" },
  { name: "a non-breaking space (UTF-8 c2 a0) at the edge is not trimmed, and is not ASCII", bytes: descriptor([0xc2, 0xa0, ...ascii("SN"), 0]), expected: "missing" },
  { name: "the printable extremes 0x20 and 0x7e inside are fine", bytes: descriptor([...ascii("A"), 0x20, 0x7e, ...ascii("Z"), 0]), expected: "value", serial: "A ~Z" },
  { name: "a buffer shorter than the header: empty", bytes: new Uint8Array(0), expected: "missing" },
  { name: "a buffer shorter than the header: 35 bytes", bytes: new Uint8Array(35), expected: "missing" },
  { name: "a header only", bytes: descriptor([]), expected: "missing" },
  { name: "near miss: 'Default string.' with a dot", bytes: descriptor(terminated("Default string.")), expected: "value", serial: "Default string." },
  { name: "near miss: 'to be filled by o.e.m' without the final dot", bytes: descriptor(terminated("to be filled by o.e.m")), expected: "value", serial: "to be filled by o.e.m" },
  { name: "near miss: 0000000000000001", bytes: descriptor(terminated("0000000000000001")), expected: "value", serial: "0000000000000001" },
  { name: "near miss: 123456780", bytes: descriptor(terminated("123456780")), expected: "value", serial: "123456780" },
  { name: "near miss: abab (two-character units)", bytes: descriptor(terminated("abab")), expected: "value", serial: "abab" },
  { name: "repeated character: one character", bytes: descriptor(terminated("A")), expected: "placeholder" },
  { name: "repeated character: four", bytes: descriptor(terminated("AAAA")), expected: "placeholder" },
  { name: "repeated character is case-sensitive: aaAA is a value", bytes: descriptor(terminated("aaAA")), expected: "value", serial: "aaAA" },
  { name: "a repeated-character serial after trim", bytes: descriptor(terminated("  ZZZZZZZZ  ")), expected: "placeholder" },
  ...[...ORACLE_STRINGS].flatMap((text): Shape[] => [
    { name: `placeholder string ${JSON.stringify(text)}`, bytes: descriptor(terminated(text)), expected: "placeholder" },
    { name: `placeholder string ${JSON.stringify(text)} upper-cased`, bytes: descriptor(terminated(text.toUpperCase())), expected: "placeholder" },
    { name: `placeholder string ${JSON.stringify(text)} with whitespace around`, bytes: descriptor(terminated(`  ${text}\t`)), expected: "placeholder" },
  ]),
];

/** The class the SDK's own parsers give for a descriptor. */
function sdkClass(bytes: Uint8Array): { class: Expected; serial?: string } {
  const serial = descriptorSerial(bytes);
  if (serial === undefined) return { class: "missing" };
  const verdict = gate(normaliseSerial(serial));
  if (!verdict.ok) return { class: verdict.reason };
  return { class: "value", serial: verdict.value };
}

describe("boot-disk descriptor shapes", () => {
  it("has enough shapes to mean something", () => {
    expect(shapes.length).toBeGreaterThan(60);
  });

  it.each(shapes.map((shape) => [shape.name, shape] as const))("%s: the oracle and the SDK agree with the contract", (_name, shape) => {
    const oracle = expectedBootDiskClass(shape.bytes);
    expect(oracle.class).toBe(shape.expected);
    if (shape.expected === "value") expect("serial" in oracle ? oracle.serial : undefined).toBe(shape.serial);

    const sdk = sdkClass(shape.bytes);
    expect(sdk.class).toBe(oracle.class);
    if (oracle.class === "value") expect(sdk.serial).toBe("serial" in oracle ? oracle.serial : undefined);
  });

  it("names why a descriptor is missing", () => {
    expect(expectedBootDiskClass(descriptor(terminated("S"), 0))).toEqual({ class: "missing", why: "serial-offset-zero" });
    expect(expectedBootDiskClass(descriptor(terminated("S"), 35))).toEqual({ class: "missing", why: "offset-inside-header" });
    expect(expectedBootDiskClass(descriptor(ascii("S")))).toEqual({ class: "missing", why: "no-terminator" });
  });
});

describe("the oracle's placeholder list", () => {
  it("is the vectors' list of placeholder strings", () => {
    const { lists } = loadVector<{ lists: { strings: string[] } }>("placeholders.json");
    expect([...ORACLE_STRINGS].sort()).toEqual([...lists.strings].sort());
  });

  it("is the code's own table", () => {
    expect([...ORACLE_STRINGS].sort()).toEqual([...PLACEHOLDER_STRINGS].sort());
  });

  it("agrees with the code's rule on every vector case, uuids aside", () => {
    const { cases } = loadVector<{ cases: { kind: string; value: string }[] }>("placeholders.json");
    for (const { value } of cases.filter((c) => c.kind === "string")) {
      expect({ value, oracle: oracleIsPlaceholder(value) }).toEqual({ value, oracle: isPlaceholder(value) });
    }
  });
});
