/**
 * Normalisers: raw bytes or text in, the one canonical form out, or `undefined`
 * for "this machine has no usable value" (the `missing` reason).
 *
 * All rules are ASCII-only and byte-based; see `ascii.ts`.
 */

import {
  asciiLower,
  asciiString,
  asciiTrim,
  hex,
  isAsciiHexDigit,
  isPrintableAscii,
  toBytes,
} from "./ascii.js";

const HYPHEN = 0x2d;
const COLON = 0x3a;

/** `8-4-4-4-12`, lowercase, from 16 bytes in RFC 4122 order. */
function formatUuid(bytes: Uint8Array): string {
  const digits = hex(bytes);
  return `${digits.slice(0, 8)}-${digits.slice(8, 12)}-${digits.slice(12, 16)}-${digits.slice(16, 20)}-${digits.slice(20)}`;
}

/**
 * Raw SMBIOS UUID bytes to a UUID. From SMBIOS 2.6 on (compared as a tuple, so
 * 3.0 swaps), the first three fields are little-endian: bytes 0-3, 4-5 and 6-7
 * are swapped. Before that they are in RFC 4122 order. This is the Linux
 * kernel's `dmi_scan.c` rule, so Windows and Linux agree on a dual-boot machine.
 */
export function normaliseUuidBytes(
  bytes: Uint8Array,
  major: number,
  minor: number,
): string | undefined {
  if (bytes.length !== 16) return undefined;
  const swap = major > 2 || (major === 2 && minor >= 6);
  if (!swap) return formatUuid(bytes);
  const reordered = Uint8Array.from([
    bytes[3], bytes[2], bytes[1], bytes[0],
    bytes[5], bytes[4],
    bytes[7], bytes[6],
    ...bytes.subarray(8),
  ] as number[]);
  return formatUuid(reordered);
}

/** A UUID as sysfs or IOKit print it: trimmed, exactly `8-4-4-4-12` ASCII hex digits, lowercased. */
export function normaliseUuidText(input: string | Uint8Array): string | undefined {
  const bytes = asciiTrim(toBytes(input));
  if (bytes.length !== 36) return undefined;
  for (let i = 0; i < 36; i++) {
    const byte = bytes[i] as number;
    const hyphen = i === 8 || i === 13 || i === 18 || i === 23;
    if (hyphen ? byte !== HYPHEN : !isAsciiHexDigit(byte)) return undefined;
  }
  return asciiLower(asciiString(bytes));
}

/** Trim, then a non-empty run of printable ASCII, or nothing. */
function printableAsciiOrUndefined(input: string | Uint8Array): string | undefined {
  const bytes = asciiTrim(toBytes(input));
  if (bytes.length === 0 || !isPrintableAscii(bytes)) return undefined;
  return asciiString(bytes);
}

/** A serial number: trimmed, printable ASCII only, case preserved. */
export function normaliseSerial(input: string | Uint8Array): string | undefined {
  return printableAsciiOrUndefined(input);
}

/** A machine-id or `MachineGuid`: as a serial, then lowercased. Its format is not validated. */
export function normaliseMachineId(input: string | Uint8Array): string | undefined {
  const value = printableAsciiOrUndefined(input);
  return value === undefined ? undefined : asciiLower(value);
}

/** A MAC as sysfs prints it: trimmed, six `:`-separated pairs of ASCII hex digits, lowercased. */
export function normaliseMacText(input: string | Uint8Array): string | undefined {
  const bytes = asciiTrim(toBytes(input));
  if (bytes.length !== 17) return undefined;
  for (let i = 0; i < 17; i++) {
    const byte = bytes[i] as number;
    if (i % 3 === 2 ? byte !== COLON : !isAsciiHexDigit(byte)) return undefined;
  }
  return asciiLower(asciiString(bytes));
}

/** A MAC from exactly six bytes. */
export function normaliseMacBytes(bytes: Uint8Array): string | undefined {
  if (bytes.length !== 6) return undefined;
  const pairs: string[] = [];
  for (const byte of bytes) pairs.push(byte.toString(16).padStart(2, "0"));
  return pairs.join(":");
}

/** The two MACs a reader must never select: all-zero and broadcast. */
export function isExcludedMac(mac: string): boolean {
  return mac === "00:00:00:00:00:00" || mac === "ff:ff:ff:ff:ff:ff";
}
