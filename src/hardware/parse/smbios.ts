/**
 * The SMBIOS structure-table walker.
 *
 * The table is firmware-supplied, so nothing in it is trusted: every offset is
 * bounds-checked against the bytes actually present, and any inconsistency ends
 * the walk instead of reading further. It never throws.
 */

import { normaliseSerial, normaliseUuidBytes } from "./normalise.js";
import { isPlaceholder } from "./placeholder.js";

/** The result of one field: a normalised, placeholder-gated value, or why there is none. */
export type Verdict =
  | { readonly ok: true; readonly value: string }
  | { readonly ok: false; readonly reason: "missing" | "placeholder" };

export const MISSING: Verdict = { ok: false, reason: "missing" };

/** Normalise, then the placeholder gate: the pipeline every text value goes through. */
export function gate(normalised: string | undefined): Verdict {
  if (normalised === undefined) return MISSING;
  return isPlaceholder(normalised) ? { ok: false, reason: "placeholder" } : { ok: true, value: normalised };
}

export interface SmbiosFields {
  readonly systemUuid: Verdict;
  readonly systemSerial: Verdict;
  readonly boardSerial: Verdict;
}

const TYPE_SYSTEM = 1;
const TYPE_BASEBOARD = 2;
const TYPE_END = 127;
const HEADER_BYTES = 4;
const SERIAL_INDEX_OFFSET = 0x07;
const SERIAL_MIN_LENGTH = 0x08;
const UUID_OFFSET = 0x08;
const UUID_MIN_LENGTH = 0x18;
const UUID_BYTES = 16;

/**
 * The strings of a structure's string set, or `undefined` when its terminating
 * double NUL is not inside the table. The set is everything up to the first
 * pair of consecutive NULs (an empty set is exactly two NULs).
 */
function stringSet(
  table: Uint8Array,
  start: number,
): { strings: Uint8Array[]; end: number } | undefined {
  for (let i = start; i + 1 < table.length; i++) {
    if (table[i] !== 0 || table[i + 1] !== 0) continue;
    const strings: Uint8Array[] = [];
    if (i > start) {
      let from = start;
      for (let j = start; j <= i; j++) {
        if (j === i || table[j] === 0) {
          strings.push(table.subarray(from, j));
          from = j + 1;
        }
      }
    }
    return { strings, end: i + 2 };
  }
  return undefined;
}

function serialAt(table: Uint8Array, at: number, length: number, strings: Uint8Array[]): Verdict {
  if (length < SERIAL_MIN_LENGTH) return MISSING;
  const index = table[at + SERIAL_INDEX_OFFSET] as number;
  const text = index === 0 ? undefined : strings[index - 1];
  return text === undefined ? MISSING : gate(normaliseSerial(text));
}

/**
 * Walks an SMBIOS structure table (the bytes after the `RawSMBIOSData` header)
 * and reads the first type-1 and the first type-2 structure.
 *
 * The walk stops at type 127, at a structure shorter than its own header, at a
 * formatted area that runs past the table, and at a string set whose double NUL
 * is not in the table. A structure that stops the walk is truncated and all its
 * fields are `missing`; fields found in earlier structures stay. A later
 * structure of a type already seen is never used, even when the first was
 * unusable.
 */
export function walkSmbios(major: number, minor: number, table: Uint8Array): SmbiosFields {
  let systemUuid = MISSING;
  let systemSerial = MISSING;
  let boardSerial = MISSING;
  let seenSystem = false;
  let seenBoard = false;

  let at = 0;
  while (at + HEADER_BYTES <= table.length) {
    const type = table[at] as number;
    const length = table[at + 1] as number;
    if (type === TYPE_END || length < HEADER_BYTES) break;
    const formattedEnd = at + length;
    if (formattedEnd > table.length) break;
    const set = stringSet(table, formattedEnd);
    if (set === undefined) break;

    if (type === TYPE_SYSTEM && !seenSystem) {
      seenSystem = true;
      if (length >= UUID_MIN_LENGTH) {
        const raw = table.subarray(at + UUID_OFFSET, at + UUID_OFFSET + UUID_BYTES);
        systemUuid = gate(normaliseUuidBytes(raw, major, minor));
      }
      systemSerial = serialAt(table, at, length, set.strings);
    } else if (type === TYPE_BASEBOARD && !seenBoard) {
      seenBoard = true;
      boardSerial = serialAt(table, at, length, set.strings);
    }
    at = set.end;
  }
  return { systemUuid, systemSerial, boardSerial };
}

const RAW_HEADER_BYTES = 8;
const RAW_MAJOR = 1;
const RAW_MINOR = 2;
const RAW_LENGTH = 4;

/**
 * Splits a `RawSMBIOSData` buffer into its version and its table. Bytes 0 and 3
 * are ignored. The table is bounded by the header's `Length` (a little-endian
 * u32), clamped to the bytes actually present, so nothing past `Length` is ever
 * read. A buffer shorter than the 8-byte header has no table.
 */
export function parseRawSmbios(
  raw: Uint8Array,
): { major: number; minor: number; table: Uint8Array } | undefined {
  if (raw.length < RAW_HEADER_BYTES) return undefined;
  const declared =
    ((raw[RAW_LENGTH] as number) |
      ((raw[RAW_LENGTH + 1] as number) << 8) |
      ((raw[RAW_LENGTH + 2] as number) << 16) |
      ((raw[RAW_LENGTH + 3] as number) << 24)) >>>
    0;
  const length = Math.min(declared, raw.length - RAW_HEADER_BYTES);
  return {
    major: raw[RAW_MAJOR] as number,
    minor: raw[RAW_MINOR] as number,
    table: raw.subarray(RAW_HEADER_BYTES, RAW_HEADER_BYTES + length),
  };
}
