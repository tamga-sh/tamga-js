/**
 * Placeholder rejection: values firmware vendors ship instead of a real
 * identifier. A placeholder counts as unusable and detection moves on.
 *
 * Applied to an already-normalised value. The check is on the whole value.
 */

import { asciiLower } from "./ascii.js";

const PLACEHOLDER_UUIDS: ReadonlySet<string> = new Set([
  "00000000-0000-0000-0000-000000000000",
  "ffffffff-ffff-ffff-ffff-ffffffffffff",
  "03000200-0400-0500-0006-000700080009",
  "00020003-0004-0005-0006-000700080009",
]);

/** Compared ASCII case-insensitively against the whole value, with no punctuation tolerance. */
export const PLACEHOLDER_STRINGS: ReadonlySet<string> = new Set([
  "none",
  "not specified",
  "not settable",
  "not applicable",
  "n/a",
  "default string",
  "to be filled by o.e.m.",
  "system serial number",
  "chassis serial number",
  "base board serial number",
  "0",
  "123456789",
  "0123456789",
]);

/** The whole value is one character repeated (case-sensitive; a single character counts). */
function isOneRepeatedCharacter(value: string): boolean {
  if (value.length === 0) return false;
  const first = value.charCodeAt(0);
  for (let i = 1; i < value.length; i++) if (value.charCodeAt(i) !== first) return false;
  return true;
}

export function isPlaceholder(value: string): boolean {
  return (
    PLACEHOLDER_UUIDS.has(value) ||
    PLACEHOLDER_STRINGS.has(asciiLower(value)) ||
    isOneRepeatedCharacter(value)
  );
}
