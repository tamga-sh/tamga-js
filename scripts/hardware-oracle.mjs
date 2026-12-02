/**
 * An independent oracle for the Windows boot-disk answer: from the bytes of a
 * `STORAGE_DEVICE_DESCRIPTOR`, the class the SDK must answer with (a usable
 * value, `missing`, or `placeholder`), derived with the contract's rules and
 * none of the SDK's code.
 *
 * It is used twice: by the unit test (`test/hardware-oracle.spec.ts`, a table of
 * descriptor shapes on every OS, run against the SDK's own parsers), and by
 * `scripts/hardware-smoke.mjs` on a real Windows runner (against the descriptor
 * the real disk returns). The smoke script is copied into a scratch install
 * with this file next to it, so this file imports nothing.
 */

const DESCRIPTOR_HEADER_BYTES = 36;
const SERIAL_OFFSET_AT = 24;

/** The contract's placeholder strings (section 3.5), compared ASCII case-insensitively over the whole value. */
export const PLACEHOLDER_STRINGS = new Set([
  "none", "not specified", "not settable", "not applicable", "n/a", "default string",
  "to be filled by o.e.m.", "system serial number", "chassis serial number", "base board serial number",
  "0", "123456789", "0123456789",
]);

/** The whole value is on the placeholder list, or is one character repeated (a single character counts). */
export function isPlaceholder(value) {
  return (
    PLACEHOLDER_STRINGS.has(value.replace(/[A-Z]/g, (c) => c.toLowerCase())) ||
    (value.length > 0 && [...value].every((c) => c === value[0]))
  );
}

/**
 * Classifies a descriptor.
 *
 * @param {Uint8Array} descriptor the bytes the IOCTL returned (only the returned length)
 * @returns {{ class: "value", serial: string } | { class: "missing", why: string } | { class: "placeholder", serial: string }}
 */
export function expectedBootDiskClass(descriptor) {
  if (descriptor.length < DESCRIPTOR_HEADER_BYTES) return { class: "missing", why: "descriptor-shorter-than-header" };
  const offset =
    (descriptor[SERIAL_OFFSET_AT] |
      (descriptor[SERIAL_OFFSET_AT + 1] << 8) |
      (descriptor[SERIAL_OFFSET_AT + 2] << 16) |
      (descriptor[SERIAL_OFFSET_AT + 3] << 24)) >>>
    0;
  if (offset === 0) return { class: "missing", why: "serial-offset-zero" };
  if (offset < DESCRIPTOR_HEADER_BYTES) return { class: "missing", why: "offset-inside-header" };
  if (offset >= descriptor.length) return { class: "missing", why: "offset-past-buffer" };
  let end = offset;
  while (end < descriptor.length && descriptor[end] !== 0) end++;
  if (end >= descriptor.length) return { class: "missing", why: "no-terminator" };

  let start = offset;
  let stop = end;
  const white = (b) => b === 0x20 || (b >= 0x09 && b <= 0x0d);
  while (start < stop && white(descriptor[start])) start++;
  while (stop > start && white(descriptor[stop - 1])) stop--;
  if (stop === start) return { class: "missing", why: "blank-after-trim" };
  let serial = "";
  for (let i = start; i < stop; i++) {
    const byte = descriptor[i];
    if (byte < 0x20 || byte > 0x7e) return { class: "missing", why: "byte-outside-0x20-0x7e" };
    serial += String.fromCharCode(byte);
  }
  return isPlaceholder(serial) ? { class: "placeholder", serial } : { class: "value", serial };
}
