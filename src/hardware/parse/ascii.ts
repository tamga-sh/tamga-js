/**
 * ASCII-only, byte-based text handling.
 *
 * Nothing here uses a language default for trimming, case folding or character
 * classes: `String.prototype.trim` strips the whole Unicode `White_Space` set
 * and `toLowerCase` is locale-aware (a Turkish locale lowercases `I` to a
 * dotless `ı`), and either would make one machine's value depend on where it
 * runs. Values are judged as bytes: a string is taken as its UTF-8 bytes.
 */

const encoder = new TextEncoder();

/** The six ASCII whitespace bytes: space, `\t`, `\n`, `\v`, `\f`, `\r`. */
function isAsciiWhitespace(byte: number): boolean {
  return byte === 0x20 || (byte >= 0x09 && byte <= 0x0d);
}

export function toBytes(input: string | Uint8Array): Uint8Array {
  return typeof input === "string" ? encoder.encode(input) : input;
}

/** Trims ASCII whitespace from both ends and nothing else. */
export function asciiTrim(bytes: Uint8Array): Uint8Array {
  let start = 0;
  let end = bytes.length;
  while (start < end && isAsciiWhitespace(bytes[start] as number)) start++;
  while (end > start && isAsciiWhitespace(bytes[end - 1] as number)) end--;
  return bytes.subarray(start, end);
}

/** True when every byte is in `0x20`-`0x7E` (printable ASCII, space included). */
export function isPrintableAscii(bytes: Uint8Array): boolean {
  for (const byte of bytes) if (byte < 0x20 || byte > 0x7e) return false;
  return true;
}

/** Decodes bytes that are known to be ASCII. */
export function asciiString(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += String.fromCharCode(byte);
  return out;
}

/** Lowercases `A`-`Z` only. */
export function asciiLower(text: string): string {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    out += code >= 0x41 && code <= 0x5a ? String.fromCharCode(code + 0x20) : text[i];
  }
  return out;
}

export function isAsciiHexDigit(byte: number): boolean {
  return (
    (byte >= 0x30 && byte <= 0x39) || (byte >= 0x41 && byte <= 0x46) || (byte >= 0x61 && byte <= 0x66)
  );
}

export function hex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}
