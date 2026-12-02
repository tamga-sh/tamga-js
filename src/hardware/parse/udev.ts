/**
 * Reads a disk serial candidate out of a `/run/udev/data/b<maj>:<min>` file.
 *
 * Lines end at LF only: a lone CR, VT, FF, NEL or Unicode line separator does
 * not end a line, so a key that follows one is not at a line start. Only lines
 * that start exactly with `E:` count, keys are matched exactly, the value is
 * everything after the first `=`, and for a repeated key the first line wins.
 * The file is never judged as a whole; only the chosen value is, byte by byte.
 */

const ENTRY_PREFIX = "E:";

/** The raw value of `key` in a udev data file, or `undefined` when the key is absent. */
export function udevValue(text: string, key: string): string | undefined {
  const wanted = `${ENTRY_PREFIX}${key}=`;
  for (const line of text.split("\n")) {
    if (line.startsWith(wanted)) return line.slice(wanted.length);
  }
  return undefined;
}

/** The udev keys that carry a disk serial, in priority order (not line order). */
export const UDEV_SERIAL_KEYS = ["ID_SERIAL_SHORT", "ID_SCSI_SERIAL"] as const;
