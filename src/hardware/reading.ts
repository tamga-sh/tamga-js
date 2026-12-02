/**
 * What a platform reader hands to the shared finishing step.
 *
 * A reader does I/O and nothing else: it returns raw text or bytes exactly as
 * the platform gave them, and the vector-driven finishing step
 * (`finalize.ts`) parses, normalises and rejects placeholders. Keeping the two
 * apart means every platform shares one set of parsers, which is what makes the
 * fingerprints byte-identical across the eight SDKs.
 */

import type { HardwareSource, UnavailableReason } from "./types.js";

/** A raw value as the platform returned it. Never logged, never formatted into an error. */
export type RawValue =
  /** Plain text: a sysfs file, a machine-id file, an IOKit string, a Windows serial string. */
  | { readonly kind: "text"; readonly text: string }
  /** Raw bytes: a Windows adapter's physical address. */
  | { readonly kind: "bytes"; readonly bytes: Uint8Array }
  /** A `/run/udev/data/b<maj>:<min>` file. */
  | { readonly kind: "udev"; readonly text: string }
  /** An SMBIOS table as `GetSystemFirmwareTable('RSMB')` returned it, header stripped. */
  | {
      readonly kind: "smbios";
      readonly major: number;
      readonly minor: number;
      readonly table: Uint8Array;
    };

/** A read that produced a raw value. */
export interface ReadSuccess {
  readonly ok: true;
  readonly raw: RawValue;
}

/** A read that failed, with exactly one reason. */
export interface ReadFailure {
  readonly ok: false;
  readonly reason: UnavailableReason;
  /** The OS error code behind an `io-error`. A code only, never a path or a value. */
  readonly osCode?: string | number;
  /** A fixed hint such as `npm i koffi`. */
  readonly hint?: string;
  /**
   * The candidate does not exist at all (a file or object that is not there).
   * In an ordered fallback an absent candidate is skipped, whereas an existing
   * but unusable one is not: it can still supply the reason.
   */
  readonly absent?: true;
}

export type ReadOutcome = ReadSuccess | ReadFailure;

/** The platforms a reader can be written for. Anything else is `"other"`. */
export type ReaderPlatform = "linux" | "win32" | "darwin" | "other";

/**
 * Reads the candidates for one source, in the order they should be tried.
 *
 * A source can have several candidates (`product_serial` then `board_serial`;
 * `/etc/machine-id` then `/var/lib/dbus/machine-id`; one per network
 * interface), so a read returns a list and the finishing step picks the first
 * usable one.
 */
export interface SourceReader {
  readonly platform: ReaderPlatform;
  /** Why nothing can be read here, shown when there is nothing to try. */
  readonly unavailableHint?: string;
  read(source: HardwareSource): readonly ReadOutcome[];
  /** Wipes anything the reader kept between reads. Called once, when the detection is over. */
  dispose?(): void;
}

/**
 * Zeroes the byte buffers inside readings once they have been used. JavaScript
 * strings are immutable and cannot be wiped, so text values (and the hash
 * input built from them) stay in memory until the garbage collector reclaims
 * them: this narrows the window for the buffers, it does not close it.
 */
export function wipeOutcomes(outcomes: readonly ReadOutcome[]): void {
  for (const outcome of outcomes) {
    if (!outcome.ok) continue;
    if (outcome.raw.kind === "bytes") outcome.raw.bytes.fill(0);
    else if (outcome.raw.kind === "smbios") outcome.raw.table.fill(0);
  }
}

/** A one-element failure list, the usual way a reader reports that a source cannot be read. */
export function failure(
  reason: UnavailableReason,
  extra: { osCode?: string | number; hint?: string } = {},
): readonly ReadOutcome[] {
  const outcome: ReadFailure = {
    ok: false,
    reason,
    ...(extra.osCode !== undefined ? { osCode: extra.osCode } : {}),
    ...(extra.hint !== undefined ? { hint: extra.hint } : {}),
  };
  return [outcome];
}

/** A one-element success list. */
export function success(raw: RawValue): readonly ReadOutcome[] {
  return [{ ok: true, raw }];
}
