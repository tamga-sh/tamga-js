/**
 * The finishing step shared by every platform: raw reading in, normalised
 * value or one reason out.
 *
 * PENDING VECTORS. The SMBIOS walker, the udev text parser, the normalisers,
 * the UUID byte-order rule and the placeholder list are driven by the shared
 * cross-SDK vectors (`test/fixtures/hardware/`, copied from the plan's
 * `vectors/` folder once it is frozen) and are deliberately not written from a
 * reading of the contract. Until then this throws, and nothing calls it in a
 * released build.
 */

import type { ReadOutcome } from "./reading.js";
import type { HardwareSource, UnavailableReason } from "./types.js";

export type FinalizeResult =
  | { readonly ok: true; readonly value: string }
  | {
      readonly ok: false;
      readonly reason: UnavailableReason;
      readonly osCode?: string | number;
      readonly hint?: string;
    };

export function finalizeSource(
  _source: HardwareSource,
  _outcomes: readonly ReadOutcome[],
): FinalizeResult {
  throw new Error("finalizeSource is pending the frozen hardware-fingerprint vectors");
}
