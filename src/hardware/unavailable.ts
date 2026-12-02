import { platformSupports } from "./order.js";
import { failure } from "./reading.js";
import type { ReadOutcome, ReaderPlatform, SourceReader } from "./reading.js";
import type { HardwareSource } from "./types.js";

/**
 * A reader for a place where nothing can be read: a runtime this feature does
 * not support, or a platform whose native bridge (`koffi`) is missing or broken.
 *
 * It still honours the support matrix, so a source that does not exist on the
 * platform at all (`os-machine-id` on macOS) reports `not-on-this-platform`
 * without a hint that would suggest installing something could help.
 */
export class UnavailableReader implements SourceReader {
  readonly unavailableHint: string;

  constructor(
    readonly platform: ReaderPlatform,
    private readonly outcome: {
      readonly reason: "not-on-this-platform" | "io-error";
      readonly osCode?: string;
      readonly hint: string;
    },
  ) {
    this.unavailableHint = outcome.hint;
  }

  read(source: HardwareSource): readonly ReadOutcome[] {
    if (!platformSupports(this.platform, source)) {
      // On a platform with no hardware source at all the hint is the only help there is.
      return this.platform === "other"
        ? failure("not-on-this-platform", { hint: this.outcome.hint })
        : failure("not-on-this-platform");
    }
    return failure(this.outcome.reason, {
      hint: this.outcome.hint,
      ...(this.outcome.osCode !== undefined ? { osCode: this.outcome.osCode } : {}),
    });
  }
}

/** Hint for runtimes other than Node.js. */
export const UNSUPPORTED_RUNTIME_HINT =
  "hardware fingerprints are supported on Node.js only (not in browsers, Deno or Bun)";
