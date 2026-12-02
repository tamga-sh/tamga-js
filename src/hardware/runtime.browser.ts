/**
 * Browser build of the runtime glue: nothing can be read, and nothing here
 * imports `node:fs`, `node:module` or `koffi`. `tsup.config.ts` substitutes this
 * file for `runtime.ts` in the browser bundle, and `scripts/bundle-check.mjs`
 * proves the result contains neither.
 */

import type { ReaderPlatform, SourceReader } from "./reading.js";
import { UnavailableReader, UNSUPPORTED_RUNTIME_HINT } from "./unavailable.js";

const READER = new UnavailableReader("other", {
  reason: "not-on-this-platform",
  hint: UNSUPPORTED_RUNTIME_HINT,
});

export function readerPlatform(): ReaderPlatform {
  return "other";
}

export function createReader(): Promise<SourceReader> {
  return Promise.resolve(READER);
}

export function createReaderSync(): SourceReader {
  return READER;
}
