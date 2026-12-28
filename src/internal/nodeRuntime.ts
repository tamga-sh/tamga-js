/**
 * `node:fs/promises` through `process.getBuiltinModule`, so no Node specifier is
 * resolved by a bundler or another runtime. The browser build swaps this file for
 * `nodeRuntime.browser.ts` (see `tsup.config.ts`).
 */

import type * as NodeFsPromises from "node:fs/promises";

interface NodeProcess {
  getBuiltinModule?: (id: string) => unknown;
}

/** The file system of this runtime, or `undefined` where there is none. */
export function nodeFileSystem(): typeof NodeFsPromises | undefined {
  const proc = (globalThis as { process?: NodeProcess }).process;
  if (typeof proc?.getBuiltinModule !== "function") return undefined;
  return proc.getBuiltinModule("node:fs/promises") as typeof NodeFsPromises | undefined;
}
