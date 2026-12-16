/**
 * Browser build of the offline file backend's runtime glue: there is no file
 * system, and nothing here names a Node-only module. `tsup.config.ts`
 * substitutes this file for `nodeFs.ts` in the browser bundle, and
 * `scripts/bundle-check.mjs` proves the result contains no `node:` specifier.
 */

import type { OfflineNodeRuntime } from "./nodeFs.js";

export type { OfflineNodeRuntime };

export function offlineNodeRuntime(): OfflineNodeRuntime | undefined {
  return undefined;
}
