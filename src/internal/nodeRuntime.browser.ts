/** Browser build of `nodeRuntime.ts`: there is no file system, and nothing here names a Node module. */

import type * as NodeFsPromises from "node:fs/promises";

export function nodeFileSystem(): typeof NodeFsPromises | undefined {
  return undefined;
}
