/**
 * The Node.js glue of the offline file backend: hands out `node:fs`, `node:path`
 * and `node:os` when this runtime has them.
 *
 * The modules are reached through `process.getBuiltinModule` rather than
 * imported, so loading the SDK in a browser, Deno or Bun never resolves a Node
 * specifier. The browser build replaces this whole file with `nodeFs.browser.ts`
 * (see `tsup.config.ts`), and `scripts/bundle-check.mjs` proves the result
 * names none of them.
 *
 * Node only, like the hardware readers: Bun and Deno present a Node-shaped
 * `process`, but their file semantics (no-follow open, fsync, rename over an
 * open file) are not what the backend's guarantees are written against, so
 * they get the {@link StateBackend} interface and no default.
 */

import type * as NodeFs from "node:fs";
import type * as NodeOs from "node:os";
import type * as NodePath from "node:path";

/** What the file backend needs from the host. */
export interface OfflineNodeRuntime {
  readonly fs: typeof NodeFs;
  readonly path: typeof NodePath;
  readonly os: typeof NodeOs;
  readonly platform: string;
  readonly env: Readonly<Record<string, string | undefined>>;
}

interface NodeProcess {
  readonly platform: string;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly versions: Readonly<Record<string, string | undefined>>;
  getBuiltinModule?: (id: string) => unknown;
}

/** The runtime of this process, or `undefined` outside Node.js (browser, Deno, Bun). */
export function offlineNodeRuntime(): OfflineNodeRuntime | undefined {
  const proc = (globalThis as { process?: NodeProcess }).process;
  if (proc === undefined || typeof proc.versions?.node !== "string") return undefined;
  if (proc.versions.bun !== undefined || proc.versions.deno !== undefined || "Deno" in globalThis) return undefined;
  const builtin = proc.getBuiltinModule;
  if (typeof builtin !== "function") return undefined;
  return {
    fs: builtin.call(proc, "node:fs") as typeof NodeFs,
    path: builtin.call(proc, "node:path") as typeof NodePath,
    os: builtin.call(proc, "node:os") as typeof NodeOs,
    platform: proc.platform,
    env: proc.env,
  };
}
