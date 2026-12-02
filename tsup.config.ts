import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { defineConfig } from "tsup";

const root = dirname(fileURLToPath(import.meta.url));

/**
 * Build config for @tamga/sdk.
 *
 * Dual ESM/CJS output is required because this SDK targets four runtimes
 * (Node 22.12+, Deno, Bun, browser) and Node consumers may still be on CJS.
 * `clean` is off in both configs because the two builds run in parallel; `pnpm build`
 * cleans `dist` first (scripts/clean-dist.mjs).
 * `dts: true` emits `.d.ts` (ESM) and `.d.cts` (CJS) declaration files that
 * back the `exports` map in package.json — keep the two in sync if the
 * entrypoint list ever changes.
 *
 * There are two bundles. The Node bundle (`index.*`) holds the hardware readers.
 * The browser bundle (`index.browser.*`) is the same code with
 * `src/hardware/runtime.ts` swapped for `runtime.browser.ts`, so it contains no
 * `node:fs`, no `node:module` and no `koffi`; the `browser` condition in
 * package.json's `exports` selects it, and `scripts/bundle-check.mjs` proves
 * the result. Both share one set of declaration files, because the public types
 * are identical.
 */
const HARDWARE_DIR = resolve(root, "src/hardware");
const BROWSER_RUNTIME = resolve(root, "src/hardware/runtime.browser.ts");

export default defineConfig([
  {
    entry: { index: "src/index.ts" },
    format: ["esm", "cjs"],
    target: "es2022",
    dts: true,
    clean: false,
    sourcemap: true,
    splitting: false,
    treeshake: true,
    // `import.meta.url` anchors the synchronous `koffi` lookup in the CJS output.
    shims: true,
  },
  {
    entry: { "index.browser": "src/index.ts" },
    format: ["esm", "cjs"],
    target: "es2022",
    dts: false,
    clean: false,
    sourcemap: true,
    splitting: false,
    treeshake: true,
    esbuildPlugins: [
      {
        name: "browser-runtime",
        setup(build) {
          build.onResolve({ filter: /^\.\/runtime\.js$/ }, (args) =>
            resolve(args.resolveDir) === HARDWARE_DIR ? { path: BROWSER_RUNTIME } : undefined,
          );
        },
      },
    ],
  },
]);
