import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { defineConfig } from "tsup";

const root = dirname(fileURLToPath(import.meta.url));

/**
 * Build config for @tamga/sdk.
 *
 * Dual ESM/CJS output is required because this SDK targets four runtimes
 * (Node 24.8+, Deno, Bun, browser) and Node consumers may still be on CJS.
 * `clean` is off in both configs because the two builds run in parallel; `pnpm build`
 * cleans `dist` first (scripts/clean-dist.mjs).
 * `dts: true` emits `.d.ts` (ESM) and `.d.cts` (CJS) declaration files that
 * back the `exports` map in package.json — keep the two in sync if the
 * entrypoint list ever changes.
 *
 * There are two bundles. The Node bundle (`index.*`) holds the hardware readers
 * and the native ML-DSA-87 lookup. The browser bundle (`index.browser.*`) is the
 * same code with `src/hardware/runtime.ts` swapped for `runtime.browser.ts` and
 * `src/crypto/mlDsaNative.ts` for `mlDsaNative.browser.ts`, so it contains no
 * `node:fs`, no `node:module`, no `getBuiltinModule` and no `koffi`; the `browser` condition in
 * package.json's `exports` selects it, and `scripts/bundle-check.mjs` proves
 * the result. Both share one set of declaration files, because the public types
 * are identical.
 *
 * The `@tamga/sdk/offline` subpath is built the same two ways (Node, and a browser build with
 * `src/offline/nodeFs.ts` swapped for `nodeFs.browser.ts`) and keeps the offline module out of the main
 * entry. The next build is the `@tamga/sdk/testing` subpath (test-only signer and
 * builders). Nothing in `src/` outside `src/testing/` imports it, so the two
 * bundles above are what they would be without it. It imports the package by
 * its own name and leaves that import external: the consumer's resolver then
 * picks the main entry for its runtime (Node or browser build) and the
 * declarations name the main entry's own types, so a `SigningKeySet` from
 * `testing` is the very class `@tamga/sdk` exports.
 */
const HARDWARE_DIR = resolve(root, "src/hardware");
const BROWSER_RUNTIME = resolve(root, "src/hardware/runtime.browser.ts");
const CRYPTO_DIR = resolve(root, "src/crypto");
const BROWSER_ML_DSA_NATIVE = resolve(root, "src/crypto/mlDsaNative.browser.ts");
const INTERNAL_DIR = resolve(root, "src/internal");
const BROWSER_NODE_RUNTIME = resolve(root, "src/internal/nodeRuntime.browser.ts");
const OFFLINE_DIR = resolve(root, "src/offline");
const BROWSER_OFFLINE_NODE_FS = resolve(root, "src/offline/nodeFs.browser.ts");

/** Modules whose classes must be the main entry's own, not a copy bundled into the offline subpath. */
const SHARED_WITH_MAIN = new Set(
  ["src/errors", "src/hardware/types", "src/installation"].map((name) => resolve(root, `${name}.ts`)),
);

function sharedWithMainEntry() {
  return {
    name: "shared-with-main-entry",
    setup(build: { onResolve(options: { filter: RegExp }, callback: (args: { path: string; resolveDir: string }) => unknown): void }) {
      build.onResolve({ filter: /^\.{1,2}\/.*\.js$/ }, (args) =>
        SHARED_WITH_MAIN.has(resolve(args.resolveDir, args.path.replace(/\.js$/, ".ts")))
          ? { path: "@tamga/sdk", external: true }
          : undefined,
      );
    },
  };
}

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
          build.onResolve({ filter: /^\.\/mlDsaNative\.js$/ }, (args) =>
            resolve(args.resolveDir) === CRYPTO_DIR ? { path: BROWSER_ML_DSA_NATIVE } : undefined,
          );
          build.onResolve({ filter: /^\.\/internal\/nodeRuntime\.js$/ }, (args) =>
            resolve(args.resolveDir, args.path.replace(/\.js$/, ".ts")) === resolve(INTERNAL_DIR, "nodeRuntime.ts")
              ? { path: BROWSER_NODE_RUNTIME }
              : undefined,
          );
        },
      },
    ],
  },
  // The offline subpath. Everything it shares with the main entry by identity (the error classes,
  // `SigningKeySet`, `HardwareFingerprint`) is imported from `@tamga/sdk` instead of being bundled a
  // second time, so `instanceof` and the declarations agree across the two entries.
  {
    entry: { offline: "src/offline/index.ts" },
    format: ["esm", "cjs"],
    target: "es2022",
    dts: true,
    clean: false,
    sourcemap: true,
    splitting: false,
    treeshake: true,
    external: ["@tamga/sdk"],
    esbuildPlugins: [sharedWithMainEntry()],
  },
  {
    entry: { "offline.browser": "src/offline/index.ts" },
    format: ["esm", "cjs"],
    target: "es2022",
    dts: false,
    clean: false,
    sourcemap: true,
    splitting: false,
    treeshake: true,
    external: ["@tamga/sdk"],
    esbuildPlugins: [
      sharedWithMainEntry(),
      {
        name: "browser-offline-runtime",
        setup(build) {
          build.onResolve({ filter: /^\.\/nodeFs\.js$/ }, (args) =>
            resolve(args.resolveDir) === OFFLINE_DIR ? { path: BROWSER_OFFLINE_NODE_FS } : undefined,
          );
          build.onResolve({ filter: /^\.\/mlDsaNative\.js$/ }, (args) =>
            resolve(args.resolveDir) === CRYPTO_DIR ? { path: BROWSER_ML_DSA_NATIVE } : undefined,
          );
        },
      },
    ],
  },
  {
    entry: { testing: "src/testing/index.ts" },
    format: ["esm", "cjs"],
    target: "es2022",
    dts: true,
    clean: false,
    sourcemap: true,
    splitting: false,
    treeshake: true,
    external: ["@tamga/sdk"],
  },
]);
