#!/usr/bin/env node
/**
 * Proves the browser build of `@tamga/sdk` contains neither `node:fs` nor
 * `koffi` (nor any other Node-only specifier the hardware readers use), by
 * bundling the package the way an application would: through its own `exports`
 * map, for the browser.
 *
 * A control makes the check able to fail: the same package bundled for Node
 * must contain those strings, so a bundler or build change that stops the
 * strings appearing anywhere cannot turn this into a vacuous pass.
 *
 * Run after `pnpm build`.
 */

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { build } from "esbuild";

const root = fileURLToPath(new URL("..", import.meta.url));

const FORBIDDEN_IN_BROWSER = ["node:fs", "node:module", "koffi", "getBuiltinModule"];

async function bundle(platform) {
  const result = await build({
    stdin: { contents: 'export * from "@tamga/sdk";', resolveDir: root, loader: "js" },
    bundle: true,
    write: false,
    platform,
    format: "esm",
    logLevel: "silent",
    // An application has no `paths` entry mapping `@tamga/sdk` to this repo's
    // sources (tsconfig.json has one for `src/testing`), so bundle as one
    // would: through the package's own `exports` map, onto `dist`.
    tsconfigRaw: "{}",
    // The Node control leaves Node-only specifiers external so they stay visible
    // in the output. The browser bundle gets one exception: the existing
    // WebCrypto fallback (`src/internal/webcrypto.ts`) is a dynamic
    // `import("node:crypto")` that is only reached when `globalThis.crypto` is
    // absent, which no browser is. Any *other* unresolvable import fails the build.
    external: platform === "node" ? ["node:*", "crypto", "koffi"] : ["crypto", "node:crypto"],
  });
  return result.outputFiles.map((file) => file.text).join("\n");
}

const failures = [];

const browser = await bundle("browser");
for (const needle of FORBIDDEN_IN_BROWSER) {
  if (browser.includes(needle)) failures.push(`browser bundle contains ${JSON.stringify(needle)}`);
}

const node = await bundle("node");
for (const needle of ["node:fs", "koffi"]) {
  if (!node.includes(needle)) {
    failures.push(`control failed: the Node bundle does not contain ${JSON.stringify(needle)}, so this check proves nothing`);
  }
}

// The published types must not import koffi: a consumer without it would fail to
// type-check. (Doc comments may name it.)
const KOFFI_IMPORT = /(?:from|import\s*\(|require\s*\()\s*["']koffi["']/;
for (const file of ["dist/index.d.ts", "dist/index.d.cts"]) {
  if (KOFFI_IMPORT.test(readFileSync(new URL(`../${file}`, import.meta.url), "utf8"))) {
    failures.push(`${file} imports koffi`);
  }
}

if (failures.length > 0) {
  process.stderr.write(`bundle check failed:\n${failures.map((f) => `  - ${f}`).join("\n")}\n`);
  process.exit(1);
}
process.stdout.write(
  `bundle check passed: browser bundle ${browser.length} bytes, none of ${FORBIDDEN_IN_BROWSER.join(", ")}; Node control contains them\n`,
);
