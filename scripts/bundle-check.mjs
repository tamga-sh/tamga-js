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

async function bundle(platform, specifier = "@tamga/sdk") {
  return bundleSource(`export * from "${specifier}";`, platform);
}

async function bundleSource(contents, platform) {
  const result = await build({
    stdin: { contents, resolveDir: root, loader: "js" },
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

// The offline subpath: the same two proofs, and the main entry must not reach it. Bundling it as an
// application would also proves every name it imports from "@tamga/sdk" really is exported there
// (esbuild fails on a missing export).
const offlineBrowser = await bundle("browser", "@tamga/sdk/offline");
for (const needle of FORBIDDEN_IN_BROWSER) {
  if (offlineBrowser.includes(needle)) failures.push(`offline browser bundle contains ${JSON.stringify(needle)}`);
}
const offlineNode = await bundle("node", "@tamga/sdk/offline");
if (!offlineNode.includes("node:fs")) failures.push("control failed: the offline Node bundle does not contain node:fs");
const OFFLINE_MARKER = /OfflineActivator|OFFLINE_BUNDLE_INVALID/;
if (!OFFLINE_MARKER.test(offlineBrowser)) failures.push("control failed: the offline browser bundle lacks its own code, so the main-entry check proves nothing");
if (OFFLINE_MARKER.test(browser)) failures.push("the main browser bundle contains offline code");
// One copy of each shared class: bundled together, as an application using both entries gets them, the
// definition (esbuild may rename it to `_CheckoutError`) must appear exactly once. The main entry alone
// is the control: it must show exactly one too, or the pattern matches nothing.
for (const platform of ["browser", "node"]) {
  const main = platform === "browser" ? browser : node;
  const together = await bundleSource('export * from "@tamga/sdk"; export * from "@tamga/sdk/offline";', platform);
  for (const name of ["CheckoutError", "TamgaError"]) {
    const pattern = new RegExp(`\\b${name}\\d* = class\\b`, "g");
    const alone = main.match(pattern)?.length ?? 0;
    const both = together.match(pattern)?.length ?? 0;
    if (alone !== 1) failures.push(`control failed: the ${platform} main entry defines ${name} ${alone} times, expected 1`);
    if (both !== 1) failures.push(`the main and offline entries together define ${name} ${both} times in the ${platform} bundle, expected exactly 1`);
  }
}

// The published types must not import koffi: a consumer without it would fail to
// type-check. (Doc comments may name it.)
const KOFFI_IMPORT = /(?:from|import\s*\(|require\s*\()\s*["']koffi["']/;
for (const file of ["dist/index.d.ts", "dist/index.d.cts", "dist/offline.d.ts", "dist/offline.d.cts"]) {
  if (KOFFI_IMPORT.test(readFileSync(new URL(`../${file}`, import.meta.url), "utf8"))) {
    failures.push(`${file} imports koffi`);
  }
}

if (failures.length > 0) {
  process.stderr.write(`bundle check failed:\n${failures.map((f) => `  - ${f}`).join("\n")}\n`);
  process.exit(1);
}
process.stdout.write(
  `bundle check passed: browser bundle ${browser.length} bytes (offline subpath ${offlineBrowser.length}), none of ${FORBIDDEN_IN_BROWSER.join(", ")}; Node control contains them\n`,
);
