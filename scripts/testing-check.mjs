#!/usr/bin/env node
/**
 * Proves the built `@tamga/sdk/testing` subpath works the way a consumer gets
 * it, through the package's own `exports` map (a package can import itself by
 * name), and that it stays out of the main entry's way:
 *
 * - the main Node and browser bundles never mention the test signer, and the
 *   `testing` bundle shares the main entry's `SigningKeySet` instead of carrying
 *   a second copy (a control makes both checks able to fail);
 * - the browser bundle of the subpath has no Node-only specifier;
 * - ESM and CJS each load it, build a licence file, a machine file, a proof and
 *   a signed response, and verify them with the main entry's verifiers, and the
 *   key set it returns is the main entry's own class;
 * - TypeScript resolves its types under `node16` and `bundler` resolution, and
 *   `SigningKeySet` from `testing` is assignable to the main entry's (a
 *   second declaration of the class would not be).
 *
 * Run after `pnpm build`.
 */

import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { build } from "esbuild";

const root = fileURLToPath(new URL("..", import.meta.url));
const failures = [];
const fail = (message) => failures.push(message);

const FORBIDDEN_IN_BROWSER = ["node:fs", "node:module", "koffi", "getBuiltinModule"];
const SIGNER_MARKERS = ["TestSigningKey", "buildLicenseFile", "buildOfflineProofV3"];

async function bundle(contents, platform) {
  const result = await build({
    stdin: { contents, resolveDir: root, loader: "js" },
    bundle: true,
    write: false,
    platform,
    format: "esm",
    logLevel: "silent",
    // As an application would: through the package's `exports`, onto `dist`,
    // not through the `paths` entry tsconfig.json keeps for `src/testing`.
    tsconfigRaw: "{}",
    external: platform === "node" ? ["node:*", "crypto", "koffi"] : ["crypto", "node:crypto"],
  });
  return result.outputFiles.map((file) => file.text).join("\n");
}

// 1. The main entry never reaches the signer.
for (const platform of ["node", "browser"]) {
  const main = await bundle('export * from "@tamga/sdk";', platform);
  for (const marker of SIGNER_MARKERS) {
    if (main.includes(marker)) fail(`the ${platform} bundle of the main entry contains ${marker}`);
  }
}
for (const file of ["index.js", "index.cjs", "index.browser.js", "index.browser.cjs"]) {
  const text = readFileSync(join(root, "dist", file), "utf8");
  for (const marker of SIGNER_MARKERS) {
    if (text.includes(marker)) fail(`dist/${file} contains ${marker}`);
  }
}

// 2. The subpath, as a browser bundles it: signer present (control), nothing Node-only,
// and one copy of the main entry's code, not two.
const both = await bundle('export * from "@tamga/sdk"; export * from "@tamga/sdk/testing";', "browser");
if (!SIGNER_MARKERS.every((marker) => both.includes(marker))) {
  fail("control failed: the browser bundle of the subpath lacks the signer, so this check proves nothing");
}
for (const needle of FORBIDDEN_IN_BROWSER) {
  if (both.includes(needle)) fail(`the browser bundle of the subpath contains ${JSON.stringify(needle)}`);
}
const classCopies = both.match(/class _?SigningKeySet\b/g)?.length ?? 0;
if (classCopies !== 1) fail(`the subpath bundle carries ${classCopies} copies of SigningKeySet, expected exactly 1`);

// 3. The declarations name the main entry's types rather than redeclaring them.
for (const file of ["dist/testing.d.ts", "dist/testing.d.cts"]) {
  const text = readFileSync(join(root, file), "utf8");
  if (!/from '@tamga\/sdk'/.test(text)) fail(`${file} does not import its types from '@tamga/sdk'`);
  if (/class SigningKeySet\b/.test(text)) fail(`${file} redeclares SigningKeySet`);
}

// 4. A real round trip through the built files, in ESM and in CJS.
const ROUND_TRIP = `
const ok = (condition, message) => { if (!condition) throw new Error(message); };
const key = TestSigningKey.generate();
const retired = TestSigningKey.generate();
const keySet = testKeySet(key, { retired: [retired] });
ok(keySet instanceof SigningKeySet, "testKeySet did not return the main entry's SigningKeySet");
const now = Math.floor(Date.now() / 1000);

const lic = await buildLicenseFile({ signingKey: key, encrypt: true, licenseKey: "K-1", entitlements: ["PRO"] });
const mach = await buildMachineFile({ signingKey: key, encrypt: true, licenseKey: "K-1", fingerprint: "fp-1" });
const pair = await verifyLicenseAndMachine(lic, mach, "K-1", "fp-1", keySet, { requireEncrypted: true, requiredEntitlements: ["PRO"] });
ok(pair.machine.machine.attributes.license_id === pair.license.license.id, "pair mismatch");

const proof = buildOfflineProofV3({ signingKey: retired, issuedAt: now, dataset: { nonce: "n" } });
verifyOfflineProofV3(proof, keySet, {
  accountId: TEST_DEFAULTS.accountId, machineId: TEST_DEFAULTS.machineId,
  fingerprint: TEST_DEFAULTS.fingerprint, maxAge: 60, dataset: { nonce: "n" },
});

globalThis.fetch = async (url, init) => {
  const accept = new Headers(init.headers).get("Tamga-Accept-Signature");
  const nonce = /nonce="([^"]+)"/.exec(accept)[1];
  return new Response(
    buildSignedValidationResponse({ signingKey: key, nonce, path: new URL(url).pathname, requestBody: init.body }),
    { status: 200, headers: { "Content-Type": "application/vnd.api+json" } },
  );
};
const client = new TamgaClient({
  accountId: "acct", baseUrl: "https://api.example.test", auth: { kind: "license", key: "K-1" },
  responseSigning: { keySet, require: true },
});
const verdict = await client.validateByKey("K-1");
ok(verdict.meta.valid === true && verdict.meta.code === "VALID", "validate verdict");

let refused = false;
try {
  await verifyLicenseAndMachine(lic, mach, "K-1", "fp-1", testKeySet(TestSigningKey.generate()));
} catch { refused = true; }
ok(refused, "a file signed by another key was accepted");
console.log("round trip ok");
`;

const ESM = `import { SigningKeySet, TamgaClient, verifyLicenseAndMachine, verifyOfflineProofV3 } from "@tamga/sdk";
import { TestSigningKey, TEST_DEFAULTS, buildLicenseFile, buildMachineFile, buildOfflineProofV3, buildSignedValidationResponse, testKeySet } from "@tamga/sdk/testing";
${ROUND_TRIP}`;

const CJS = `(async () => {
const { SigningKeySet, TamgaClient, verifyLicenseAndMachine, verifyOfflineProofV3 } = require("@tamga/sdk");
const { TestSigningKey, TEST_DEFAULTS, buildLicenseFile, buildMachineFile, buildOfflineProofV3, buildSignedValidationResponse, testKeySet } = require("@tamga/sdk/testing");
${ROUND_TRIP}
})().catch((error) => { console.error(error); process.exit(1); });`;

// Not under node_modules: Node stops looking for the enclosing package at a
// node_modules boundary, and self-reference needs to find this one.
const scratch = join(root, ".testing-check");
rmSync(scratch, { recursive: true, force: true });
mkdirSync(scratch, { recursive: true });

function run(label, command, args) {
  const result = spawnSync(command, args, { cwd: root, encoding: "utf8" });
  if (result.status !== 0) {
    fail(`${label} failed:\n${(result.stdout + result.stderr).trim().split("\n").map((l) => `    ${l}`).join("\n")}`);
  }
}

try {
  writeFileSync(join(scratch, "round-trip.mjs"), ESM);
  writeFileSync(join(scratch, "round-trip.cjs"), CJS);
  run("ESM round trip", process.execPath, [join(scratch, "round-trip.mjs")]);
  run("CJS round trip", process.execPath, [join(scratch, "round-trip.cjs")]);

  // 5. Types. The sample is only well-typed if the key set is the main entry's own class.
  writeFileSync(
    join(scratch, "types.ts"),
    `import { SigningKeySet, verifyLicenseFileWithKeySet, type SigningContext } from "@tamga/sdk";
import { TestSigningKey, buildLicenseFile, testKeySet, type BuildLicenseFileOptions } from "@tamga/sdk/testing";

const key: TestSigningKey = TestSigningKey.generate();
const set: SigningKeySet = testKeySet(key);
const context: SigningContext = "tamga/license-file/v1";
const signature: Uint8Array = key.sign(new Uint8Array(), context);
const options: BuildLicenseFileOptions = { signingKey: key, encrypt: true };
export const run = async (): Promise<unknown> =>
  verifyLicenseFileWithKeySet(await buildLicenseFile(options), set, undefined, undefined, {});
export { signature };
`,
  );
  const tsc = join(root, "node_modules", "typescript", "bin", "tsc");
  for (const [module, moduleResolution] of [["node16", "node16"], ["esnext", "bundler"]]) {
    writeFileSync(
      join(scratch, `tsconfig.${moduleResolution}.json`),
      JSON.stringify({
        compilerOptions: {
          target: "es2022",
          lib: ["ES2022", "DOM"],
          module,
          moduleResolution,
          strict: true,
          noEmit: true,
          types: [],
          skipLibCheck: false,
        },
        files: ["types.ts"],
      }),
    );
    run(`type resolution (${moduleResolution})`, process.execPath, [
      tsc,
      "-p",
      join(scratch, `tsconfig.${moduleResolution}.json`),
    ]);
  }
} finally {
  rmSync(scratch, { recursive: true, force: true });
}

if (failures.length > 0) {
  process.stderr.write(`testing check failed:\n${failures.map((f) => `  - ${f}`).join("\n")}\n`);
  process.exit(1);
}
process.stdout.write(
  "testing check passed: main bundles never reach the signer; the subpath shares the main entry's SigningKeySet; ESM, CJS and types resolve\n",
);
