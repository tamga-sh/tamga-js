#!/usr/bin/env node
/**
 * Proves the built `@tamga/sdk/offline` subpath shares its classes with the main
 * entry, in ESM and in CJS, the way a consumer loads it (through the package's own
 * `exports`): an `OfflineError` is a `TamgaError` of the main entry, and the
 * `CheckoutError` the pair verifier throws inside the offline code is the main
 * entry's `CheckoutError`. A control proves the check can fail: the same assertion
 * on an instance of a look-alike class must reject it.
 *
 * Run after `pnpm build`.
 */

import { spawnSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));

const BODY = `
const assertInstance = (value, Class, message) => {
  if (!(value instanceof Class)) throw new Error(message);
};
const rejects = async (promise) => {
  try { await promise; } catch (error) { return error; }
  throw new Error("expected a rejection");
};

// Control: a look-alike class is not accepted, so a duplicated bundle would be caught.
class LookAlike extends Error {}
let controlRejected = false;
try { assertInstance(new LookAlike("x"), CheckoutError, "look-alike"); } catch { controlRejected = true; }
if (!controlRejected) throw new Error("control failed: the instance check accepts a look-alike class");

const key = TestSigningKey.generate();
const trustedKeys = testKeySet(key);
const activator = new OfflineActivator({
  accountId: TEST_DEFAULTS.accountId,
  productId: TEST_DEFAULTS.productId,
  licenseKey: "K-1",
  trustedKeys,
  fingerprint: "fp-1",
  state: new MemoryStateBackend(),
});

const own = await rejects(activator.importBundle("not a bundle"));
assertInstance(own, OfflineError, "an import failure is not an OfflineError");
assertInstance(own, TamgaError, "an OfflineError is not the main entry's TamgaError");

const request = await activator.createRequest("activate");
const plain = await buildLicenseFile({ signingKey: key, encrypt: false });
const bundle = await buildOfflineBundle({ signingKey: key, request: request.text, licenseKey: "K-1", fingerprint: "fp-1", licenseFile: plain });
const pair = await rejects(activator.importBundle(bundle));
assertInstance(pair, CheckoutError, "the pair verifier's error is not the main entry's CheckoutError");
console.log("shared classes ok");
`;

const ESM = `import { CheckoutError, TamgaError } from "@tamga/sdk";
import { MemoryStateBackend, OfflineActivator, OfflineError } from "@tamga/sdk/offline";
import { TEST_DEFAULTS, TestSigningKey, buildLicenseFile, buildOfflineBundle, testKeySet } from "@tamga/sdk/testing";
${BODY}`;

const CJS = `(async () => {
const { CheckoutError, TamgaError } = require("@tamga/sdk");
const { MemoryStateBackend, OfflineActivator, OfflineError } = require("@tamga/sdk/offline");
const { TEST_DEFAULTS, TestSigningKey, buildLicenseFile, buildOfflineBundle, testKeySet } = require("@tamga/sdk/testing");
${BODY}
})().catch((error) => { console.error(error); process.exit(1); });`;

// Not under node_modules: self-reference needs to find this package (see testing-check.mjs).
const scratch = join(root, ".offline-check");
rmSync(scratch, { recursive: true, force: true });
mkdirSync(scratch, { recursive: true });
const failures = [];
try {
  writeFileSync(join(scratch, "shared.mjs"), ESM);
  writeFileSync(join(scratch, "shared.cjs"), CJS);
  for (const [label, file] of [["ESM", "shared.mjs"], ["CJS", "shared.cjs"]]) {
    const result = spawnSync(process.execPath, [join(scratch, file)], { cwd: root, encoding: "utf8" });
    if (result.status !== 0) {
      failures.push(`${label} shared-class check failed:\n${(result.stdout + result.stderr).trim().split("\n").map((l) => `    ${l}`).join("\n")}`);
    }
  }
} finally {
  rmSync(scratch, { recursive: true, force: true });
}

if (failures.length > 0) {
  process.stderr.write(`offline check failed:\n${failures.map((f) => `  - ${f}`).join("\n")}\n`);
  process.exit(1);
}
process.stdout.write("offline check passed: ESM and CJS share TamgaError and CheckoutError with the main entry\n");
