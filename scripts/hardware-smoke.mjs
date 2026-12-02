#!/usr/bin/env node
/**
 * Smoke test for hardware fingerprint detection, run against an *installed*
 * copy of `@tamga/sdk` (the CI `hardware` job packs the package and installs
 * the tarball into a scratch project, with or without `koffi`).
 *
 *   node hardware-smoke.mjs --koffi with|without [--example <path>]
 *
 * What it proves, on whatever machine runs it:
 * - detection never crashes: every call returns a fingerprint or throws
 *   `NoUsableSourceError` carrying a valid reason for every source tried;
 * - detection is stable: two calls, and the sync and async variants, agree;
 * - with `koffi` missing on Windows or macOS, the reason is
 *   `not-on-this-platform` and the hint says `npm i koffi`;
 * - with `koffi` present, macOS yields `platform-uuid` and Windows reads
 *   `MachineGuid` (the one source every Windows install has);
 * - the example program keeps its machine-diffable output contract.
 *
 * It prints a per-source table of outcomes. Fingerprints are namespaced hashes,
 * and no raw identifier is ever printed.
 */

import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { parseArgs } from "node:util";

import {
  detectFingerprint,
  detectFingerprintSync,
  HARDWARE_SOURCES,
  NoUsableSourceError,
} from "@tamga/sdk";

const NAMESPACE = "123e4567-e89b-42d3-a456-426614174000";
const REASONS = new Set(["not-on-this-platform", "permission-denied", "missing", "placeholder", "io-error"]);

const { values } = parseArgs({
  options: { koffi: { type: "string" }, example: { type: "string" } },
});
if (values.koffi !== "with" && values.koffi !== "without") {
  process.stderr.write("usage: hardware-smoke.mjs --koffi with|without [--example <path>]\n");
  process.exit(2);
}
const withKoffi = values.koffi === "with";

const failures = [];
const check = (condition, message) => {
  if (!condition) failures.push(message);
};

/** A fingerprint or the attempts of a NoUsableSourceError; anything else is a crash. */
async function outcome(run) {
  try {
    const fingerprint = await run();
    check(/^[0-9a-f]{64}$/.test(fingerprint.value), `fingerprint is not 64 hex: ${fingerprint}`);
    return { ok: true, value: fingerprint.value, source: fingerprint.source, strength: fingerprint.strength };
  } catch (error) {
    if (!(error instanceof NoUsableSourceError)) {
      failures.push(`unexpected error: ${error instanceof Error ? error.stack : String(error)}`);
      return { ok: false, attempts: [] };
    }
    for (const attempt of error.attempts) {
      check(REASONS.has(attempt.reason), `unknown reason ${attempt.reason} for ${attempt.source}`);
    }
    return { ok: false, attempts: error.attempts };
  }
}

const first = await outcome(() => detectFingerprint(NAMESPACE));
const second = await outcome(() => detectFingerprint(NAMESPACE));
const sync = await outcome(() => detectFingerprintSync(NAMESPACE));
check(JSON.stringify(first) === JSON.stringify(second), "two detections disagree");
check(JSON.stringify(first) === JSON.stringify(sync), "sync and async detection disagree");
process.stdout.write(
  first.ok
    ? `default order: ${first.source} (${first.strength}) ${first.value}\n`
    : `default order: no usable source (${first.attempts.map((a) => `${a.source}: ${a.reason}`).join(", ")})\n`,
);

const perSource = new Map();
for (const source of HARDWARE_SOURCES) {
  const result = await outcome(() =>
    detectFingerprint(NAMESPACE, { sources: [source], allowOsInstallIds: true }),
  );
  check(result.ok || result.attempts.length === 1, `${source}: a pinned source must report exactly one attempt`);
  perSource.set(source, result);
  process.stdout.write(
    result.ok
      ? `  ${source}: ok (${result.strength})\n`
      : `  ${source}: ${result.attempts[0]?.reason}${result.attempts[0]?.osCode !== undefined ? ` (os error ${result.attempts[0].osCode})` : ""}\n`,
  );
}

const platform = process.platform;
if (platform === "win32" || platform === "darwin") {
  if (withKoffi) {
    // The Node can load koffi from here at all?
    check(
      (() => {
        try {
          createRequire(import.meta.url)("koffi");
          return true;
        } catch {
          return false;
        }
      })(),
      "koffi was expected to be installed in the scratch project",
    );
    const anchor = platform === "darwin" ? "platform-uuid" : "os-machine-id";
    check(perSource.get(anchor)?.ok === true, `${anchor} should be readable on ${platform} with koffi`);
  } else {
    // Sources that exist on the platform are what the missing bridge hides.
    const bridged =
      platform === "darwin"
        ? ["platform-uuid", "smbios-serial"]
        : ["smbios-system-uuid", "smbios-serial", "boot-disk-serial", "permanent-mac", "os-machine-id"];
    for (const source of bridged) {
      const result = perSource.get(source);
      const attempt = result?.attempts[0];
      check(
        result?.ok === false &&
          attempt?.reason === "not-on-this-platform" &&
          /npm i koffi/.test(attempt.hint ?? ""),
        `${source}: without koffi expected not-on-this-platform with an "npm i koffi" hint`,
      );
    }
  }
}

if (values.example !== undefined) {
  const run = spawnSync(process.execPath, [values.example, NAMESPACE], { encoding: "utf8" });
  if (run.status === 0) {
    check(/^[0-9a-f]{64} [a-z-]+\n$/.test(run.stdout), "example stdout is not exactly `<hex> <label>`");
    check(run.stderr === "", "example wrote to stderr on success");
  } else {
    check(run.status === 1, `example exited ${run.status}, expected 0 or 1`);
    check(run.stdout === "", "example wrote to stdout on failure");
    check(run.stderr.trim().length > 0, "example gave no per-source reasons on failure");
  }
}

if (failures.length > 0) {
  process.stderr.write(`hardware smoke failed:\n${failures.map((f) => `  - ${f}`).join("\n")}\n`);
  process.exit(1);
}
process.stdout.write("hardware smoke passed\n");
