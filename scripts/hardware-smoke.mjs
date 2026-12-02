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

import { expectedBootDiskClass } from "./hardware-oracle.mjs";

import {
  computeFingerprint,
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
    return { ok: false, attempts: error.attempts, reason: error.reason, hint: error.hint };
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
    : `default order: no usable source (${first.attempts.length === 0 ? `nothing tried, ${first.reason}${first.hint ? `: ${first.hint}` : ""}` : first.attempts.map((a) => `${a.source}: ${a.reason}`).join(", ")})\n`,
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

/**
 * Sources every CI runner of that OS has been observed to read (see the logs of
 * the `hardware` job). A source that is not listed here is reported, not asserted.
 * Windows `boot-disk-serial` is not in the list: whether a runner's virtual disk
 * reports a serial differs between runners of the same image, so it is asserted
 * against structural facts instead (see `windowsDiskFacts`).
 */
const MUST_READ = {
  linux: ["boot-disk-serial", "permanent-mac", "os-machine-id"],
  win32: ["smbios-system-uuid", "smbios-serial", "permanent-mac", "os-machine-id"],
  darwin: ["platform-uuid", "smbios-serial"],
};

if (platform === "linux" || withKoffi) {
  for (const source of MUST_READ[platform] ?? []) {
    check(perSource.get(source)?.ok === true, `${source} should be readable on ${platform}`);
  }
}

if (platform === "win32" || platform === "darwin") {
  if (withKoffi) {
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
  } else {
    // Without koffi there is no hardware source at all: nothing is tried, and the
    // error itself says not-on-this-platform and what to install.
    check(
      !first.ok && first.attempts.length === 0 && first.reason === "not-on-this-platform",
      "without koffi the default detection must give an EMPTY attempts list with reason not-on-this-platform",
    );
    check(/npm i koffi/.test(first.hint ?? ""), 'without koffi the error must carry the "npm i koffi" hint');
    for (const [source, result] of perSource) {
      const attempt = result.attempts[0];
      check(
        result.ok === false && attempt?.reason === "not-on-this-platform" && /npm i koffi/.test(attempt.hint ?? ""),
        `${source}: without koffi a pinned source must be not-on-this-platform with the "npm i koffi" hint`,
      );
    }
  }
}

/**
 * Facts about the boot disk, gathered by an independent re-implementation of the
 * volume and descriptor queries (plain koffi, none of the SDK's code): the
 * structural, non-raw numbers that are printed, and the descriptor bytes
 * themselves, which are only compared (against `expectedBootDiskClass`) and
 * then zeroed. No serial or other identifier is ever printed.
 */
function windowsDiskFacts() {
  const koffi = createRequire(import.meta.url)("koffi");
  // kernel32 is a KnownDLL, so the bare name cannot be redirected by the environment or the search path.
  const kernel32 = koffi.load("kernel32.dll");
  const GetSystemWindowsDirectoryW = kernel32.func(
    "uint32 __stdcall GetSystemWindowsDirectoryW(_Out_ uint8_t *buffer, uint32 size)",
  );
  const CreateFileW = kernel32.func(
    "intptr_t __stdcall CreateFileW(const char16_t *name, uint32 access, uint32 share, void *security, uint32 disposition, uint32 flags, intptr_t template)",
  );
  const DeviceIoControl = kernel32.func(
    "int __stdcall DeviceIoControl(intptr_t device, uint32 code, const uint8_t *input, uint32 inputSize, _Out_ uint8_t *output, uint32 outputSize, _Out_ uint32 *returned, void *overlapped)",
  );
  const CloseHandle = kernel32.func("int __stdcall CloseHandle(intptr_t handle)");
  const GetLastError = kernel32.func("uint32 __stdcall GetLastError()");

  const withHandle = (path, use) => {
    const handle = Number(CreateFileW(path, 0, 3, null, 3, 0, 0));
    if (handle === -1) return { error: `CreateFileW(${path}) failed, error ${GetLastError()}` };
    try {
      return use(handle);
    } finally {
      CloseHandle(handle);
    }
  };
  const ioctl = (handle, code, input, size) => {
    const out = Buffer.alloc(size);
    const returned = [0];
    const ok = DeviceIoControl(handle, code, input, input ? input.length : 0, out, size, returned, null);
    return ok ? { out, bytes: Number(returned[0]) } : { error: `ioctl 0x${code.toString(16)} failed, error ${GetLastError()}` };
  };

  const dirBuffer = Buffer.alloc(520);
  const dirChars = Number(GetSystemWindowsDirectoryW(dirBuffer, 260));
  const drive = dirBuffer.toString("utf16le", 0, dirChars * 2).slice(0, 2);
  const extents = withHandle(`\\\\.\\${drive}`, (volume) => ioctl(volume, 0x560000, null, 8 + 24 * 64));
  if (extents.error) return { stage: extents.error };
  const count = extents.out.readUInt32LE(0);
  let disk = Infinity;
  for (let i = 0; i < count && 8 + 24 * (i + 1) <= extents.bytes; i++) {
    disk = Math.min(disk, extents.out.readUInt32LE(8 + 24 * i));
  }
  if (!Number.isFinite(disk)) return { stage: "no extents", drive, extentCount: count };
  const query = Buffer.alloc(12);
  const descriptor = withHandle(`\\\\.\\PhysicalDrive${disk}`, (handle) => ioctl(handle, 0x2d1400, query, 4096));
  if (descriptor.error) return { stage: descriptor.error, drive, disk };
  const bytes = Buffer.from(descriptor.out.subarray(0, descriptor.bytes));
  descriptor.out.fill(0);
  const expected = expectedBootDiskClass(bytes);
  return {
    drive,
    disk,
    extentCount: count,
    descriptorBytes: bytes.length,
    descriptorSize: bytes.length >= 8 ? bytes.readUInt32LE(4) : 0,
    serialOffset: bytes.length >= 28 ? bytes.readUInt32LE(24) : 0,
    busType: bytes.length >= 32 ? bytes.readUInt32LE(28) : 0,
    expectedClass: expected.class,
    stage: expected.class === "missing" ? expected.why : "present",
    // Compared and zeroed, never printed.
    expected,
    bytes,
  };
}

/** The fingerprint this serial must hash to: the same four components, through the public `computeFingerprint`. */
const expectedBootDiskFingerprint = (value) =>
  computeFingerprint([
    { label: "scheme", value: "tamga-hw-v1" },
    { label: "ns", value: NAMESPACE },
    { label: "source", value: "boot-disk-serial" },
    { label: "value", value },
  ]);

if (platform === "win32" && withKoffi) {
  const describeFacts = (facts) =>
    Object.entries(facts)
      // The descriptor bytes and the serial derived from them are compared and zeroed, never printed.
      .filter(([key]) => key !== "bytes" && key !== "expected")
      .map(([key, value]) => `${key}=${value}`)
      .join(" ");
  const before = windowsDiskFacts();
  process.stdout.write(`windows boot disk facts: ${describeFacts(before)}\n`);
  const disk = perSource.get("boot-disk-serial");
  const reason = disk?.ok === true ? "ok" : disk?.attempts[0]?.reason;
  const sdkClass = reason === "ok" ? "value" : reason;
  check(before.expected !== undefined, `the boot disk facts could not be gathered: ${before.stage}`);
  if (before.expected !== undefined) {
    // The oracle derives the class from the descriptor with the contract's rules; the SDK must equal it.
    check(
      sdkClass === before.expected.class,
      `boot-disk-serial answered ${sdkClass} but the descriptor (${before.stage}) calls for ${before.expected.class}`,
    );
    if (before.expected.class === "value" && disk?.ok === true) {
      // A wrong read cannot pass: the value must be the hash of the serial bytes seen independently.
      check(
        disk.value === expectedBootDiskFingerprint(before.expected.serial),
        "the SDK's boot-disk-serial fingerprint is not the hash of the serial the descriptor holds",
      );
    }
  }
  before.bytes?.fill(0);

  // One VM must not flip within a process: 50 pinned reads give one answer, and the facts agree.
  const answers = new Set();
  for (let i = 0; i < 50; i++) {
    const again = await outcome(() => detectFingerprint(NAMESPACE, { sources: ["boot-disk-serial"] }));
    answers.add(again.ok ? `ok:${again.value}` : `${again.attempts[0]?.reason}`);
  }
  check(answers.size === 1, `50 pinned boot-disk-serial reads gave ${answers.size} different answers: ${[...answers].map((a) => a.slice(0, 6)).join(", ")}`);
  const after = windowsDiskFacts();
  const printable = (facts) => describeFacts(facts);
  check(printable(before) === printable(after), "the boot disk facts changed within one process");
  after.bytes?.fill(0);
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
