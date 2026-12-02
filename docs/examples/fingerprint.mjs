#!/usr/bin/env node
/**
 * Detects this machine's hardware fingerprint and prints it.
 *
 *   node docs/examples/fingerprint.mjs <account-uuid> [--allow-os-install-ids] [--source <label>]...
 *
 * Prints exactly one line on stdout, `<64-hex fingerprint> <source label>`, and
 * nothing else, so the output of several SDKs can be diffed on one machine.
 * When no source is usable it prints nothing on stdout, writes one line per
 * source and its reason to stderr, and exits 1. A usage error exits 2.
 *
 * Needs the built package (`pnpm build`); on Windows and macOS it also needs
 * the optional peer dependency (`npm i koffi`).
 */

import {
  detectFingerprint,
  FingerprintUsageError,
  InvalidNamespaceError,
  NoUsableSourceError,
} from "@tamga/sdk";

const args = process.argv.slice(2);
const accountId = args.shift();
const sources = [];
let allowOsInstallIds = false;

while (args.length > 0) {
  const flag = args.shift();
  if (flag === "--allow-os-install-ids") allowOsInstallIds = true;
  else if (flag === "--source" && args.length > 0) sources.push(args.shift());
  else {
    process.stderr.write(`unknown argument: ${flag}\n`);
    process.exit(2);
  }
}

if (accountId === undefined) {
  process.stderr.write("usage: fingerprint.mjs <account-uuid> [--allow-os-install-ids] [--source <label>]...\n");
  process.exit(2);
}

try {
  const fingerprint = await detectFingerprint(accountId, {
    allowOsInstallIds,
    ...(sources.length > 0 ? { sources } : {}),
  });
  process.stdout.write(`${fingerprint.value} ${fingerprint.source}\n`);
} catch (error) {
  if (error instanceof NoUsableSourceError) {
    // Nothing was tried (no hardware source here, or koffi is missing): the error carries the reason.
    if (error.attempts.length === 0) {
      process.stderr.write(`${error.reason}${error.hint ? `: ${error.hint}` : ""}\n`);
      process.exit(1);
    }
    for (const attempt of error.attempts) {
      const extra = [
        attempt.osCode !== undefined ? `os error ${attempt.osCode}` : undefined,
        attempt.hint,
      ].filter(Boolean);
      process.stderr.write(
        `${attempt.source}: ${attempt.reason}${extra.length > 0 ? ` (${extra.join("; ")})` : ""}\n`,
      );
    }
    process.exit(1);
  }
  if (error instanceof InvalidNamespaceError || error instanceof FingerprintUsageError) {
    process.stderr.write(`${error.message}\n`);
    process.exit(2);
  }
  throw error;
}
