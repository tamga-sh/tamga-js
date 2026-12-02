/**
 * The shared `linux-tree/*.json` vectors: each manifest is materialised into a
 * fresh temporary root and the real Linux reader (over real `node:fs`) is run
 * against it, source by source and through `detect`.
 *
 * Skipped on Windows: the trees need symlinks and paths containing `:`, and the
 * Linux reader is not used there.
 */

import { readdirSync, readFileSync, rmSync } from "node:fs";
import * as nodeFs from "node:fs";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { detectWith } from "../src/hardware/detector.js";
import { FingerprintUsageError, InvalidNamespaceError, NoUsableSourceError } from "../src/hardware/errors.js";
import { finalizeSource } from "../src/hardware/finalize.js";
import { LinuxReader, linuxFsFromNode, linuxPathsUnder } from "../src/hardware/linux.js";
import type { DetectFingerprintOptions, HardwareSource } from "../src/hardware/types.js";
import { materialise, VECTOR_DIR } from "./helpers/hardwareVectors.js";
import type { TreeManifest } from "./helpers/hardwareVectors.js";

const dir = join(VECTOR_DIR, "linux-tree");
const manifests: TreeManifest[] = readdirSync(dir)
  .filter((name) => name.endsWith(".json"))
  .sort()
  .map((name) => JSON.parse(readFileSync(join(dir, name), "utf8")) as TreeManifest);

const roots: string[] = [];
afterAll(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true });
});

function readerFor(manifest: TreeManifest): LinuxReader {
  const root = materialise(manifest);
  roots.push(root);
  return new LinuxReader(linuxFsFromNode(nodeFs), linuxPathsUnder(root));
}

describe.skipIf(process.platform === "win32")("linux-tree vectors", () => {
  it("has manifests to run", () => {
    expect(manifests.length).toBeGreaterThan(50);
  });

  describe.each(manifests.map((m) => [m.name, m] as const))("%s", (_name, manifest) => {
    const reader = readerFor(manifest);

    for (const [label, expected] of Object.entries(manifest.expect)) {
      it(`reads ${label}`, () => {
        const source = label as HardwareSource;
        const result = finalizeSource(source, reader.read(source));
        expect(result.ok ? { value: result.value } : { reason: result.reason }).toEqual(expected);
      });
    }

    for (const detect of manifest.detect ?? []) {
      it(`detect: ${detect.name}`, () => {
        const options: DetectFingerprintOptions = {
          allowOsInstallIds: detect.allow_os_install_ids,
          ...(detect.sources !== null ? { sources: detect.sources as HardwareSource[] } : {}),
        };
        const expected = detect.expect;
        if ("fingerprint" in expected) {
          const result = detectWith(reader, detect.namespace, options);
          expect({ fingerprint: result.value, source: result.source, strength: result.strength }).toEqual(expected);
          return;
        }
        let caught: unknown;
        try {
          detectWith(reader, detect.namespace, options);
        } catch (error) {
          caught = error;
        }
        switch (expected.error) {
          case "no-usable-source":
            expect(caught).toBeInstanceOf(NoUsableSourceError);
            expect((caught as NoUsableSourceError).attempts.map((a) => ({ source: a.source, reason: a.reason }))).toEqual(
              expected.reasons,
            );
            break;
          case "invalid-namespace":
            expect(caught).toBeInstanceOf(InvalidNamespaceError);
            break;
          case "invalid-options":
            expect(caught).toBeInstanceOf(FingerprintUsageError);
            break;
        }
      });
    }
  });
});
