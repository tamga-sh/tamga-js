/**
 * Loading and materialising the shared `tamga-hw-v1` vectors
 * (`test/fixtures/hardware/`, copied byte for byte from the plan's `vectors/`).
 *
 * Specs iterate these files and never name a case inline, so a case added to
 * the vectors is picked up with no test edit.
 */

import { mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const VECTOR_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "fixtures", "hardware");

/** Read as UTF-8 explicitly: the vectors carry non-ASCII text, and a platform codec must not decide. */
export function loadVector<T>(relative: string): T {
  return JSON.parse(readFileSync(join(VECTOR_DIR, relative), "utf8")) as T;
}

export function fromHex(hex: string): Uint8Array {
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

/** A result in the vectors' notation: `{ value }` or `{ reason }`. */
export type VectorResult = { value: string } | { reason: string };

export interface TreeManifest {
  name: string;
  description: string;
  dirs?: string[];
  files?: Record<string, string>;
  files_hex?: Record<string, string>;
  symlinks?: Record<string, string>;
  expect: Record<string, VectorResult>;
  detect?: {
    name: string;
    namespace: string;
    sources: string[] | null;
    allow_os_install_ids: boolean;
    expect:
      | { fingerprint: string; source: string; strength: string }
      | { error: "no-usable-source"; reasons: { source: string; reason: string }[] }
      | { error: "invalid-namespace" }
      | { error: "invalid-options" };
  }[];
}

/** Creates a fresh temporary root and materialises a manifest into it: dirs, then files, then symlinks. */
export function materialise(manifest: TreeManifest): string {
  const root = mkdtempSync(join(tmpdir(), "tamga-hw-tree-"));
  const parent = (path: string): void => {
    mkdirSync(dirname(join(root, path)), { recursive: true });
  };
  for (const dir of manifest.dirs ?? []) mkdirSync(join(root, dir), { recursive: true });
  for (const [path, text] of Object.entries(manifest.files ?? {})) {
    parent(path);
    writeFileSync(join(root, path), Buffer.from(text, "utf8"));
  }
  for (const [path, hex] of Object.entries(manifest.files_hex ?? {})) {
    parent(path);
    writeFileSync(join(root, path), Buffer.from(hex, "hex"));
  }
  for (const [path, target] of Object.entries(manifest.symlinks ?? {})) {
    parent(path);
    symlinkSync(target, join(root, path));
  }
  return root;
}
