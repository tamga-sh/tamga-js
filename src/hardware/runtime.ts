/**
 * The Node.js runtime glue: picks the reader for this machine.
 *
 * `node:fs` and `node:module` are reached through `process.getBuiltinModule`
 * rather than imported, so loading the SDK in a browser, Deno or Bun never
 * resolves a Node specifier. The browser build replaces this whole file with
 * `runtime.browser.ts`.
 */

import { importKoffi, KOFFI_INSTALL_HINT, KOFFI_LOAD_FAILED_HINT, requireKoffi } from "./koffi.js";
import type { KoffiLoad } from "./koffi.js";
import { LinuxReader } from "./linux.js";
import type { LinuxFs } from "./linux.js";
import { MacReader } from "./macos.js";
import type { ReaderPlatform, SourceReader } from "./reading.js";
import { UnavailableReader, UNSUPPORTED_RUNTIME_HINT } from "./unavailable.js";
import { WindowsReader } from "./windows.js";

interface NodeFs {
  readFileSync(path: string, encoding: "utf8"): string;
  readdirSync(path: string): string[];
  realpathSync(path: string): string;
  readlinkSync(path: string): string;
  existsSync(path: string): boolean;
}

interface NodeModule {
  createRequire(url: string): (id: string) => unknown;
}

interface NodeProcess {
  readonly platform: string;
  readonly versions: Readonly<Record<string, string | undefined>>;
  getBuiltinModule?: (id: string) => unknown;
}

function nodeProcess(): NodeProcess | undefined {
  const candidate = (globalThis as { process?: NodeProcess }).process;
  if (candidate === undefined || typeof candidate.versions?.node !== "string") return undefined;
  // Bun and Deno both present a Node-shaped `process`; the feature is Node-only.
  if (candidate.versions.bun !== undefined || "Deno" in globalThis) return undefined;
  return typeof candidate.getBuiltinModule === "function" ? candidate : undefined;
}

function builtin<T>(proc: NodeProcess, id: string): T {
  return (proc.getBuiltinModule as (id: string) => unknown)(id) as T;
}

function linuxFs(fs: NodeFs): LinuxFs {
  return {
    readText: (path) => fs.readFileSync(path, "utf8"),
    list: (path) => fs.readdirSync(path),
    realpath: (path) => fs.realpathSync(path),
    readlink: (path) => fs.readlinkSync(path),
    exists: (path) => fs.existsSync(path),
  };
}

/** The platform of the reader {@link createReader} would build, without loading anything. */
export function readerPlatform(): ReaderPlatform {
  const proc = nodeProcess();
  if (proc === undefined) return "other";
  return proc.platform === "linux" || proc.platform === "win32" || proc.platform === "darwin"
    ? proc.platform
    : "other";
}

function readerFor(platform: ReaderPlatform, proc: NodeProcess, koffi: () => KoffiLoad): SourceReader {
  if (platform === "linux") return new LinuxReader(linuxFs(builtin<NodeFs>(proc, "node:fs")));
  if (platform === "win32" || platform === "darwin") {
    const loaded = koffi();
    if (loaded.ok) {
      return platform === "win32" ? new WindowsReader(loaded.koffi) : new MacReader(loaded.koffi);
    }
    return loaded.installed
      ? new UnavailableReader(platform, {
          reason: "io-error",
          osCode: "koffi-load-failed",
          hint: KOFFI_LOAD_FAILED_HINT,
        })
      : new UnavailableReader(platform, { reason: "not-on-this-platform", hint: KOFFI_INSTALL_HINT });
  }
  return new UnavailableReader("other", {
    reason: "not-on-this-platform",
    hint: UNSUPPORTED_RUNTIME_HINT,
  });
}

const UNSUPPORTED = new UnavailableReader("other", {
  reason: "not-on-this-platform",
  hint: UNSUPPORTED_RUNTIME_HINT,
});

/** Builds the reader for this machine, loading `koffi` with a dynamic `import()` when it is needed. */
export async function createReader(): Promise<SourceReader> {
  const proc = nodeProcess();
  if (proc === undefined) return UNSUPPORTED;
  const platform = readerPlatform();
  const loaded = platform === "win32" || platform === "darwin" ? await importKoffi() : undefined;
  return readerFor(platform, proc, () => loaded ?? { ok: false, installed: false });
}

/** The synchronous twin of {@link createReader}: `koffi` is loaded with `require`. */
export function createReaderSync(): SourceReader {
  const proc = nodeProcess();
  if (proc === undefined) return UNSUPPORTED;
  const platform = readerPlatform();
  return readerFor(platform, proc, () => {
    const { createRequire } = builtin<NodeModule>(proc, "node:module");
    return requireKoffi(createRequire(import.meta.url));
  });
}
