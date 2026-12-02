/**
 * The slice of `koffi` this SDK uses, and how it is loaded.
 *
 * `koffi` is an optional peer dependency: it is the only way Windows and macOS
 * can be read without an own native addon, and Linux needs none of it. The
 * types here are declared locally on purpose. Importing `koffi`'s own types
 * would put a `koffi` import into this package's `.d.ts`, which would break
 * every consumer that has not installed it.
 *
 * This file only loads the module. Every native call lives in `windows.ts` and
 * `macos.ts`.
 */

/** A native function as koffi hands it out. */
export type NativeFunction = (...args: unknown[]) => unknown;

export interface KoffiLibrary {
  func(prototype: string): NativeFunction;
}

/** An opaque koffi type object. */
export type KoffiType = object;

export interface KoffiModule {
  load(path: string): KoffiLibrary;
  struct(definition: Record<string, unknown>): KoffiType;
  array(type: unknown, length: number): KoffiType;
  alloc(type: string, length: number): unknown;
  decode(value: unknown, type: unknown): unknown;
  decode(value: unknown, offset: number, type: unknown, length?: number): unknown;
  sizeof(type: unknown): number;
}

/** Hint shown when `koffi` is not installed. */
export const KOFFI_INSTALL_HINT = "Windows and macOS need the optional peer dependency koffi: npm i koffi";

/** Hint shown when `koffi` is installed but its native module will not load. */
export const KOFFI_LOAD_FAILED_HINT = "koffi is installed but failed to load";

export type KoffiLoad =
  | { readonly ok: true; readonly koffi: KoffiModule }
  | { readonly ok: false; readonly installed: boolean };

/** koffi is CJS-first; an ESM import wraps it as `default`. */
function unwrap(loaded: unknown): KoffiModule | undefined {
  if (typeof loaded !== "object" || loaded === null) return undefined;
  const candidate = (loaded as { default?: unknown }).default ?? loaded;
  return typeof (candidate as { load?: unknown }).load === "function"
    ? (candidate as KoffiModule)
    : undefined;
}

/**
 * True only for "there is no package called koffi", which is the one failure
 * that means "not installed". Any other load error means it is installed and
 * broken, which is a different answer for the caller.
 */
function isNotInstalled(error: unknown): boolean {
  if (typeof error !== "object" || error === null) return false;
  const { code, message } = error as { code?: unknown; message?: unknown };
  if (code !== "ERR_MODULE_NOT_FOUND" && code !== "MODULE_NOT_FOUND") return false;
  return typeof message === "string" && /['"]koffi['"]/.test(message);
}

/**
 * Loads koffi with a dynamic `import()`. Resolution starts at this package's own location, so a
 * package manager that isolates dependencies (pnpm) finds it only if the application installed it.
 */
export async function importKoffi(
  importer: (specifier: string) => Promise<unknown> = (specifier) => import(specifier),
): Promise<KoffiLoad> {
  // A variable specifier keeps bundlers from trying to resolve (and fail on)
  // an optional dependency at build time.
  const specifier = "koffi";
  try {
    const koffi = unwrap(await importer(specifier));
    return koffi === undefined ? { ok: false, installed: true } : { ok: true, koffi };
  } catch (error) {
    return { ok: false, installed: !isNotInstalled(error) };
  }
}

/** The synchronous twin of {@link importKoffi}, for `detectFingerprintSync`. */
export function requireKoffi(requireFn: (id: string) => unknown): KoffiLoad {
  try {
    const koffi = unwrap(requireFn("koffi"));
    return koffi === undefined ? { ok: false, installed: true } : { ok: true, koffi };
  } catch (error) {
    return { ok: false, installed: !isNotInstalled(error) };
  }
}
