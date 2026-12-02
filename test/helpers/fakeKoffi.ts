/**
 * A fake `koffi` that emulates the handful of Win32 and macOS calls the
 * hardware readers make, so their logic (offsets, bounds, error mapping, handle
 * and CF-object lifetimes) is exercised on every OS in CI.
 *
 * It proves the readers agree with *this file's* reading of the native
 * contracts. It cannot prove those readings are right: that is what the real
 * Windows and macOS CI legs of the `hardware` job are for.
 */

import type { KoffiModule, NativeFunction } from "../../src/hardware/koffi.js";

export type Handler = (...args: unknown[]) => unknown;

/** Builds a koffi whose native functions are looked up by name in `handlers`. */
export function fakeKoffi(
  handlers: Record<string, Handler>,
  extra: Partial<KoffiModule> = {},
): KoffiModule {
  const koffi: KoffiModule = {
    load: () => ({
      func(prototype: string): NativeFunction {
        const name = /([A-Za-z0-9_]+)\s*\(/.exec(prototype)?.[1];
        const handler = name === undefined ? undefined : handlers[name];
        if (handler === undefined) throw new Error(`fake koffi: no handler for ${prototype}`);
        return handler;
      },
    }),
    struct: (definition) => ({ definition }),
    array: (type, length) => ({ array: type, length }),
    alloc: (_type, length) => ({ alloc: length }),
    decode: () => {
      throw new Error("fake koffi: decode not provided");
    },
    sizeof: () => 8,
    ...extra,
  };
  return koffi;
}

/** Writes `value` into a Buffer/Uint8Array the way a native `_Out_` parameter would. */
export function writeOut(target: unknown, bytes: Uint8Array): void {
  (target as Uint8Array).set(bytes.subarray(0, (target as Uint8Array).length));
}
