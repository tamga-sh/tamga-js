/**
 * macOS reader: IOKit and CoreFoundation through koffi. The only file that
 * calls native macOS code.
 *
 * Reads `IOPlatformUUID` and `IOPlatformSerialNumber` from the
 * `IOPlatformExpertDevice` registry entry. No root is needed, and no
 * subprocess is spawned (`ioreg` is deliberately not used).
 *
 * Ownership rules this file keeps, on every path including errors:
 * - `IOServiceMatching` returns a dictionary that `IOServiceGetMatchingService`
 *   consumes, so it is never released here.
 * - The service handle is released with `IOObjectRelease`.
 * - Every CF object this file creates (the key string, the property value) is
 *   released with `CFRelease`.
 */

import type { KoffiModule, NativeFunction } from "./koffi.js";
import { failure, success } from "./reading.js";
import type { ReadOutcome, SourceReader } from "./reading.js";
import type { HardwareSource } from "./types.js";

const IOKIT_PATH = "/System/Library/Frameworks/IOKit.framework/IOKit";
const COREFOUNDATION_PATH = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";

/** `kCFStringEncodingUTF8`. */
const CF_STRING_ENCODING_UTF8 = 0x08000100;

/** `kIOMainPortDefault` is `MACH_PORT_NULL`. */
const IO_MAIN_PORT_DEFAULT = 0;

/** Upper bound on a property string we are willing to copy: real ids are a few dozen bytes. */
const MAX_PROPERTY_BYTES = 4096;

const PROPERTY_FOR_SOURCE: Partial<Record<HardwareSource, string>> = {
  "platform-uuid": "IOPlatformUUID",
  "smbios-serial": "IOPlatformSerialNumber",
};

interface MacBindings {
  readonly IOServiceMatching: NativeFunction;
  readonly IOServiceGetMatchingService: NativeFunction;
  readonly IORegistryEntryCreateCFProperty: NativeFunction;
  readonly IOObjectRelease: NativeFunction;
  readonly CFStringCreateWithCString: NativeFunction;
  readonly CFGetTypeID: NativeFunction;
  readonly CFStringGetTypeID: NativeFunction;
  readonly CFStringGetLength: NativeFunction;
  readonly CFStringGetMaximumSizeForEncoding: NativeFunction;
  readonly CFStringGetCString: NativeFunction;
  readonly CFRelease: NativeFunction;
}

/** koffi type names are global per module instance, so bindings are built once per instance. */
const bindingsCache = new WeakMap<KoffiModule, MacBindings>();

function bindingsFor(koffi: KoffiModule): MacBindings {
  const cached = bindingsCache.get(koffi);
  if (cached !== undefined) return cached;
  const iokit = koffi.load(IOKIT_PATH);
  const cf = koffi.load(COREFOUNDATION_PATH);
  const bindings: MacBindings = {
    IOServiceMatching: iokit.func("void *IOServiceMatching(const char *name)"),
    IOServiceGetMatchingService: iokit.func(
      "uint32 IOServiceGetMatchingService(uint32 mainPort, void *matching)",
    ),
    IORegistryEntryCreateCFProperty: iokit.func(
      "void *IORegistryEntryCreateCFProperty(uint32 entry, void *key, void *allocator, uint32 options)",
    ),
    IOObjectRelease: iokit.func("int IOObjectRelease(uint32 object)"),
    CFStringCreateWithCString: cf.func(
      "void *CFStringCreateWithCString(void *alloc, const char *cStr, uint32 encoding)",
    ),
    CFGetTypeID: cf.func("ulong CFGetTypeID(void *cf)"),
    CFStringGetTypeID: cf.func("ulong CFStringGetTypeID()"),
    CFStringGetLength: cf.func("long CFStringGetLength(void *theString)"),
    CFStringGetMaximumSizeForEncoding: cf.func(
      "long CFStringGetMaximumSizeForEncoding(long length, uint32 encoding)",
    ),
    CFStringGetCString: cf.func(
      "uint8_t CFStringGetCString(void *theString, _Out_ uint8_t *buffer, long bufferSize, uint32 encoding)",
    ),
    CFRelease: cf.func("void CFRelease(void *cf)"),
  };
  bindingsCache.set(koffi, bindings);
  return bindings;
}

function isNull(pointer: unknown): boolean {
  return pointer === null || pointer === undefined || pointer === 0 || pointer === 0n;
}

export class MacReader implements SourceReader {
  readonly platform = "darwin" as const;

  constructor(private readonly koffi: KoffiModule) {}

  read(source: HardwareSource): readonly ReadOutcome[] {
    const property = PROPERTY_FOR_SOURCE[source];
    if (property === undefined) return failure("not-on-this-platform");
    try {
      return this.readPlatformProperty(property);
    } catch (error) {
      // A native-load or call failure is an OS-level failure, not a missing value.
      return failure("io-error", { osCode: nativeErrorCode(error) });
    }
  }

  private readPlatformProperty(propertyName: string): readonly ReadOutcome[] {
    const native = bindingsFor(this.koffi);

    const matching = native.IOServiceMatching("IOPlatformExpertDevice");
    if (isNull(matching)) return failure("io-error", { osCode: "IOServiceMatching" });
    // SAFETY: `matching` is a +1 dictionary; IOServiceGetMatchingService takes
    // over that reference, so it is not released here.
    const service = native.IOServiceGetMatchingService(IO_MAIN_PORT_DEFAULT, matching);
    if (service === 0) return failure("missing");

    try {
      return this.readProperty(native, service, propertyName);
    } finally {
      native.IOObjectRelease(service);
    }
  }

  private readProperty(
    native: MacBindings,
    service: unknown,
    propertyName: string,
  ): readonly ReadOutcome[] {
    const key = native.CFStringCreateWithCString(null, propertyName, CF_STRING_ENCODING_UTF8);
    if (isNull(key)) return failure("io-error", { osCode: "CFStringCreateWithCString" });
    try {
      // SAFETY: `service` is a live io_service_t and `key` a live CFString; the
      // returned value is a +1 CFTypeRef that is released below.
      const value = native.IORegistryEntryCreateCFProperty(service, key, null, 0);
      if (isNull(value)) return failure("missing");
      try {
        return this.copyString(native, value);
      } finally {
        native.CFRelease(value);
      }
    } finally {
      native.CFRelease(key);
    }
  }

  private copyString(native: MacBindings, value: unknown): readonly ReadOutcome[] {
    if (native.CFGetTypeID(value) !== native.CFStringGetTypeID()) return failure("missing");

    const length = Number(native.CFStringGetLength(value));
    const capacity =
      Number(native.CFStringGetMaximumSizeForEncoding(length, CF_STRING_ENCODING_UTF8)) + 1;
    if (!Number.isSafeInteger(capacity) || capacity < 1 || capacity > MAX_PROPERTY_BYTES) {
      return failure("missing");
    }

    const buffer = Buffer.alloc(capacity);
    try {
      // SAFETY: `buffer` is `capacity` bytes and is passed with that exact size,
      // so CoreFoundation cannot write past it; it is only used during the call.
      const copied = native.CFStringGetCString(value, buffer, capacity, CF_STRING_ENCODING_UTF8);
      // The string cannot be expressed as UTF-8 (a lone surrogate, say): it has no usable value.
      if (copied === 0) return failure("missing");
      const end = buffer.indexOf(0);
      const text = buffer.toString("utf8", 0, end < 0 ? capacity : end);
      // CFStringGetCString stops at the first NUL it writes. A shorter result than the
      // string's own length means the value held a NUL: unusable, never silently cut short.
      if (text.length !== length) return failure("missing");
      return success({ kind: "text", text });
    } finally {
      buffer.fill(0);
    }
  }
}

function nativeErrorCode(error: unknown): string {
  if (typeof error === "object" && error !== null) {
    const { code } = error as { code?: unknown };
    if (typeof code === "string") return code;
  }
  return "koffi";
}
