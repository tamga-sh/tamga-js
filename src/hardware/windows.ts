/**
 * Windows reader: Win32 through koffi. The only file that calls native Windows
 * code. No admin rights, no WMI, no `wmic`, no `reg.exe`, no subprocess.
 *
 * Every struct offset below is written out with the Win32 definition it comes
 * from, because a wrong offset reads the wrong bytes silently. Every length a
 * native call reports is clamped to the buffer this file allocated, and every
 * handle is closed on every path.
 *
 * What has actually run on Windows: the `hardware (windows-latest, ...)` CI legs
 * call every reader here against the real OS (the unit tests use a fake koffi,
 * which cannot show an offset is right). Not covered: 32-bit and arm64 Windows.
 *
 * The system drive comes from `GetSystemWindowsDirectoryW` (its first two
 * characters), which is the same drive as `%SystemDrive%` but does not depend on
 * the environment of the calling process.
 */

import type { KoffiModule, NativeFunction } from "./koffi.js";
import { failure, success } from "./reading.js";
import type { ReadFailure, ReadOutcome, SourceReader } from "./reading.js";
import { descriptorSerial, eligibleAdapterAddresses, lowestDiskNumber } from "./parse/windowsBuffers.js";
import type { AdapterInfo } from "./parse/windowsBuffers.js";
import { parseRawSmbios } from "./parse/smbios.js";
import type { HardwareSource } from "./types.js";

const ERROR_ACCESS_DENIED = 5;
const ERROR_FILE_NOT_FOUND = 2;
const ERROR_PATH_NOT_FOUND = 3;
const ERROR_MORE_DATA = 234;
const ERROR_BUFFER_OVERFLOW = 111;
const ERROR_SUCCESS = 0;
const ERROR_NO_DATA = 232;

/** `'RSMB'` as a four-character code: 'R' is the most significant byte. */
const FIRMWARE_PROVIDER_RSMB = 0x52534d42;

/** `RawSMBIOSData`: Used20CallingMethod, SMBIOSMajorVersion, SMBIOSMinorVersion, DmiRevision (1 byte each), then Length (u32). */
const RAW_SMBIOS_HEADER_BYTES = 8;
/** SMBIOS tables are tens of KiB in practice; this bounds a hostile or broken size. */
const MAX_FIRMWARE_TABLE_BYTES = 4 * 1024 * 1024;

const GENERIC_NONE = 0;
const FILE_SHARE_READ_WRITE = 0x3;
const OPEN_EXISTING = 3;
/** `INVALID_HANDLE_VALUE` is `(HANDLE)-1`; koffi's `intptr_t` reports it as -1. */
const INVALID_HANDLE = -1;

const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS = 0x560000;
const IOCTL_STORAGE_QUERY_PROPERTY = 0x2d1400;

/**
 * `VOLUME_DISK_EXTENTS`: DWORD NumberOfDiskExtents at 0; DISK_EXTENT Extents[]
 * at 8, because DISK_EXTENT holds LARGE_INTEGERs and aligns to 8. Each
 * DISK_EXTENT is DWORD DiskNumber (0), LARGE_INTEGER StartingOffset (8),
 * LARGE_INTEGER ExtentLength (16): 24 bytes.
 */
const EXTENTS_FIRST_OFFSET = 8;
const EXTENT_BYTES = 24;
const INITIAL_EXTENT_CAPACITY = 16;
const MAX_EXTENT_CAPACITY = 1024;

/**
 * `STORAGE_PROPERTY_QUERY`: DWORD PropertyId (0 = StorageDeviceProperty),
 * DWORD QueryType (0 = PropertyStandardQuery), BYTE AdditionalParameters[1],
 * padded to 12 bytes.
 */
const STORAGE_PROPERTY_QUERY_BYTES = 12;

/**
 * `STORAGE_DEVICE_DESCRIPTOR`: DWORD Version (0), DWORD Size (4), BYTE
 * DeviceType, DeviceTypeModifier, RemovableMedia, CommandQueueing (8..11),
 * DWORD VendorIdOffset (12), ProductIdOffset (16), ProductRevisionOffset (20),
 * SerialNumberOffset (24), STORAGE_BUS_TYPE BusType (28), DWORD
 * RawPropertiesLength (32).
 */
const DESCRIPTOR_SIZE_OFFSET = 4;
const INITIAL_DESCRIPTOR_BYTES = 1024;
const MAX_DESCRIPTOR_BYTES = 64 * 1024;

const AF_UNSPEC = 0;
/**
 * GAA_FLAG_SKIP_ANYCAST | SKIP_MULTICAST | SKIP_DNS_SERVER (0x0E). Not
 * GAA_FLAG_SKIP_UNICAST and not GAA_FLAG_INCLUDE_ALL_INTERFACES: the contract
 * pins the exact flag set, because the adapters returned depend on it.
 */
const GAA_FLAGS = 0x2 | 0x4 | 0x8;
const MAX_ADAPTER_ADDRESS_LENGTH = 8;
const MAX_ADAPTERS = 1024;
const MAX_PATH_CHARS = 260;
const ADAPTER_ADDRESSES_ATTEMPTS = 4;
const MAX_ADAPTER_TABLE_BYTES = 4 * 1024 * 1024;

/** `HKEY_LOCAL_MACHINE` is `(HKEY)(LONG_PTR)(LONG)0x80000002`: -2147483646 as a signed pointer-sized value. */
const HKEY_LOCAL_MACHINE = -2147483646;
/** `KEY_READ | KEY_WOW64_64KEY`, so a 32-bit process reads the 64-bit view. */
const KEY_READ_WOW64_64 = 0x20019 | 0x100;
const REG_SZ = 1;
const MAX_REGISTRY_VALUE_BYTES = 4096;
const MACHINE_GUID_KEY = "SOFTWARE\\Microsoft\\Cryptography";
const MACHINE_GUID_VALUE = "MachineGuid";

interface WinBindings {
  readonly GetSystemFirmwareTable: NativeFunction;
  readonly CreateFileW: NativeFunction;
  readonly DeviceIoControl: NativeFunction;
  readonly CloseHandle: NativeFunction;
  readonly GetLastError: NativeFunction;
  readonly GetSystemWindowsDirectoryW: NativeFunction;
  readonly GetAdaptersAddresses: NativeFunction;
  readonly RegOpenKeyExW: NativeFunction;
  readonly RegQueryValueExW: NativeFunction;
  readonly RegCloseKey: NativeFunction;
  /** Decodes the leading, fixed-layout part of an `IP_ADAPTER_ADDRESSES`. */
  readonly adapterHead: object;
}

/** koffi type names are global per module instance, so bindings are built once per instance. */
const bindingsCache = new WeakMap<KoffiModule, WinBindings>();

/** `GetSystemDirectoryW`: the `System32` directory, from the OS and not from the environment. */
function systemDirectoryOf(kernel32: { func(prototype: string): NativeFunction }): string {
  const GetSystemDirectoryW = kernel32.func(
    "uint32 __stdcall GetSystemDirectoryW(_Out_ uint8_t *buffer, uint32 size)",
  );
  const buffer = Buffer.alloc(2 * MAX_PATH_CHARS);
  const chars = toNumber(GetSystemDirectoryW(buffer, MAX_PATH_CHARS));
  if (!(chars > 0) || chars >= MAX_PATH_CHARS) throw new Error("GetSystemDirectoryW failed");
  return buffer.toString("utf16le", 0, chars * 2);
}

function bindingsFor(koffi: KoffiModule): WinBindings {
  const cached = bindingsCache.get(koffi);
  if (cached !== undefined) return cached;
  // kernel32 is a KnownDLL: Windows maps it from its own section object, whatever the
  // search path, the application directory or the environment say. It is loaded by bare
  // name, asked for the system directory, and the other libraries are loaded from there
  // by full path, so nothing here reads the environment (`SystemRoot`, `PATH`).
  const kernel32 = koffi.load("kernel32.dll");
  const systemDirectory = systemDirectoryOf(kernel32);
  const iphlpapi = koffi.load(`${systemDirectory}\\iphlpapi.dll`);
  const advapi32 = koffi.load(`${systemDirectory}\\advapi32.dll`);
  const bindings: WinBindings = {
    GetSystemFirmwareTable: kernel32.func(
      "uint32 __stdcall GetSystemFirmwareTable(uint32 provider, uint32 tableId, _Out_ uint8_t *buffer, uint32 size)",
    ),
    CreateFileW: kernel32.func(
      "intptr_t __stdcall CreateFileW(const char16_t *name, uint32 access, uint32 share, void *security, uint32 disposition, uint32 flags, intptr_t template)",
    ),
    DeviceIoControl: kernel32.func(
      "int __stdcall DeviceIoControl(intptr_t device, uint32 code, const uint8_t *input, uint32 inputSize, _Out_ uint8_t *output, uint32 outputSize, _Out_ uint32 *returned, void *overlapped)",
    ),
    CloseHandle: kernel32.func("int __stdcall CloseHandle(intptr_t handle)"),
    GetLastError: kernel32.func("uint32 __stdcall GetLastError()"),
    GetSystemWindowsDirectoryW: kernel32.func(
      "uint32 __stdcall GetSystemWindowsDirectoryW(_Out_ uint8_t *buffer, uint32 size)",
    ),
    GetAdaptersAddresses: iphlpapi.func(
      "uint32 __stdcall GetAdaptersAddresses(uint32 family, uint32 flags, void *reserved, void *addresses, _Inout_ uint32 *size)",
    ),
    RegOpenKeyExW: advapi32.func(
      "int32 __stdcall RegOpenKeyExW(intptr_t key, const char16_t *subKey, uint32 options, uint32 access, _Out_ intptr_t *result)",
    ),
    RegQueryValueExW: advapi32.func(
      "int32 __stdcall RegQueryValueExW(intptr_t key, const char16_t *name, void *reserved, _Out_ uint32 *type, _Out_ uint8_t *data, _Inout_ uint32 *size)",
    ),
    RegCloseKey: advapi32.func("int32 __stdcall RegCloseKey(intptr_t key)"),
    // IP_ADAPTER_ADDRESSES up to IfType. Pointer and DWORD sizes follow the
    // process ABI, so the same definition is right for x64, x86 and arm64.
    adapterHead: koffi.struct({
      Length: "uint32",
      IfIndex: "uint32",
      Next: "void *",
      AdapterName: "const char *",
      FirstUnicastAddress: "void *",
      FirstAnycastAddress: "void *",
      FirstMulticastAddress: "void *",
      FirstDnsServerAddress: "void *",
      DnsSuffix: "void *",
      Description: "void *",
      FriendlyName: "void *",
      PhysicalAddress: koffi.array("uint8_t", MAX_ADAPTER_ADDRESS_LENGTH),
      PhysicalAddressLength: "uint32",
      Flags: "uint32",
      Mtu: "uint32",
      IfType: "uint32",
    }),
  };
  bindingsCache.set(koffi, bindings);
  return bindings;
}

const anchors: unknown[] = [];

/** A use of `value` at the point it must stay alive until, which the engine cannot optimise away. */
function keepAlive(value: unknown): void {
  anchors.push(value);
  anchors.pop();
}

function toNumber(value: unknown): number {
  return typeof value === "bigint" ? Number(value) : typeof value === "number" ? value : Number.NaN;
}

function isNull(pointer: unknown): boolean {
  return pointer === null || pointer === undefined || pointer === 0 || pointer === 0n;
}

/** The failure mapping of the contract: not found is `missing`, refused is `permission-denied`, the rest `io-error`. */
function failureFromWin32(code: number): ReadFailure {
  if (code === ERROR_ACCESS_DENIED) return { ok: false, reason: "permission-denied" };
  if (code === ERROR_FILE_NOT_FOUND || code === ERROR_PATH_NOT_FOUND) {
    return { ok: false, reason: "missing", absent: true };
  }
  return { ok: false, reason: "io-error", osCode: code };
}

/** Thrown inside the reader to unwind to `read`, which turns it into the one reason it stands for. */
class ReadAbort extends Error {
  constructor(readonly outcome: ReadFailure) {
    super("hardware read aborted");
  }
}

function abort(outcome: ReadFailure): never {
  throw new ReadAbort(outcome);
}

export class WindowsReader implements SourceReader {
  readonly platform = "win32" as const;
  private smbiosOutcome: ReadOutcome | undefined;

  constructor(private readonly koffi: KoffiModule) {}

  read(source: HardwareSource): readonly ReadOutcome[] {
    try {
      const native = bindingsFor(this.koffi);
      switch (source) {
        case "smbios-system-uuid":
        case "smbios-serial":
          return [this.readSmbios(native)];
        case "boot-disk-serial":
          return this.readBootDiskSerial(native);
        case "permanent-mac":
          return this.readPermanentMac(native);
        case "os-machine-id":
          return this.readMachineGuid(native);
        case "platform-uuid":
          return failure("not-on-this-platform");
      }
    } catch (error) {
      if (error instanceof ReadAbort) return [error.outcome];
      return failure("io-error", { osCode: nativeErrorCode(error) });
    }
  }

  /**
   * `GetLastError` is only meaningful right after the failing call. koffi 3.x
   * (checked against 3.4.0) saves the Win32 last-error value after every native
   * call and restores it for the next one, which is why calling it here, a call
   * later, still returns the failing call's error. Nothing in this file calls
   * another native function between a failure and this read.
   */
  private lastError(native: WinBindings): number {
    return toNumber(native.GetLastError());
  }

  /**
   * One firmware-table read serves all three SMBIOS fields, so it is made once
   * per detection. Each caller gets its own copy of the table, which the
   * detector wipes after use; {@link dispose} wipes the cached original.
   */
  private readSmbios(native: WinBindings): ReadOutcome {
    this.smbiosOutcome ??= this.fetchSmbios(native);
    const cached = this.smbiosOutcome;
    if (!cached.ok || cached.raw.kind !== "smbios") return cached;
    return { ok: true, raw: { ...cached.raw, table: Uint8Array.from(cached.raw.table) } };
  }

  dispose(): void {
    const cached = this.smbiosOutcome;
    if (cached?.ok && cached.raw.kind === "smbios") cached.raw.table.fill(0);
    this.smbiosOutcome = undefined;
  }

  private fetchSmbios(native: WinBindings): ReadOutcome {
    for (let attempt = 0; attempt < 3; attempt++) {
      // SAFETY: a null buffer with size 0 asks for the required size only.
      const needed = toNumber(native.GetSystemFirmwareTable(FIRMWARE_PROVIDER_RSMB, 0, null, 0));
      if (needed === 0) return failureFromWin32(this.lastError(native));
      if (!(needed >= RAW_SMBIOS_HEADER_BYTES) || needed > MAX_FIRMWARE_TABLE_BYTES) {
        return { ok: false, reason: "missing" };
      }
      const buffer = Buffer.alloc(needed);
      try {
        // SAFETY: `buffer` is `needed` bytes and is passed with that size.
        const written = toNumber(
          native.GetSystemFirmwareTable(FIRMWARE_PROVIDER_RSMB, 0, buffer, needed),
        );
        if (written === 0) return failureFromWin32(this.lastError(native));
        // The table grew between the two calls: ask again with the new size.
        if (written > needed) continue;
        return this.parseRawSmbiosData(buffer.subarray(0, written));
      } finally {
        buffer.fill(0);
      }
    }
    return { ok: false, reason: "io-error", osCode: ERROR_MORE_DATA };
  }

  private parseRawSmbiosData(data: Buffer): ReadOutcome {
    const parsed = parseRawSmbios(data);
    if (parsed === undefined) return { ok: false, reason: "missing" };
    // Copied out so the wiped scratch buffer is not the one handed on.
    return { ok: true, raw: { kind: "smbios", ...parsed, table: Uint8Array.from(parsed.table) } };
  }

  // --- handles -------------------------------------------------------------

  private openDevice(native: WinBindings, path: string): number {
    // SAFETY: access 0 asks for no data access, which is what lets an
    // unprivileged process query a volume or a physical drive.
    const handle = toNumber(
      native.CreateFileW(
        path,
        GENERIC_NONE,
        FILE_SHARE_READ_WRITE,
        null,
        OPEN_EXISTING,
        0,
        0,
      ),
    );
    if (Number.isNaN(handle) || handle === INVALID_HANDLE) {
      return abort(failureFromWin32(this.lastError(native)));
    }
    return handle;
  }

  /** Runs `DeviceIoControl` into a fresh buffer; returns the bytes written, or the Win32 error. */
  private ioctl(
    native: WinBindings,
    handle: number,
    code: number,
    input: Buffer | null,
    output: Buffer,
  ): { bytes: number } | { error: number } {
    const returned = [0];
    // SAFETY: `output` is `output.length` bytes and is passed with exactly that
    // size; `input` (when present) is read-only for the call's duration.
    const ok = native.DeviceIoControl(
      handle,
      code,
      input,
      input === null ? 0 : input.length,
      output,
      output.length,
      returned,
      null,
    );
    if (ok === 0 || ok === false) return { error: this.lastError(native) };
    const bytes = toNumber(returned[0]);
    // The driver's own count is clamped to the buffer.
    return { bytes: Math.max(0, Math.min(bytes, output.length)) };
  }

  private withHandle<T>(native: WinBindings, path: string, use: (handle: number) => T): T {
    const handle = this.openDevice(native, path);
    try {
      return use(handle);
    } finally {
      native.CloseHandle(handle);
    }
  }

  // --- boot disk -----------------------------------------------------------

  private systemDrive(native: WinBindings): string {
    const buffer = Buffer.alloc(520);
    const written = toNumber(native.GetSystemWindowsDirectoryW(buffer, 260));
    // `C:\Windows`: the drive is the first two characters.
    if (!(written >= 2) || written >= 260) return abort({ ok: false, reason: "missing" });
    const directory = buffer.toString("utf16le", 0, written * 2);
    const drive = /^[A-Za-z]:/.exec(directory)?.[0];
    return drive === undefined ? abort({ ok: false, reason: "missing" }) : drive;
  }

  private lowestDiskNumber(native: WinBindings): number {
    const drive = this.systemDrive(native);
    return this.withHandle(native, `\\\\.\\${drive}`, (volume) => {
      for (
        let capacity = INITIAL_EXTENT_CAPACITY;
        capacity <= MAX_EXTENT_CAPACITY;
        capacity *= 4
      ) {
        const output = Buffer.alloc(EXTENTS_FIRST_OFFSET + capacity * EXTENT_BYTES);
        const result = this.ioctl(
          native,
          volume,
          IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
          null,
          output,
        );
        if ("error" in result) {
          if (result.error === ERROR_MORE_DATA) continue;
          return abort(failureFromWin32(result.error));
        }
        const lowest = lowestDiskNumber(output.subarray(0, result.bytes));
        return lowest === undefined ? abort({ ok: false, reason: "missing" }) : lowest;
      }
      return abort({ ok: false, reason: "io-error", osCode: ERROR_MORE_DATA });
    });
  }

  private readBootDiskSerial(native: WinBindings): readonly ReadOutcome[] {
    const diskNumber = this.lowestDiskNumber(native);
    return this.withHandle(native, `\\\\.\\PhysicalDrive${diskNumber}`, (disk) => {
      const query = Buffer.alloc(STORAGE_PROPERTY_QUERY_BYTES);
      // PropertyId = StorageDeviceProperty (0), QueryType = PropertyStandardQuery (0).
      for (
        let capacity = INITIAL_DESCRIPTOR_BYTES;
        capacity <= MAX_DESCRIPTOR_BYTES;
        capacity *= 4
      ) {
        const output = Buffer.alloc(capacity);
        try {
          const result = this.ioctl(native, disk, IOCTL_STORAGE_QUERY_PROPERTY, query, output);
          if ("error" in result) {
            if (result.error === ERROR_MORE_DATA) continue;
            return [failureFromWin32(result.error)];
          }
          if (result.bytes < DESCRIPTOR_SIZE_OFFSET + 4) return failure("missing");
          const declaredSize = output.readUInt32LE(DESCRIPTOR_SIZE_OFFSET);
          if (declaredSize > capacity && capacity < MAX_DESCRIPTOR_BYTES) continue;
          return this.serialFromDescriptor(output, result.bytes);
        } finally {
          output.fill(0);
        }
      }
      return failure("io-error", { osCode: ERROR_MORE_DATA });
    });
  }

  private serialFromDescriptor(descriptor: Buffer, validBytes: number): readonly ReadOutcome[] {
    const serial = descriptorSerial(descriptor.subarray(0, validBytes));
    return serial === undefined ? failure("missing") : success({ kind: "bytes", bytes: serial });
  }

  // --- adapters ------------------------------------------------------------

  private readPermanentMac(native: WinBindings): readonly ReadOutcome[] {
    let size = [0];
    // SAFETY: a null buffer with size 0 asks for the required size only.
    let status = toNumber(
      native.GetAdaptersAddresses(AF_UNSPEC, GAA_FLAGS, null, null, size),
    );
    for (let attempt = 0; attempt < ADAPTER_ADDRESSES_ATTEMPTS; attempt++) {
      if (status !== ERROR_BUFFER_OVERFLOW) break;
      const required = toNumber(size[0]);
      if (!(required > 0) || required > MAX_ADAPTER_TABLE_BYTES) return failure("missing");
      // SAFETY: koffi.alloc returns stable native memory of exactly `required`
      // bytes, which is passed with that size. The adapter list can grow
      // between calls, which is why this retries on ERROR_BUFFER_OVERFLOW.
      const memory = this.koffi.alloc("uint8_t", required);
      size = [required];
      status = toNumber(
        native.GetAdaptersAddresses(AF_UNSPEC, GAA_FLAGS, null, memory, size),
      );
      if (status === ERROR_SUCCESS) return this.collectAdapters(native, memory);
    }
    if (status === ERROR_NO_DATA) return failure("missing");
    return status === ERROR_ACCESS_DENIED
      ? failure("permission-denied")
      : failure("io-error", { osCode: status });
  }

  private collectAdapters(native: WinBindings, memory: unknown): readonly ReadOutcome[] {
    try {
      return this.decodeAdapters(native, memory);
    } finally {
      // koffi frees `alloc`ed memory when its object is collected, and `Next` pointers
      // are plain addresses that do not keep it alive: anchor it until the walk is over.
      keepAlive(memory);
    }
  }

  private decodeAdapters(native: WinBindings, memory: unknown): readonly ReadOutcome[] {
    const adapters: AdapterInfo[] = [];
    let cursor: unknown = memory;
    for (let i = 0; i < MAX_ADAPTERS && !isNull(cursor); i++) {
      // SAFETY: `cursor` is either the start of the buffer GetAdaptersAddresses
      // filled or a `Next` pointer inside it, and the head struct is the
      // documented fixed prefix of IP_ADAPTER_ADDRESSES.
      const adapter = this.koffi.decode(cursor, native.adapterHead) as {
        Next: unknown;
        AdapterName: unknown;
        PhysicalAddress: ArrayLike<number>;
        PhysicalAddressLength: number;
        IfType: number;
      };
      cursor = adapter.Next;
      const length = toNumber(adapter.PhysicalAddressLength);
      if (typeof adapter.AdapterName !== "string" || !(length >= 0) || length > MAX_ADAPTER_ADDRESS_LENGTH) {
        continue;
      }
      adapters.push({
        name: adapter.AdapterName,
        ifType: toNumber(adapter.IfType),
        address: Uint8Array.from(Array.from(adapter.PhysicalAddress).slice(0, length)),
      });
    }
    const addresses = eligibleAdapterAddresses(adapters);
    return addresses.length === 0
      ? failure("missing")
      : addresses.map<ReadOutcome>((bytes) => ({ ok: true, raw: { kind: "bytes", bytes } }));
  }

  // --- registry ------------------------------------------------------------

  private readMachineGuid(native: WinBindings): readonly ReadOutcome[] {
    const opened = [0];
    const openStatus = toNumber(
      native.RegOpenKeyExW(
        HKEY_LOCAL_MACHINE,
        MACHINE_GUID_KEY,
        0,
        KEY_READ_WOW64_64,
        opened,
      ),
    );
    if (openStatus !== ERROR_SUCCESS) return [failureFromWin32(openStatus)];
    const key = toNumber(opened[0]);
    try {
      const size = [0];
      const type = [0];
      // SAFETY: a null data pointer asks for the value's size only.
      const sizeStatus = toNumber(
        native.RegQueryValueExW(key, MACHINE_GUID_VALUE, null, type, null, size),
      );
      if (sizeStatus !== ERROR_SUCCESS) return [failureFromWin32(sizeStatus)];
      const bytes = toNumber(size[0]);
      if (!(bytes > 0) || bytes > MAX_REGISTRY_VALUE_BYTES) return failure("missing");
      const data = Buffer.alloc(bytes);
      try {
        const dataSize = [bytes];
        // SAFETY: `data` is `bytes` bytes and the size passed in is the same.
        const readStatus = toNumber(
          native.RegQueryValueExW(key, MACHINE_GUID_VALUE, null, type, data, dataSize),
        );
        if (readStatus !== ERROR_SUCCESS) return [failureFromWin32(readStatus)];
        if (toNumber(type[0]) !== REG_SZ) return failure("missing");
        const written = Math.max(0, Math.min(toNumber(dataSize[0]), bytes));
        // REG_SZ is UTF-16LE and includes exactly one NUL terminator. Only that
        // one is dropped: any other NUL stays in the text, which then has no
        // usable value, instead of being cut short silently.
        let text = data.toString("utf16le", 0, written - (written % 2));
        if (text.endsWith("\0")) text = text.slice(0, -1);
        return success({ kind: "text", text });
      } finally {
        data.fill(0);
      }
    } finally {
      native.RegCloseKey(key);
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
