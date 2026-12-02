import { describe, expect, it } from "vitest";

import { WindowsReader } from "../src/hardware/windows.js";
import type { ReadOutcome } from "../src/hardware/reading.js";
import { fakeKoffi, writeOut } from "./helpers/fakeKoffi.js";
import type { Handler } from "./helpers/fakeKoffi.js";

const ERROR_ACCESS_DENIED = 5;
const ERROR_MORE_DATA = 234;
const INVALID_HANDLE = -1;

interface Win32State {
  lastError: number;
  opened: string[];
  closed: number[];
  firmware: Buffer | undefined;
  /** Volume extents: disk numbers, in the order the driver reports them. */
  extents: number[];
  /** Serial strings by disk number, `undefined` for a disk that reports none. */
  serials: Map<number, string | undefined>;
  /** Handles that fail to open, by device path, with the Win32 error. */
  openErrors: Map<string, number>;
  adapters: { name: string; type: number; mac: number[]; length?: number }[];
  guid: string | undefined;
  registryError: number | undefined;
}

function newState(): Win32State {
  return {
    lastError: 0,
    opened: [],
    closed: [],
    firmware: undefined,
    extents: [0],
    serials: new Map([[0, "SERIAL-0"]]),
    openErrors: new Map(),
    adapters: [],
    guid: undefined,
    registryError: undefined,
  };
}

function rawSmbios(major: number, minor: number, table: Buffer): Buffer {
  const header = Buffer.alloc(8);
  header.writeUInt8(major, 1);
  header.writeUInt8(minor, 2);
  header.writeUInt32LE(table.length, 4);
  return Buffer.concat([header, table]);
}

function buildKoffi(state: Win32State) {
  const handles = new Map<number, string>();
  let nextHandle = 100;
  const handlers: Record<string, Handler> = {
    GetLastError: () => state.lastError,
    GetSystemFirmwareTable: (_provider, _id, buffer, size) => {
      if (state.firmware === undefined) {
        state.lastError = 1;
        return 0;
      }
      if (buffer === null || (size as number) < state.firmware.length) return state.firmware.length;
      writeOut(buffer, state.firmware);
      return state.firmware.length;
    },
    GetSystemWindowsDirectoryW: (buffer) => {
      writeOut(buffer, Buffer.from("C:\\Windows", "utf16le"));
      return 10;
    },
    CreateFileW: (path) => {
      state.opened.push(path as string);
      const error = state.openErrors.get(path as string);
      if (error !== undefined) {
        state.lastError = error;
        return INVALID_HANDLE;
      }
      const handle = nextHandle++;
      handles.set(handle, path as string);
      return handle;
    },
    CloseHandle: (handle) => {
      state.closed.push(handle as number);
      return 1;
    },
    DeviceIoControl: (handle, code, _input, _inSize, output, outSize, returned) => {
      const path = handles.get(handle as number) ?? "";
      let bytes: Buffer;
      if (code === 0x560000) {
        const capacity = Math.floor(((outSize as number) - 8) / 24);
        if (capacity < state.extents.length) {
          state.lastError = ERROR_MORE_DATA;
          return 0;
        }
        bytes = Buffer.alloc(8 + state.extents.length * 24);
        bytes.writeUInt32LE(state.extents.length, 0);
        state.extents.forEach((disk, i) => bytes.writeUInt32LE(disk, 8 + i * 24));
      } else {
        const disk = Number(/PhysicalDrive(\d+)$/.exec(path)?.[1]);
        const serial = state.serials.get(disk);
        const text = serial === undefined ? undefined : Buffer.from(`${serial}\0`, "latin1");
        bytes = Buffer.alloc(36 + (text?.length ?? 0));
        bytes.writeUInt32LE(bytes.length, 4);
        if (text !== undefined) {
          bytes.writeUInt32LE(36, 24);
          text.copy(bytes, 36);
        }
        if (bytes.length > (outSize as number)) {
          state.lastError = ERROR_MORE_DATA;
          return 0;
        }
      }
      writeOut(output, bytes);
      (returned as number[])[0] = bytes.length;
      return 1;
    },
    GetAdaptersAddresses: (_family, _flags, _reserved, memory, size) => {
      const need = 1000;
      const sizeBox = size as number[];
      if (memory === null || (sizeBox[0] ?? 0) < need) {
        sizeBox[0] = need;
        return 111;
      }
      return state.adapters.length === 0 ? 232 : 0;
    },
    RegOpenKeyExW: (_key, _subKey, _options, _access, result) => {
      if (state.registryError !== undefined) return state.registryError;
      (result as number[])[0] = 7;
      return 0;
    },
    RegQueryValueExW: (_key, _name, _reserved, type, data, size) => {
      if (state.registryError !== undefined) return state.registryError;
      if (state.guid === undefined) return 2;
      const encoded = Buffer.from(`${state.guid}\0`, "utf16le");
      (type as number[])[0] = 1;
      const sizeBox = size as number[];
      if (data === null) {
        sizeBox[0] = encoded.length;
        return 0;
      }
      writeOut(data, encoded);
      sizeBox[0] = encoded.length;
      return 0;
    },
    RegCloseKey: () => 0,
  };
  return fakeKoffi(handlers, {
    alloc: (_type, length) => ({ list: true, length }),
    decode: (cursor) => {
      const index = (cursor as { list?: boolean; index?: number }).index ?? 0;
      const adapter = state.adapters[index];
      if (adapter === undefined) throw new Error("decode past the adapter list");
      const mac = Array.from({ length: 8 }, (_, i) => adapter.mac[i] ?? 0);
      return {
        Next: index + 1 < state.adapters.length ? { index: index + 1 } : null,
        AdapterName: adapter.name,
        PhysicalAddress: mac,
        PhysicalAddressLength: adapter.length ?? adapter.mac.length,
        IfType: adapter.type,
      };
    },
  });
}

function textOf(outcomes: readonly ReadOutcome[]): string[] {
  return outcomes.map((o) =>
    o.ok && o.raw.kind === "text"
      ? o.raw.text
      : o.ok && o.raw.kind === "bytes"
        ? Buffer.from(o.raw.bytes).toString("latin1")
        : "<not text>",
  );
}

describe("WindowsReader", () => {
  describe("SMBIOS", () => {
    it("returns the table without its RawSMBIOSData header, with the version", () => {
      const state = newState();
      const table = Buffer.from([1, 2, 3, 4, 5]);
      state.firmware = rawSmbios(3, 4, table);
      const [outcome] = new WindowsReader(buildKoffi(state)).read("smbios-system-uuid");
      expect(outcome).toEqual({
        ok: true,
        raw: { kind: "smbios", major: 3, minor: 4, table: Uint8Array.from(table) },
      });
    });

    it("clamps a declared length that exceeds the bytes actually returned", () => {
      const state = newState();
      const data = rawSmbios(2, 6, Buffer.from([9, 9, 9]));
      data.writeUInt32LE(0xffffffff, 4);
      state.firmware = data;
      const [outcome] = new WindowsReader(buildKoffi(state)).read("smbios-serial");
      expect(outcome?.ok && outcome.raw.kind === "smbios" ? outcome.raw.table.length : -1).toBe(3);
    });

    it("reads the firmware table once per reader for all three SMBIOS fields", () => {
      const state = newState();
      state.firmware = rawSmbios(3, 0, Buffer.from([1]));
      let calls = 0;
      const koffi = buildKoffi(state);
      const reader = new WindowsReader({
        ...koffi,
        load: (path) => {
          const lib = koffi.load(path);
          return {
            func: (proto) => {
              const fn = lib.func(proto);
              return /GetSystemFirmwareTable/.test(proto)
                ? (...args: unknown[]) => {
                    calls++;
                    return fn(...args);
                  }
                : fn;
            },
          };
        },
      });
      reader.read("smbios-system-uuid");
      const after = calls;
      reader.read("smbios-serial");
      expect(calls).toBe(after);
    });

    it("reports io-error with the Win32 code when the firmware call fails", () => {
      const state = newState();
      const [outcome] = new WindowsReader(buildKoffi(state)).read("smbios-system-uuid");
      expect(outcome).toEqual({ ok: false, reason: "io-error", osCode: 1 });
    });

    it("maps ERROR_ACCESS_DENIED to permission-denied", () => {
      const state = newState();
      const koffi = buildKoffi(state);
      state.lastError = ERROR_ACCESS_DENIED;
      const reader = new WindowsReader({
        ...koffi,
        load: (path) => {
          const lib = koffi.load(path);
          return {
            func: (proto) =>
              /GetSystemFirmwareTable/.test(proto)
                ? () => {
                    state.lastError = ERROR_ACCESS_DENIED;
                    return 0;
                  }
                : lib.func(proto),
          };
        },
      });
      expect(reader.read("smbios-system-uuid")).toEqual([{ ok: false, reason: "permission-denied" }]);
    });

    it("treats a table shorter than its header as missing", () => {
      const state = newState();
      state.firmware = Buffer.alloc(4);
      expect(new WindowsReader(buildKoffi(state)).read("smbios-system-uuid")).toEqual([
        { ok: false, reason: "missing" },
      ]);
    });
  });

  describe("boot-disk-serial", () => {
    it("resolves the system drive, the lowest disk extent, and reads that disk's serial", () => {
      const state = newState();
      state.extents = [3, 1, 2];
      state.serials = new Map([[1, "DISK-ONE"]]);
      const outcomes = new WindowsReader(buildKoffi(state)).read("boot-disk-serial");
      expect(textOf(outcomes)).toEqual(["DISK-ONE"]);
      expect(state.opened).toEqual(["\\\\.\\C:", "\\\\.\\PhysicalDrive1"]);
    });

    it("closes every handle it opened", () => {
      const state = newState();
      new WindowsReader(buildKoffi(state)).read("boot-disk-serial");
      expect(state.closed.length).toBe(state.opened.length);
    });

    it("closes the volume handle when the physical drive cannot be opened", () => {
      const state = newState();
      state.openErrors.set("\\\\.\\PhysicalDrive0", ERROR_ACCESS_DENIED);
      const outcomes = new WindowsReader(buildKoffi(state)).read("boot-disk-serial");
      expect(outcomes).toEqual([{ ok: false, reason: "permission-denied" }]);
      expect(state.closed.length).toBe(1);
    });

    it("grows its extent buffer when the volume spans many disks", () => {
      const state = newState();
      state.extents = Array.from({ length: 40 }, (_, i) => 40 - i);
      state.serials = new Map([[1, "LOWEST"]]);
      expect(textOf(new WindowsReader(buildKoffi(state)).read("boot-disk-serial"))).toEqual(["LOWEST"]);
    });

    it("reports missing for a disk that has no serial", () => {
      const state = newState();
      state.serials = new Map([[0, undefined]]);
      expect(new WindowsReader(buildKoffi(state)).read("boot-disk-serial")).toEqual([
        { ok: false, reason: "missing" },
      ]);
    });

    it("treats a serial offset inside the descriptor header as missing", () => {
      const state = newState();
      const koffi = buildKoffi(state);
      const reader = new WindowsReader({
        ...koffi,
        load: (path) => {
          const lib = koffi.load(path);
          const inner = lib.func;
          return {
            func: (proto) => {
              const fn = inner(proto);
              if (!/DeviceIoControl/.test(proto)) return fn;
              return (...args: unknown[]) => {
                const result = fn(...args);
                // Rewrite the serial offset of a storage-descriptor answer to point into the header.
                if (args[1] === 0x2d1400) (args[4] as Buffer).writeUInt32LE(30, 24);
                return result;
              };
            },
          };
        },
      });
      expect(reader.read("boot-disk-serial")).toEqual([{ ok: false, reason: "missing" }]);
    });

    it("does not believe an extent count larger than what the driver wrote", () => {
      const state = newState();
      const koffi = buildKoffi(state);
      const reader = new WindowsReader({
        ...koffi,
        load: (path) => {
          const lib = koffi.load(path);
          return {
            func: (proto) => {
              if (!/DeviceIoControl/.test(proto)) return lib.func(proto);
              return (_h, _c, _i, _n, output, _s, returned) => {
                const bytes = Buffer.alloc(8 + 24);
                bytes.writeUInt32LE(1000, 0);
                writeOut(output, bytes);
                (returned as number[])[0] = bytes.length;
                return 1;
              };
            },
          };
        },
      });
      expect(reader.read("boot-disk-serial")).toEqual([{ ok: false, reason: "missing" }]);
    });
  });

  describe("permanent-mac", () => {
    it("keeps Ethernet and Wi-Fi adapters, sorts them by adapter GUID, and returns their bytes", () => {
      const state = newState();
      state.adapters = [
        { name: "{B}", type: 6, mac: [2, 0, 0, 0, 0, 2] },
        { name: "{A}", type: 71, mac: [2, 0, 0, 0, 0, 1] },
        { name: "{0}", type: 24, mac: [2, 0, 0, 0, 0, 9] },
        { name: "{C}", type: 131, mac: [2, 0, 0, 0, 0, 8] },
      ];
      const outcomes = new WindowsReader(buildKoffi(state)).read("permanent-mac");
      expect(outcomes.map((o) => (o.ok && o.raw.kind === "bytes" ? Array.from(o.raw.bytes) : null))).toEqual([
        [2, 0, 0, 0, 0, 1],
        [2, 0, 0, 0, 0, 2],
      ]);
    });

    it("keeps only six-byte physical addresses that are neither all-zero nor broadcast", () => {
      const state = newState();
      state.adapters = [
        { name: "{A}", type: 6, mac: [], length: 0 },
        { name: "{B}", type: 6, mac: [1, 2, 3, 4, 5, 6, 7, 8], length: 8 },
        { name: "{C}", type: 6, mac: [0, 0, 0, 0, 0, 0] },
        { name: "{D}", type: 6, mac: [255, 255, 255, 255, 255, 255] },
        { name: "{E}", type: 6, mac: [1, 2, 3, 4, 5], length: 5 },
        { name: "{F}", type: 6, mac: [2, 0, 0, 0, 0, 3] },
      ];
      const outcomes = new WindowsReader(buildKoffi(state)).read("permanent-mac");
      expect(outcomes.map((o) => (o.ok && o.raw.kind === "bytes" ? Array.from(o.raw.bytes) : null))).toEqual([
        [2, 0, 0, 0, 0, 3],
      ]);
    });

    it("asks for adapters with flags 0x0E: it skips anycast, multicast and DNS servers, but not unicast", () => {
      const state = newState();
      state.adapters = [{ name: "{A}", type: 6, mac: [2, 0, 0, 0, 0, 1] }];
      const flags: unknown[] = [];
      const koffi = buildKoffi(state);
      new WindowsReader({
        ...koffi,
        load: (path) => {
          const lib = koffi.load(path);
          return {
            func: (proto) => {
              const fn = lib.func(proto);
              return /GetAdaptersAddresses/.test(proto)
                ? (...args: unknown[]) => {
                    flags.push(args[1]);
                    return fn(...args);
                  }
                : fn;
            },
          };
        },
      }).read("permanent-mac");
      expect(new Set(flags)).toEqual(new Set([0x0e]));
    });

    it("reports missing when no adapter qualifies", () => {
      const state = newState();
      state.adapters = [{ name: "{A}", type: 24, mac: [1, 2, 3, 4, 5, 6] }];
      expect(new WindowsReader(buildKoffi(state)).read("permanent-mac")).toEqual([
        { ok: false, reason: "missing" },
      ]);
    });

    it("reports missing when the system has no adapters at all", () => {
      const state = newState();
      expect(new WindowsReader(buildKoffi(state)).read("permanent-mac")).toEqual([
        { ok: false, reason: "missing" },
      ]);
    });
  });

  describe("os-machine-id", () => {
    it("reads MachineGuid as UTF-16 text without its terminator", () => {
      const state = newState();
      state.guid = "11111111-2222-3333-4444-555555555555";
      expect(textOf(new WindowsReader(buildKoffi(state)).read("os-machine-id"))).toEqual([
        "11111111-2222-3333-4444-555555555555",
      ]);
    });

    it("reports missing for ERROR_PATH_NOT_FOUND as well as ERROR_FILE_NOT_FOUND", () => {
      const state = newState();
      state.registryError = 3;
      expect(new WindowsReader(buildKoffi(state)).read("os-machine-id")).toEqual([
        { ok: false, reason: "missing", absent: true },
      ]);
    });

    it("reports missing, and absent from an ordered fallback, when the value does not exist", () => {
      const state = newState();
      expect(new WindowsReader(buildKoffi(state)).read("os-machine-id")).toEqual([
        { ok: false, reason: "missing", absent: true },
      ]);
    });

    it("maps registry ERROR_ACCESS_DENIED to permission-denied", () => {
      const state = newState();
      state.registryError = ERROR_ACCESS_DENIED;
      expect(new WindowsReader(buildKoffi(state)).read("os-machine-id")).toEqual([
        { ok: false, reason: "permission-denied" },
      ]);
    });

    it("reports other registry errors as io-error with the code", () => {
      const state = newState();
      state.registryError = 1018;
      expect(new WindowsReader(buildKoffi(state)).read("os-machine-id")).toEqual([
        { ok: false, reason: "io-error", osCode: 1018 },
      ]);
    });
  });

  it("reports platform-uuid as not on this platform", () => {
    expect(new WindowsReader(buildKoffi(newState())).read("platform-uuid")).toEqual([
      { ok: false, reason: "not-on-this-platform" },
    ]);
  });

  it("turns a native-load failure into an io-error rather than throwing", () => {
    const reader = new WindowsReader({
      ...buildKoffi(newState()),
      load: () => {
        throw Object.assign(new Error("boom"), { code: "ERR_DLOPEN_FAILED" });
      },
    });
    expect(reader.read("os-machine-id")).toEqual([
      { ok: false, reason: "io-error", osCode: "ERR_DLOPEN_FAILED" },
    ]);
  });

  it("never puts a raw value into an io-error", () => {
    const state = newState();
    state.guid = "11111111-2222-3333-4444-555555555555";
    state.registryError = 1018;
    expect(JSON.stringify(new WindowsReader(buildKoffi(state)).read("os-machine-id"))).not.toContain(
      "11111111",
    );
  });
});
