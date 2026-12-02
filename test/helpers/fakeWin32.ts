/**
 * A stateful fake of the Win32 calls the Windows reader makes (see `fakeKoffi.ts`
 * for what a fake can and cannot prove).
 */

import { fakeKoffi, writeOut } from "./fakeKoffi.js";
import type { Handler } from "./fakeKoffi.js";

export const ERROR_ACCESS_DENIED = 5;
export const ERROR_MORE_DATA = 234;
const INVALID_HANDLE = -1;

export interface Win32State {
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
  /** What `GetSystemDirectoryW` answers. */
  systemDirectory: string;
  registryError: number | undefined;
}

export function newState(): Win32State {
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
    systemDirectory: "C:\\Windows\\System32",
    registryError: undefined,
  };
}

export function rawSmbios(major: number, minor: number, table: Buffer): Buffer {
  const header = Buffer.alloc(8);
  header.writeUInt8(major, 1);
  header.writeUInt8(minor, 2);
  header.writeUInt32LE(table.length, 4);
  return Buffer.concat([header, table]);
}

export function buildKoffi(state: Win32State) {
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
    GetSystemDirectoryW: (buffer) => {
      const directory = state.systemDirectory;
      writeOut(buffer, Buffer.from(directory, "utf16le"));
      return directory.length;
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

