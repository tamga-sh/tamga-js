/**
 * Pure parsers for the Windows structures the reader gets from `DeviceIoControl`
 * and `GetAdaptersAddresses`. They are kept apart from the native calls so they
 * run, and are tested against the shared vectors, on every OS.
 *
 * Every length is bounds-checked against the bytes actually returned.
 */

import { compareBytewise } from "../bytewise.js";
import { normaliseMacBytes, isExcludedMac } from "./normalise.js";

const DESCRIPTOR_HEADER_BYTES = 36;
const DESCRIPTOR_SERIAL_OFFSET = 24;
const EXTENTS_HEADER_BYTES = 8;
const EXTENT_BYTES = 24;

const IF_TYPE_ETHERNET_CSMACD = 6;
const IF_TYPE_IEEE80211 = 71;
const MAC_BYTES = 6;

function u32(buffer: Uint8Array, at: number): number {
  return (
    ((buffer[at] as number) |
      ((buffer[at + 1] as number) << 8) |
      ((buffer[at + 2] as number) << 16) |
      ((buffer[at + 3] as number) << 24)) >>>
    0
  );
}

/**
 * The serial bytes of a `STORAGE_DEVICE_DESCRIPTOR`: the NUL-terminated string
 * at the `u32` `SerialNumberOffset` (byte 24). An offset of 0, inside the
 * 36-byte header, or at or past the returned length is `undefined`, as is a
 * string with no NUL before the end. The descriptor's own `Size` field is not
 * consulted.
 */
export function descriptorSerial(buffer: Uint8Array): Uint8Array | undefined {
  if (buffer.length < DESCRIPTOR_HEADER_BYTES) return undefined;
  const offset = u32(buffer, DESCRIPTOR_SERIAL_OFFSET);
  if (offset < DESCRIPTOR_HEADER_BYTES || offset >= buffer.length) return undefined;
  const end = buffer.indexOf(0, offset);
  return end < 0 ? undefined : Uint8Array.from(buffer.subarray(offset, end));
}

/**
 * The lowest disk number (compared as unsigned 32-bit) among the counted
 * extents of a `VOLUME_DISK_EXTENTS`: a `u32` count, 4 bytes of padding, then
 * 24-byte extents whose first `u32` is the disk number. A count of 0, or one
 * that does not fit in the returned bytes, is `undefined`.
 */
export function lowestDiskNumber(buffer: Uint8Array): number | undefined {
  if (buffer.length < EXTENTS_HEADER_BYTES) return undefined;
  const count = u32(buffer, 0);
  // `count * 24` stays far below 2^53, so this cannot overflow in a double.
  if (count === 0 || EXTENTS_HEADER_BYTES + EXTENT_BYTES * count > buffer.length) return undefined;
  let lowest = Number.POSITIVE_INFINITY;
  for (let i = 0; i < count; i++) {
    lowest = Math.min(lowest, u32(buffer, EXTENTS_HEADER_BYTES + i * EXTENT_BYTES));
  }
  return lowest;
}

export interface AdapterInfo {
  readonly name: string;
  readonly ifType: number;
  readonly address: Uint8Array;
}

/**
 * The physical addresses of the adapters that qualify, in selection order. An
 * adapter qualifies with `IfType` Ethernet (6) or IEEE 802.11 (71), and a
 * six-byte address that is neither all-zero nor broadcast. Virtual Ethernet
 * adapters report type 6 and are not filtered out. Sorted bytewise by
 * `AdapterName` (a GUID string): `IfIndex` is not stable across reboots.
 */
export function eligibleAdapterAddresses(adapters: readonly AdapterInfo[]): Uint8Array[] {
  return adapters
    .filter((adapter) => adapter.ifType === IF_TYPE_ETHERNET_CSMACD || adapter.ifType === IF_TYPE_IEEE80211)
    .filter((adapter) => {
      const mac = normaliseMacBytes(adapter.address);
      return adapter.address.length === MAC_BYTES && mac !== undefined && !isExcludedMac(mac);
    })
    .sort((a, b) => compareBytewise(a.name, b.name))
    .map((adapter) => adapter.address);
}
