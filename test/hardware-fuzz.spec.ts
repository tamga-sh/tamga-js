/**
 * Property tests for the parsers that read firmware- and driver-supplied bytes
 * (contract 3.11.6): they never throw, whatever the bytes and whatever lengths
 * those bytes claim, and they stay within what they were given.
 *
 * A seeded generator, so a failure reproduces; the inputs are random bytes,
 * truncations and mutations of every shared SMBIOS vector, and structures whose
 * length fields are drawn from the extremes.
 */

import { describe, expect, it } from "vitest";

import { smbiosFromRaw } from "../src/hardware/finalize.js";
import { parseRawSmbios, walkSmbios } from "../src/hardware/parse/smbios.js";
import { descriptorSerial, eligibleAdapterAddresses, lowestDiskNumber } from "../src/hardware/parse/windowsBuffers.js";
import { udevValue } from "../src/hardware/parse/udev.js";
import { fromHex, loadVector } from "./helpers/hardwareVectors.js";

/** mulberry32: a small seeded generator. */
function rng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const SEED = 20261202;
const EXTREMES = [0, 1, 3, 4, 7, 8, 0x17, 0x18, 0x7f, 0x80, 0xfe, 0xff];

function randomBytes(random: () => number, length: number): Uint8Array {
  return Uint8Array.from({ length }, () => Math.floor(random() * 256));
}

function mutate(random: () => number, base: Uint8Array): Uint8Array {
  const copy = Uint8Array.from(base);
  const edits = 1 + Math.floor(random() * 4);
  for (let i = 0; i < edits && copy.length > 0; i++) {
    const at = Math.floor(random() * copy.length);
    copy[at] = random() < 0.5 ? (EXTREMES[Math.floor(random() * EXTREMES.length)] as number) : Math.floor(random() * 256);
  }
  const cut = random() < 0.5 ? copy.length : Math.floor(random() * (copy.length + 1));
  return random() < 0.2 ? Uint8Array.from([...copy.subarray(0, cut), ...randomBytes(random, Math.floor(random() * 16))]) : copy.subarray(0, cut);
}

const smbiosTables = loadVector<{ cases: { table_hex: string }[] }>("smbios.json").cases.map((c) => fromHex(c.table_hex));
const rawBuffers = loadVector<{ cases: { raw_hex: string }[] }>("smbios-raw.json").cases.map((c) => fromHex(c.raw_hex));

const isVerdict = (verdict: unknown): boolean =>
  typeof verdict === "object" && verdict !== null && typeof (verdict as { ok?: unknown }).ok === "boolean";

describe("SMBIOS walker properties", () => {
  it("never throws on random bytes, mutated vector tables or truncations, and always returns three verdicts", { timeout: 30_000 }, () => {
    const random = rng(SEED);
    let shapes = 0;
    for (let i = 0; i < 20000; i++) {
      const base = smbiosTables[i % smbiosTables.length] as Uint8Array;
      const table = i % 4 === 0 ? randomBytes(random, Math.floor(random() * 300)) : mutate(random, base);
      const fields = walkSmbios(Math.floor(random() * 5), Math.floor(random() * 12), table);
      if (isVerdict(fields.systemUuid) && isVerdict(fields.systemSerial) && isVerdict(fields.boardSerial)) shapes++;
    }
    expect(shapes).toBe(20000);
  });

  it("is deterministic and does not modify its input", () => {
    const random = rng(SEED + 1);
    let stable = 0;
    for (let i = 0; i < 2000; i++) {
      const table = mutate(random, smbiosTables[i % smbiosTables.length] as Uint8Array);
      const before = Uint8Array.from(table);
      const first = JSON.stringify(walkSmbios(3, 0, table));
      if (JSON.stringify(walkSmbios(3, 0, table)) === first && Buffer.compare(table, before) === 0) stable++;
    }
    expect(stable).toBe(2000);
  });

  it("does not read past the end of the table: bytes appended after a table cannot change what it yields once its walk has ended", () => {
    const random = rng(SEED + 2);
    let same = 0;
    for (let i = 0; i < 2000; i++) {
      const table = smbiosTables[i % smbiosTables.length] as Uint8Array;
      // A table that ends in a type-127 structure ends the walk there, so trailing bytes are never read.
      const terminated = Uint8Array.from([...table, 127, 4, 0, 0, 0, 0]);
      const withTrailer = Uint8Array.from([...terminated, ...randomBytes(random, 64)]);
      if (JSON.stringify(walkSmbios(3, 0, withTrailer)) === JSON.stringify(walkSmbios(3, 0, terminated))) same++;
    }
    expect(same).toBe(2000);
  });

  it("handles every structure length field, including the extremes, at every position", () => {
    for (const length of EXTREMES) {
      for (const type of [1, 2, 127, 0, 255]) {
        const table = Uint8Array.from([type, length, 0, 0, ...new Array<number>(length).fill(0x41), 0, 0]);
        expect(() => walkSmbios(2, 6, table)).not.toThrow();
      }
    }
  });
});

describe("RawSMBIOSData, descriptor, extents, adapters and udev properties", () => {
  it("parseRawSmbios and smbiosFromRaw never throw, and the table never exceeds the bytes given or the declared Length", { timeout: 30_000 }, () => {
    const random = rng(SEED + 3);
    let within = 0;
    let threw = 0;
    for (let i = 0; i < 10000; i++) {
      const raw = i % 4 === 0 ? randomBytes(random, Math.floor(random() * 64)) : mutate(random, rawBuffers[i % rawBuffers.length] as Uint8Array);
      const parsed = parseRawSmbios(raw);
      if (parsed !== undefined) {
        const declared = new DataView(raw.buffer, raw.byteOffset, raw.byteLength).getUint32(4, true);
        if (parsed.table.length <= Math.max(0, raw.length - 8) && parsed.table.length <= declared) within++;
      } else if (raw.length < 8) within++;
      try {
        smbiosFromRaw(raw);
      } catch {
        threw++;
      }
    }
    expect({ within, threw }).toEqual({ within: 10000, threw: 0 });
  });

  it("descriptorSerial, lowestDiskNumber and eligibleAdapterAddresses never throw on arbitrary bytes", { timeout: 30_000 }, () => {
    const random = rng(SEED + 4);
    let threw = 0;
    for (let i = 0; i < 20000; i++) {
      const buffer = randomBytes(random, Math.floor(random() * 80));
      if (random() < 0.5 && buffer.length >= 28) buffer.set([EXTREMES[Math.floor(random() * EXTREMES.length)] as number, 0, 0, 0], 24);
      if (random() < 0.5 && buffer.length >= 4) buffer.set([0xff, 0xff, 0xff, 0xff], 0);
      try {
        const serial = descriptorSerial(buffer);
        if (serial !== undefined && serial.length >= buffer.length) threw++;
        const lowest = lowestDiskNumber(buffer);
        if (lowest !== undefined && !Number.isInteger(lowest)) threw++;
        eligibleAdapterAddresses([
          { name: String(i), ifType: Math.floor(random() * 80), address: randomBytes(random, Math.floor(random() * 12)) },
        ]);
      } catch {
        threw++;
      }
    }
    expect(threw).toBe(0);
  });

  it("udevValue never throws on arbitrary text", () => {
    const random = rng(SEED + 5);
    for (let i = 0; i < 5000; i++) {
      const text = String.fromCharCode(...Array.from({ length: Math.floor(random() * 80) }, () => Math.floor(random() * 0x300)));
      expect(() => udevValue(text, "ID_SERIAL_SHORT")).not.toThrow();
    }
  });
});
