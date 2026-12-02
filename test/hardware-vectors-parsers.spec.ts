/**
 * The shared `tamga-hw-v1` vectors, run through the parsers, normalisers,
 * placeholder gate, hash, metadata and Windows buffer functions. These run on
 * every OS: none of them touches the file system.
 */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { canonicalFingerprintString } from "../src/fingerprint.js";
import { assertNamespace, detectWith, hardwareFingerprintValue } from "../src/hardware/detector.js";
import { FingerprintUsageError, InvalidNamespaceError } from "../src/hardware/errors.js";
import { finalizeSource, smbiosFromRaw } from "../src/hardware/finalize.js";
import { resolveFingerprintInput } from "../src/hardware/metadata.js";
import {
  normaliseMachineId,
  normaliseMacBytes,
  normaliseMacText,
  normaliseSerial,
  normaliseUuidBytes,
  normaliseUuidText,
} from "../src/hardware/parse/normalise.js";
import { isPlaceholder } from "../src/hardware/parse/placeholder.js";
import { gate, MISSING, walkSmbios } from "../src/hardware/parse/smbios.js";
import type { Verdict } from "../src/hardware/parse/smbios.js";
import {
  descriptorSerial,
  eligibleAdapterAddresses,
  lowestDiskNumber,
} from "../src/hardware/parse/windowsBuffers.js";
import type { SourceReader } from "../src/hardware/reading.js";
import { HardwareFingerprint, SOURCE_STRENGTH } from "../src/hardware/types.js";
import type { HardwareSource, HardwareStrength } from "../src/hardware/types.js";
import { fromHex, loadVector, VECTOR_DIR } from "./helpers/hardwareVectors.js";
import type { VectorResult } from "./helpers/hardwareVectors.js";

const asResult = (verdict: Verdict): VectorResult =>
  verdict.ok ? { value: verdict.value } : { reason: verdict.reason };

const optional = (normalised: string | undefined): VectorResult =>
  normalised === undefined ? { reason: "missing" } : { value: normalised };

describe("the copied vectors are the frozen ones", () => {
  it("matches every hash in MANIFEST.sha256", () => {
    const lines = readFileSync(join(VECTOR_DIR, "MANIFEST.sha256"), "utf8").trim().split("\n");
    expect(lines.length).toBeGreaterThan(100);
    for (const line of lines) {
      const [hash, path] = line.split(/ {2}/) as [string, string];
      const actual = createHash("sha256").update(readFileSync(join(VECTOR_DIR, path))).digest("hex");
      expect({ path, actual }).toEqual({ path, actual: hash });
    }
  });

  it("is the scheme the code implements", () => {
    expect(readFileSync(join(VECTOR_DIR, "FROZEN"), "utf8")).toContain("scheme: tamga-hw-v1");
  });
});

interface SmbiosExpect {
  system_uuid: VectorResult;
  system_serial: VectorResult;
  board_serial: VectorResult;
}

describe("smbios.json", () => {
  const { cases } = loadVector<{
    cases: { name: string; version: [number, number]; table_hex: string; expect: SmbiosExpect }[];
  }>("smbios.json");

  it.each(cases.map((c) => [c.name, c] as const))("%s", (_name, c) => {
    const fields = walkSmbios(c.version[0], c.version[1], fromHex(c.table_hex));
    expect({
      system_uuid: asResult(fields.systemUuid),
      system_serial: asResult(fields.systemSerial),
      board_serial: asResult(fields.boardSerial),
    }).toEqual(c.expect);
  });
});

describe("smbios-raw.json", () => {
  const { cases } = loadVector<{ cases: { name: string; raw_hex: string; expect: SmbiosExpect }[] }>(
    "smbios-raw.json",
  );

  it.each(cases.map((c) => [c.name, c] as const))("%s", (_name, c) => {
    const fields = smbiosFromRaw(fromHex(c.raw_hex));
    expect({
      system_uuid: asResult(fields.systemUuid),
      system_serial: asResult(fields.systemSerial),
      board_serial: asResult(fields.boardSerial),
    }).toEqual(c.expect);
  });
});

describe("linux-udev.json", () => {
  const { cases } = loadVector<{
    cases: { name: string; text?: string; text_hex?: string; expect: VectorResult }[];
  }>("linux-udev.json");

  it.each(cases.map((c) => [c.name, c] as const))("%s", (_name, c) => {
    // Invalid UTF-8 decodes to U+FFFD, which is non-ASCII and so is judged exactly as the bad byte was.
    const text = c.text ?? Buffer.from(c.text_hex as string, "hex").toString("utf8");
    const result = finalizeSource("boot-disk-serial", [{ ok: true, raw: { kind: "udev", text } }]);
    expect(result.ok ? { value: result.value } : { reason: result.reason }).toEqual(c.expect);
  });
});

describe("placeholders.json", () => {
  const vector = loadVector<{
    lists: { uuids: string[]; strings: string[] };
    cases: { name: string; kind: string; value: string; expect: "placeholder" | "ok" }[];
  }>("placeholders.json");

  it.each(vector.cases.map((c) => [c.name, c] as const))("%s", (_name, c) => {
    expect(isPlaceholder(c.value)).toBe(c.expect === "placeholder");
  });

  it("recognises every entry of the canonical lists", () => {
    for (const value of [...vector.lists.uuids, ...vector.lists.strings]) {
      expect({ value, placeholder: isPlaceholder(value) }).toEqual({ value, placeholder: true });
    }
  });
});

describe("normalise.json", () => {
  const { cases } = loadVector<{
    cases: {
      name: string;
      kind: string;
      input?: string;
      input_hex?: string;
      version?: [number, number];
      expect: VectorResult;
    }[];
  }>("normalise.json");

  const run = (c: (typeof cases)[number]): string | undefined => {
    const bytes = (): Uint8Array => fromHex((c.input_hex ?? c.input) as string);
    switch (c.kind) {
      case "uuid-bytes":
        return normaliseUuidBytes(bytes(), (c.version as [number, number])[0], (c.version as [number, number])[1]);
      case "serial-bytes":
        return normaliseSerial(bytes());
      case "machine-id-bytes":
        return normaliseMachineId(bytes());
      case "uuid-text":
        return normaliseUuidText(c.input as string);
      case "serial":
        return normaliseSerial(c.input as string);
      case "mac-text":
        return normaliseMacText(c.input as string);
      case "mac-bytes":
        return normaliseMacBytes(bytes());
      case "machine-id":
        return normaliseMachineId(c.input as string);
      default:
        throw new Error(`unknown normalise kind ${c.kind}`);
    }
  };

  it.each(cases.map((c) => [c.name, c] as const))("%s", (_name, c) => {
    expect(optional(run(c))).toEqual(c.expect);
  });
});

describe("hardware-fingerprint.json", () => {
  const vector = loadVector<{
    vectors: {
      name: string;
      namespace: string;
      source: HardwareSource;
      strength: HardwareStrength;
      value: string;
      canonical: string;
      fingerprint: string;
    }[];
    invalid_namespaces: { name: string; namespace: string; source: HardwareSource; value: string }[];
  }>("hardware-fingerprint.json");

  it.each(vector.vectors.map((v) => [v.name, v] as const))("%s", (_name, v) => {
    expect(hardwareFingerprintValue(v.namespace, v.source, v.value)).toBe(v.fingerprint);
    expect(SOURCE_STRENGTH[v.source]).toBe(v.strength);
    const canonical = canonicalFingerprintString([
      { label: "scheme", value: "tamga-hw-v1" },
      { label: "ns", value: v.namespace },
      { label: "source", value: v.source },
      { label: "value", value: v.value },
    ]);
    expect(canonical.replaceAll("\u001f", "<US>")).toBe(v.canonical);
  });

  it.each(vector.invalid_namespaces.map((v) => [v.name, v] as const))("invalid namespace: %s", (_name, v) => {
    expect(() => assertNamespace(v.namespace)).toThrow(InvalidNamespaceError);
    // Refused before anything is read.
    let reads = 0;
    const reader: SourceReader = {
      platform: "linux",
      read: () => {
        reads++;
        return [];
      },
    };
    expect(() => detectWith(reader, v.namespace, { sources: [v.source] })).toThrow(InvalidNamespaceError);
    expect(reads).toBe(0);
  });
});

describe("metadata.json", () => {
  const { cases } = loadVector<{
    cases: {
      name: string;
      input:
        | { kind: "detected"; source: HardwareSource; strength: HardwareStrength }
        | { kind: "custom"; value: string };
      caller_metadata: Record<string, unknown> | null;
      expect: { metadata: Record<string, unknown> } | { error: "reserved-key" };
    }[];
  }>("metadata.json");

  it.each(cases.map((c) => [c.name, c] as const))("%s", (_name, c) => {
    const input =
      c.input.kind === "detected"
        ? new HardwareFingerprint("0".repeat(64), c.input.source, c.input.strength)
        : c.input.value;
    const caller = c.caller_metadata ?? undefined;
    if ("error" in c.expect) {
      expect(() => resolveFingerprintInput(input, caller)).toThrow(FingerprintUsageError);
      expect(() => resolveFingerprintInput(input, caller)).toThrow(
        expect.objectContaining({ kind: "reserved-metadata-key", subject: "fingerprint" }),
      );
      return;
    }
    const resolved = resolveFingerprintInput(input, caller);
    expect(resolved.metadata).toEqual(c.expect.metadata);
    // The custom string is the fingerprint itself and never appears in metadata.
    if (c.input.kind === "custom") {
      expect(resolved.value).toBe(c.input.value);
      expect(JSON.stringify(resolved.metadata)).not.toContain(JSON.stringify(c.input.value));
    }
  });
});

describe("windows-buffers.json", () => {
  const vector = loadVector<{
    storage_descriptors: { name: string; buffer_hex: string; expect: VectorResult }[];
    disk_extents: { name: string; buffer_hex: string; expect: { disk_number: number } | { reason: string } }[];
    adapters: {
      name: string;
      adapters: { adapter_name: string; if_type: number; if_index: number; physical_address_hex: string }[];
      expect: VectorResult;
    }[];
  }>("windows-buffers.json");

  it.each(vector.storage_descriptors.map((c) => [c.name, c] as const))("descriptor: %s", (_name, c) => {
    const serial = descriptorSerial(fromHex(c.buffer_hex));
    const verdict = serial === undefined ? MISSING : gate(normaliseSerial(serial));
    expect(asResult(verdict)).toEqual(c.expect);
  });

  it.each(vector.disk_extents.map((c) => [c.name, c] as const))("extents: %s", (_name, c) => {
    const lowest = lowestDiskNumber(fromHex(c.buffer_hex));
    expect(lowest === undefined ? { reason: "missing" } : { disk_number: lowest }).toEqual(c.expect);
  });

  it.each(vector.adapters.map((c) => [c.name, c] as const))("adapters: %s", (_name, c) => {
    const [first] = eligibleAdapterAddresses(
      c.adapters.map((a) => ({
        name: a.adapter_name,
        ifType: a.if_type,
        address: fromHex(a.physical_address_hex),
      })),
    );
    expect(optional(first === undefined ? undefined : normaliseMacBytes(first))).toEqual(c.expect);
  });
});
