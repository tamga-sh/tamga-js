/**
 * `detector.json`: the detector over mocked readers, per platform. A mock
 * reader returns the finished result the vector gives for a source, a source
 * the platform does not implement is `not-on-this-platform` without a read, and
 * a reader key the vector does not list must never be read.
 */

import { describe, expect, it } from "vitest";

import { detectWith } from "../src/hardware/detector.js";
import { FingerprintUsageError, InvalidNamespaceError, NoUsableSourceError } from "../src/hardware/errors.js";
import { platformSupports } from "../src/hardware/order.js";
import { failure } from "../src/hardware/reading.js";
import type { ReadOutcome, ReaderPlatform, SourceReader } from "../src/hardware/reading.js";
import type { DetectFingerprintOptions, HardwareSource } from "../src/hardware/types.js";
import { loadVector } from "./helpers/hardwareVectors.js";
import type { VectorResult } from "./helpers/hardwareVectors.js";

interface DetectorCase {
  name: string;
  platform: "windows" | "macos" | "linux" | "ios" | "android" | "other";
  namespace: string;
  sources: string[] | null;
  allow_os_install_ids: boolean;
  readers: Record<string, VectorResult>;
  expect:
    | { fingerprint: string; source: string; strength: string }
    | { error: "no-usable-source"; reasons: { source: string; reason: string }[]; reason?: string }
    | { error: "invalid-namespace"; reads: 0 }
    | { error: "invalid-options"; reads: 0 };
}

const PLATFORMS: Partial<Record<DetectorCase["platform"], ReaderPlatform>> = {
  windows: "win32",
  macos: "darwin",
  linux: "linux",
  other: "other",
};

const { cases } = loadVector<{ cases: DetectorCase[] }>("detector.json");
const applicable = cases.filter((c) => PLATFORMS[c.platform] !== undefined);
const skipped = cases.filter((c) => PLATFORMS[c.platform] === undefined);

class MockReader implements SourceReader {
  readonly reads: string[] = [];
  readonly platform: ReaderPlatform;

  constructor(
    platform: ReaderPlatform,
    private readonly readers: Record<string, VectorResult>,
  ) {
    this.platform = platform;
  }

  private result(key: string): ReadOutcome {
    this.reads.push(key);
    const result = this.readers[key];
    if (result === undefined) throw new Error(`the vector does not list reader ${key}: it must not be read`);
    return "value" in result
      ? { ok: true, raw: { kind: "text", text: result.value } }
      : { ok: false, reason: result.reason as never };
  }

  read(source: HardwareSource): readonly ReadOutcome[] {
    if (!platformSupports(this.platform, source)) return failure("not-on-this-platform");
    if (this.platform === "win32" && source === "smbios-serial") {
      // The Windows chain: the system serial, then the board serial only if the system one is unusable.
      const system = this.result("smbios-system-serial");
      return system.ok ? [system] : [system, this.result("smbios-board-serial")];
    }
    return [this.result(source)];
  }
}

describe("detector.json", () => {
  it("covers the platforms this SDK can run on", () => {
    expect(applicable.length).toBeGreaterThan(50);
  });

  // iOS and Android are platforms this Node SDK cannot run on (their only source is an
  // OS-install id read through the platform's own API), so there is no reader to build.
  it.each(skipped.map((c) => [`${c.platform}: ${c.name}`] as const))("skipped, not applicable to Node: %s", () => {
    expect(["ios", "android"]).toContain(skipped[0]?.platform);
  });

  it.each(applicable.map((c) => [c.name, c] as const))("%s", (_name, c) => {
    const reader = new MockReader(PLATFORMS[c.platform] as ReaderPlatform, c.readers);
    const options: DetectFingerprintOptions = {
      allowOsInstallIds: c.allow_os_install_ids,
      ...(c.sources !== null ? { sources: c.sources as HardwareSource[] } : {}),
    };
    const expected = c.expect;
    if ("fingerprint" in expected) {
      const result = detectWith(reader, c.namespace, options);
      expect({ fingerprint: result.value, source: result.source, strength: result.strength }).toEqual(expected);
      return;
    }
    let caught: unknown;
    try {
      detectWith(reader, c.namespace, options);
    } catch (error) {
      caught = error;
    }
    switch (expected.error) {
      case "no-usable-source": {
        expect(caught).toBeInstanceOf(NoUsableSourceError);
        const error = caught as NoUsableSourceError;
        expect(error.attempts.map((a) => ({ source: a.source, reason: a.reason }))).toEqual(expected.reasons);
        if (expected.reasons.length === 0) expect(error.reason).toBe(expected.reason);
        break;
      }
      case "invalid-namespace":
        expect(caught).toBeInstanceOf(InvalidNamespaceError);
        expect(reader.reads).toHaveLength(expected.reads);
        break;
      case "invalid-options":
        expect(caught).toBeInstanceOf(FingerprintUsageError);
        expect(reader.reads).toHaveLength(expected.reads);
        break;
    }
  });
});
