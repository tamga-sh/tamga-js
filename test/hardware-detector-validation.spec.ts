/**
 * What `detect` refuses, and in which order, before it reads anything.
 */

import { describe, expect, it } from "vitest";

import { detectFingerprint, detectFingerprintSync, FingerprintUsageError, InvalidNamespaceError, NoUsableSourceError } from "../src/index.js";
import { detectWith, detectWithReader } from "../src/hardware/detector.js";
import type { ReadOutcome, SourceReader } from "../src/hardware/reading.js";

const UUID = "123e4567-e89b-42d3-a456-426614174000";

function spyReader(platform: SourceReader["platform"] = "linux") {
  const reads: string[] = [];
  const reader: SourceReader = {
    platform,
    unavailableHint: "no hardware here",
    read(source): readonly ReadOutcome[] {
      reads.push(source);
      return [{ ok: false, reason: "missing" }];
    },
  };
  return { reader, reads };
}

describe("namespace", () => {
  it.each([
    ["a slug", "acme"],
    ["an empty string", ""],
    ["an uppercase UUID", UUID.toUpperCase()],
    ["a mixed-case UUID", `${UUID.slice(0, 8).toUpperCase()}${UUID.slice(8)}`],
    ["a UUID without hyphens", UUID.replaceAll("-", "")],
    ["a UUID with a trailing newline", `${UUID}\n`],
    ["a UUID with surrounding spaces", ` ${UUID} `],
  ])("refuses %s, in both the async and the sync variant", async (_name, namespace) => {
    await expect(detectFingerprint(namespace)).rejects.toBeInstanceOf(InvalidNamespaceError);
    expect(() => detectFingerprintSync(namespace)).toThrow(InvalidNamespaceError);
  });

  it("is checked before the pin, so a bad namespace wins over a bad pin", () => {
    expect(() => detectFingerprintSync("acme", { sources: [] })).toThrow(InvalidNamespaceError);
  });

  it("does not check the version or variant digits", async () => {
    // Must get past the namespace check; whatever happens after is a read outcome of this machine.
    const outcome = await detectFingerprint("00000000-0000-0000-0000-000000000000", {
      sources: ["platform-uuid"],
    }).then(
      () => "detected",
      (error: unknown) => error,
    );
    expect(outcome).not.toBeInstanceOf(InvalidNamespaceError);
  });
});

describe("options", () => {
  it("treats null options like no options, in both variants, instead of throwing a TypeError", async () => {
    const asyncOutcome = await detectFingerprint(UUID, null).then(
      () => "detected",
      (error: unknown) => error,
    );
    expect(asyncOutcome === "detected" || asyncOutcome instanceof NoUsableSourceError).toBe(true);
    let syncOutcome: unknown = "detected";
    try {
      detectFingerprintSync(UUID, null);
    } catch (error) {
      syncOutcome = error;
    }
    expect(syncOutcome === "detected" || syncOutcome instanceof NoUsableSourceError).toBe(true);
  });
});

describe("pin", () => {
  it.each([
    ["an empty pin", { sources: [] }, "no-sources"],
    ["a duplicate", { sources: ["permanent-mac", "permanent-mac"] }, "duplicate-source"],
    ["an unknown label", { sources: ["cpu-id"] }, "unknown-source"],
    ["os-machine-id without the opt-in", { sources: ["os-machine-id"] }, "os-install-id-not-allowed"],
    [
      "os-machine-id with the opt-in explicitly false",
      { sources: ["os-machine-id"], allowOsInstallIds: false },
      "os-install-id-not-allowed",
    ],
  ])("refuses %s before reading anything", async (_name, options, kind) => {
    await expect(detectFingerprint(UUID, options as never)).rejects.toMatchObject({ kind });
    expect(() => detectFingerprintSync(UUID, options as never)).toThrow(FingerprintUsageError);
  });
});

describe("nothing to try", () => {
  it("throws an empty attempts list that carries not-on-this-platform, and reads nothing", () => {
    const { reader, reads } = spyReader("other");
    let caught: unknown;
    try {
      detectWithReader(UUID, [], reader);
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(NoUsableSourceError);
    expect((caught as NoUsableSourceError).attempts).toEqual([]);
    expect((caught as NoUsableSourceError).reason).toBe("not-on-this-platform");
    expect((caught as NoUsableSourceError).hint).toBe("no hardware here");
    expect(reads).toEqual([]);
  });
});

describe("attempts", () => {
  it("carry the OS code and hint a reader reported, and nothing a reader did not", () => {
    const reader: SourceReader = {
      platform: "linux",
      read: (source): readonly ReadOutcome[] =>
        source === "boot-disk-serial"
          ? [{ ok: false, reason: "io-error", osCode: "EIO", hint: "a fixed hint" }]
          : [{ ok: false, reason: "missing" }],
    };
    let caught: unknown;
    try {
      detectWith(reader, UUID);
    } catch (error) {
      caught = error;
    }
    expect((caught as NoUsableSourceError).attempts).toEqual([
      { source: "boot-disk-serial", reason: "io-error", osCode: "EIO", hint: "a fixed hint" },
      { source: "permanent-mac", reason: "missing" },
    ]);
  });
});
