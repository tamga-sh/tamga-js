import { describe, expect, it } from "vitest";

import { FingerprintUsageError } from "../src/hardware/errors.js";
import { platformSupports, resolveOrder } from "../src/hardware/order.js";
import { HARDWARE_SOURCES } from "../src/hardware/types.js";

describe("default order", () => {
  it("is the contract's order on Windows, macOS and Linux", () => {
    expect(resolveOrder("win32", {})).toEqual([
      "smbios-system-uuid",
      "smbios-serial",
      "boot-disk-serial",
      "permanent-mac",
    ]);
    expect(resolveOrder("darwin", {})).toEqual(["platform-uuid", "smbios-serial"]);
    expect(resolveOrder("linux", {})).toEqual(["boot-disk-serial", "permanent-mac"]);
  });

  it("never lists the root-only SMBIOS sources on Linux, so root and user runs agree", () => {
    expect(resolveOrder("linux", { allowOsInstallIds: true })).not.toContain("smbios-system-uuid");
    expect(resolveOrder("linux", { allowOsInstallIds: true })).not.toContain("smbios-serial");
  });

  it.each(["linux", "win32", "darwin"] as const)(
    "appends os-machine-id last on %s only when opted in",
    (platform) => {
      expect(resolveOrder(platform, {})).not.toContain("os-machine-id");
      expect(resolveOrder(platform, { allowOsInstallIds: false })).not.toContain("os-machine-id");
      expect(resolveOrder(platform, { allowOsInstallIds: true }).at(-1)).toBe("os-machine-id");
    },
  );

  it("is empty on an unsupported platform, with or without the opt-in, so nothing is tried", () => {
    expect(resolveOrder("other", {})).toEqual([]);
    expect(resolveOrder("other", { allowOsInstallIds: true })).toEqual([]);
  });

  it("lists os-machine-id on macOS when opted in, where it is then reported as not on this platform", () => {
    expect(resolveOrder("darwin", { allowOsInstallIds: true })).toEqual([
      "platform-uuid",
      "smbios-serial",
      "os-machine-id",
    ]);
  });

  it("does not hand out a mutable default", () => {
    const first = resolveOrder("linux", {}) as string[];
    first.push("tampered");
    expect(resolveOrder("linux", {})).toEqual(["boot-disk-serial", "permanent-mac"]);
  });
});

describe("pinning", () => {
  it("replaces the default order and keeps the caller's order", () => {
    expect(resolveOrder("linux", { sources: ["permanent-mac", "smbios-system-uuid"] })).toEqual([
      "permanent-mac",
      "smbios-system-uuid",
    ]);
  });

  it("keeps a valid label that does not exist on the platform: it is tried, not refused", () => {
    expect(resolveOrder("linux", { sources: ["platform-uuid"] })).toEqual(["platform-uuid"]);
    expect(resolveOrder("other", { sources: ["boot-disk-serial"] })).toEqual(["boot-disk-serial"]);
  });

  it("allows os-machine-id once the caller opts in", () => {
    expect(
      resolveOrder("linux", { sources: ["os-machine-id"], allowOsInstallIds: true }),
    ).toEqual(["os-machine-id"]);
  });

  it("refuses os-machine-id without the opt-in", () => {
    expect(() => resolveOrder("linux", { sources: ["os-machine-id"] })).toThrow(FingerprintUsageError);
  });

  it("refuses an empty list", () => {
    expect(() => resolveOrder("linux", { sources: [] })).toThrow(
      expect.objectContaining({ kind: "no-sources" }),
    );
  });

  it("refuses an unknown label, naming it", () => {
    expect(() => resolveOrder("linux", { sources: ["cpu-id" as never] })).toThrow(
      expect.objectContaining({ kind: "unknown-source", subject: "cpu-id" }),
    );
  });

  it("refuses a repeated label", () => {
    expect(() =>
      resolveOrder("linux", { sources: ["permanent-mac", "permanent-mac"] }),
    ).toThrow(expect.objectContaining({ kind: "duplicate-source" }));
  });

  it("does not alias the caller's array", () => {
    const sources = ["permanent-mac"] as const;
    const resolved = resolveOrder("linux", { sources }) as string[];
    resolved.push("x");
    expect(sources).toEqual(["permanent-mac"]);
  });
});

describe("platform support", () => {
  it("has no OS-install id on macOS today, and no platform-uuid outside macOS", () => {
    expect(platformSupports("darwin", "os-machine-id")).toBe(false);
    expect(platformSupports("linux", "platform-uuid")).toBe(false);
    expect(platformSupports("win32", "platform-uuid")).toBe(false);
  });

  it("supports nothing on an unsupported platform", () => {
    for (const source of HARDWARE_SOURCES) expect(platformSupports("other", source)).toBe(false);
  });
});
