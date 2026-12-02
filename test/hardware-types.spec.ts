import { inspect } from "node:util";

import { describe, expect, it } from "vitest";

import { InvalidNamespaceError, NoUsableSourceError, FingerprintUsageError } from "../src/hardware/errors.js";
import { HardwareFingerprint, isHardwareFingerprint, SOURCE_STRENGTH } from "../src/hardware/types.js";
import { TamgaError } from "../src/errors.js";

const VALUE = "a".repeat(64);

describe("HardwareFingerprint", () => {
  it("carries the value, source and strength", () => {
    const fingerprint = new HardwareFingerprint(VALUE, "boot-disk-serial", "hardware");
    expect(fingerprint).toMatchObject({ value: VALUE, source: "boot-disk-serial", strength: "hardware" });
  });

  it("produces the activation metadata", () => {
    expect(new HardwareFingerprint(VALUE, "permanent-mac", "hardware-weak").metadata()).toEqual({
      fingerprint: { scheme: "tamga-hw-v1", source: "permanent-mac", strength: "hardware-weak" },
    });
  });

  it("is immutable", () => {
    const fingerprint = new HardwareFingerprint(VALUE, "permanent-mac", "hardware-weak");
    expect(() => {
      (fingerprint as { value: string }).value = "x";
    }).toThrow(TypeError);
  });

  it("formats as source and strength only, in string and inspect form", () => {
    const fingerprint = new HardwareFingerprint(VALUE, "smbios-system-uuid", "hardware");
    expect(String(fingerprint)).toBe("HardwareFingerprint(source=smbios-system-uuid, strength=hardware)");
    expect(inspect(fingerprint)).toBe(String(fingerprint));
    expect(`${fingerprint}`).not.toContain(VALUE);
  });

  it("serialises its value, source and strength to JSON", () => {
    expect(JSON.parse(JSON.stringify(new HardwareFingerprint(VALUE, "permanent-mac", "hardware-weak")))).toEqual({
      value: VALUE,
      source: "permanent-mac",
      strength: "hardware-weak",
    });
  });

  it("is recognised by brand, and a look-alike is not", () => {
    expect(isHardwareFingerprint(new HardwareFingerprint(VALUE, "permanent-mac", "hardware-weak"))).toBe(true);
    expect(isHardwareFingerprint({ value: VALUE, source: "permanent-mac", strength: "hardware-weak" })).toBe(false);
    expect(isHardwareFingerprint(VALUE)).toBe(false);
    expect(isHardwareFingerprint(null)).toBe(false);
  });
});

describe("source strengths", () => {
  it("match the contract", () => {
    expect(SOURCE_STRENGTH).toEqual({
      "smbios-system-uuid": "hardware",
      "smbios-serial": "hardware",
      "platform-uuid": "hardware",
      "boot-disk-serial": "hardware",
      "permanent-mac": "hardware-weak",
      "os-machine-id": "os-install",
    });
  });
});

describe("errors", () => {
  it("are TamgaErrors with stable kinds and codes", () => {
    const invalid = new InvalidNamespaceError();
    const none = new NoUsableSourceError([]);
    expect(invalid).toBeInstanceOf(TamgaError);
    expect(none).toBeInstanceOf(TamgaError);
    expect([invalid.kind, invalid.code]).toEqual(["invalid-namespace", "INVALID_NAMESPACE"]);
    expect([none.kind, none.code]).toEqual(["no-usable-source", "NO_USABLE_SOURCE"]);
  });

  it("list every source tried with its reason, the OS code and the hint", () => {
    const error = new NoUsableSourceError([
      { source: "smbios-system-uuid", reason: "permission-denied" },
      { source: "boot-disk-serial", reason: "io-error", osCode: 5 },
      { source: "permanent-mac", reason: "not-on-this-platform", hint: "npm i koffi" },
    ]);
    expect(error.message).toBe(
      "no usable hardware fingerprint source (smbios-system-uuid: permission-denied; boot-disk-serial: io-error (os error 5); permanent-mac: not-on-this-platform [npm i koffi])",
    );
    expect(error.attempts).toHaveLength(3);
  });

  it("carry not-on-this-platform themselves when nothing was tried", () => {
    const error = new NoUsableSourceError([], "Node.js only");
    expect(error.attempts).toEqual([]);
    expect(error.reason).toBe("not-on-this-platform");
    expect(error.message).toBe("no usable hardware fingerprint source (not-on-this-platform: Node.js only)");
  });

  it("carry no reason of their own when sources were tried", () => {
    expect(new NoUsableSourceError([{ source: "permanent-mac", reason: "missing" }]).reason).toBeUndefined();
  });

  it("carry the usage kind and subject", () => {
    expect(FingerprintUsageError.reservedMetadataKey()).toMatchObject({
      kind: "reserved-metadata-key",
      subject: "fingerprint",
    });
    expect(FingerprintUsageError.osInstallIdNotAllowed("os-machine-id").message).toContain(
      "allowOsInstallIds: true",
    );
  });
});

describe("inspection hooks and ordering", () => {
  it("renders the redacted form for Deno's inspector too", () => {
    const fingerprint = new HardwareFingerprint(VALUE, "permanent-mac", "hardware-weak");
    const hook = (fingerprint as unknown as Record<symbol, () => string>)[Symbol.for("Deno.customInspect")];
    expect(hook?.call(fingerprint)).toBe(String(fingerprint));
  });
});
