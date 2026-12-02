/**
 * `activateMachine` and the reserved `metadata.fingerprint` key.
 */

import vm from "node:vm";

import { afterEach, describe, expect, it, vi } from "vitest";

import { TamgaClient } from "../src/client.js";
import { FingerprintUsageError, InvalidNamespaceError } from "../src/index.js";
import { HardwareFingerprint } from "../src/hardware/types.js";
import { jsonApi, mockSequence, nthCall, sentJsonBody } from "./helpers/mockFetch.js";

afterEach(() => {
  vi.unstubAllGlobals();
});

const UUID = "123e4567-e89b-42d3-a456-426614174000";

function client(accountId = "acct_1"): TamgaClient {
  return new TamgaClient({ accountId, baseUrl: "https://api.tamga.sh" });
}

const license = { id: "lic-1", type: "licenses", attributes: { key: "LIC-KEY" } };
const machine = { id: "m-1", type: "machines", attributes: { fingerprint: "fp" } };

function happyPath() {
  return mockSequence(
    jsonApi({ data: machine }, 201),
    jsonApi({ data: license, meta: { ts: "2026-12-02T00:00:00Z", valid: true, detail: "ok", code: "VALID" } }),
  );
}

function createdMetadata(fetchMock: ReturnType<typeof happyPath>): unknown {
  const body = sentJsonBody(nthCall(fetchMock, 0)[1]) as {
    data: { attributes: { metadata: unknown; fingerprint: string } };
  };
  return body.data.attributes;
}

describe("activateMachine with a string fingerprint", () => {
  it("sends the string and marks the scheme custom", async () => {
    const fetchMock = happyPath();
    await client().activateMachine("lic-1", "my-own-fingerprint");
    expect(createdMetadata(fetchMock)).toMatchObject({
      fingerprint: "my-own-fingerprint",
      metadata: { fingerprint: { scheme: "custom" } },
    });
  });

  it("passes every other metadata key through unchanged", async () => {
    const fetchMock = happyPath();
    await client().activateMachine("lic-1", "fp", { metadata: { site: "berlin", nested: { a: 1 } } });
    expect((createdMetadata(fetchMock) as { metadata: unknown }).metadata).toEqual({
      site: "berlin",
      nested: { a: 1 },
      fingerprint: { scheme: "custom" },
    });
  });

  it("does not mutate the caller's options or metadata", async () => {
    happyPath();
    const metadata = { site: "berlin" };
    const opts = { metadata };
    await client().activateMachine("lic-1", "fp", opts);
    expect(metadata).toEqual({ site: "berlin" });
    expect(opts.metadata).toBe(metadata);
  });
});

describe("activateMachine with a detected fingerprint", () => {
  const detected = new HardwareFingerprint("b".repeat(64), "boot-disk-serial", "hardware");

  it("sends the hash as the fingerprint and the scheme, source and strength as metadata", async () => {
    const fetchMock = happyPath();
    await client().activateMachine("lic-1", detected, { metadata: { site: "berlin" } });
    expect(createdMetadata(fetchMock)).toMatchObject({
      fingerprint: "b".repeat(64),
      metadata: {
        site: "berlin",
        fingerprint: { scheme: "tamga-hw-v1", source: "boot-disk-serial", strength: "hardware" },
      },
    });
  });

  it("works through the options-object form of the fourth argument too", async () => {
    happyPath();
    const result = await client().activateMachine("lic-1", detected, {}, { reuseExistingMachine: true });
    expect(result.meta.code).toBe("VALID");
  });
});

describe("the reserved metadata.fingerprint key", () => {
  it.each([
    ["a string fingerprint", "fp"],
    ["a detected fingerprint", new HardwareFingerprint("c".repeat(64), "permanent-mac", "hardware-weak")],
  ])("is refused for %s before any request is made", async (_name, input) => {
    const fetchMock = mockSequence();
    await expect(
      client().activateMachine("lic-1", input, { metadata: { fingerprint: { scheme: "mine" } } }),
    ).rejects.toBeInstanceOf(FingerprintUsageError);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("is refused even when the caller's value is undefined", async () => {
    const fetchMock = mockSequence();
    await expect(
      client().activateMachine("lic-1", "fp", { metadata: { fingerprint: undefined } }),
    ).rejects.toMatchObject({ kind: "reserved-metadata-key" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    ["a string", "fingerprint"],
    ["an empty string", ""],
    ["a number", 42],
    ["an array", ["fingerprint"]],
    ["an empty array", []],
    ["a Map", new Map([["fingerprint", 1]])],
  ])("refuses %s as metadata before any request, instead of reshaping it", async (_name, metadata) => {
    const fetchMock = mockSequence();
    await expect(
      client().activateMachine("lic-1", "fp", { metadata: metadata as never }),
    ).rejects.toMatchObject({ kind: "invalid-metadata" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("treats null metadata as none, like createMachine does", async () => {
    const fetchMock = happyPath();
    await client().activateMachine("lic-1", "fp", { metadata: null as never });
    expect((createdMetadata(fetchMock) as { metadata: unknown }).metadata).toEqual({
      fingerprint: { scheme: "custom" },
    });
  });

  it("accepts a plain object from another realm, which is a plain object all the same", async () => {
    const fetchMock = happyPath();
    const foreign = vm.runInNewContext("({ a: 1, nested: { b: 2 } })") as Record<string, unknown>;
    expect(Object.getPrototypeOf(foreign)).not.toBe(Object.prototype);
    await client().activateMachine("lic-1", "fp", { metadata: foreign });
    expect((createdMetadata(fetchMock) as { metadata: unknown }).metadata).toEqual({
      a: 1,
      nested: { b: 2 },
      fingerprint: { scheme: "custom" },
    });
  });

  it.each([
    ["an array from another realm", "[1]"],
    ["a Map from another realm", "new Map()"],
    ["a class instance from another realm", "new (class Foo {})()"],
  ])("still refuses %s", async (_name, source) => {
    const fetchMock = mockSequence();
    await expect(
      client().activateMachine("lic-1", "fp", { metadata: vm.runInNewContext(source) as never }),
    ).rejects.toMatchObject({ kind: "invalid-metadata" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("accepts Object.create(Object.create(null)), which a realm-independent check cannot tell from a foreign plain object", async () => {
    const fetchMock = happyPath();
    await client().activateMachine("lic-1", "fp", {
      metadata: Object.assign(Object.create(Object.create(null)), { a: 1 }),
    });
    expect((createdMetadata(fetchMock) as { metadata: unknown }).metadata).toEqual({
      a: 1,
      fingerprint: { scheme: "custom" },
    });
  });

  it("accepts an object with no prototype", async () => {
    const fetchMock = happyPath();
    await client().activateMachine("lic-1", "fp", { metadata: Object.assign(Object.create(null), { a: 1 }) });
    expect((createdMetadata(fetchMock) as { metadata: unknown }).metadata).toEqual({
      a: 1,
      fingerprint: { scheme: "custom" },
    });
  });

  it("is not triggered by a key that merely contains the word", async () => {
    const fetchMock = happyPath();
    await client().activateMachine("lic-1", "fp", { metadata: { fingerprints: 1, "x-fingerprint": 2 } });
    expect(fetchMock).toHaveBeenCalled();
  });
});

describe("TamgaClient.detectFingerprint", () => {
  it("refuses a slug account id, because a slug and the UUID would split one machine into two seats", async () => {
    await expect(client("acme").detectFingerprint()).rejects.toBeInstanceOf(InvalidNamespaceError);
  });

  it("lets the caller pass the UUID explicitly when the client was configured with a slug", async () => {
    // Whatever this machine yields, it is never the namespace error.
    const outcome = await client("acme")
      .detectFingerprint({ accountId: UUID })
      .then(
        () => "detected",
        (error: unknown) => error,
      );
    expect(outcome).not.toBeInstanceOf(InvalidNamespaceError);
  });
});
