import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { inspect } from "node:util";

import { describe, expect, it } from "vitest";

import { SigningKeySet } from "../src/checkout/keySet.js";
import { CheckoutError } from "../src/errors.js";
import { detectFingerprintSync } from "../src/hardware/detector.js";
import { OfflineActivator } from "../src/offline/activator.js";
import { OfflineError } from "../src/offline/errors.js";
import { FileStateBackend } from "../src/offline/fileBackend.js";
import { base64UrlDecode } from "../src/offline/encoding.js";
import { MemoryStateBackend, PENDING_REQUEST_MAX_AGE_SECS, StateSealer, emptyState, type OfflineStateRecord } from "../src/offline/state.js";
import { buildLicenseFile, buildMachineFile } from "../src/testing/files.js";
import { TestSigningKey } from "../src/testing/key.js";
import { wrapOfflineBundle } from "../src/testing/offline.js";
import { testKeySet } from "../src/testing/keySet.js";
import { TEST_DEFAULTS } from "../src/testing/payloads.js";
import { FINGERPRINT, harness, LICENSE_KEY, OTHER_LICENSE_ID, SpyBackend, T0, type Harness } from "./support/offline-harness.js";

const DAY = 24 * 3600;
/** A second seat: re-activating the same machine would void its outstanding receipt (A40). */
const SECOND_MACHINE = "01926b3e-0000-7000-8000-0000000000bb";

async function caught(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error("expected a rejection");
}

async function offlineCode(promise: Promise<unknown>): Promise<string | undefined> {
  const error = await caught(promise);
  expect(error).toBeInstanceOf(OfflineError);
  return (error as OfflineError).code;
}

async function checkoutKind(promise: Promise<unknown>): Promise<string> {
  const error = await caught(promise);
  expect(error).toBeInstanceOf(CheckoutError);
  return (error as CheckoutError).kind;
}

/** Activates `h` (request, bundle, import) and returns the bundle text. */
async function activate(h: Harness, options: Parameters<Harness["bundle"]>[1] = {}): Promise<string> {
  const request = await h.activator.createRequest("activate");
  const bundle = await h.bundle(request, options);
  await h.activator.importBundle(bundle);
  return bundle;
}

/** Writes `state` into the harness backend, sealed as the activator would. */
async function seed(h: Harness, state: OfflineStateRecord): Promise<void> {
  const sealer = new StateSealer(LICENSE_KEY, TEST_DEFAULTS.accountId, TEST_DEFAULTS.productId, FINGERPRINT);
  await h.backend.inner.store(await sealer.seal(state));
}

function withoutInstalled(state: OfflineStateRecord): OfflineStateRecord {
  const { installed: _installed, ...rest } = state;
  return rest;
}

async function peek(h: Harness): Promise<OfflineStateRecord> {
  const sealer = new StateSealer(LICENSE_KEY, TEST_DEFAULTS.accountId, TEST_DEFAULTS.productId, FINGERPRINT);
  return sealer.open((await h.backend.inner.load()) as Uint8Array);
}

describe("configuration", () => {
  const base = (): Parameters<typeof harness>[0] => ({});
  const keys = testKeySet(TestSigningKey.generate());
  const config = (extra: Record<string, unknown>): OfflineActivator =>
    new OfflineActivator({
      accountId: TEST_DEFAULTS.accountId,
      productId: TEST_DEFAULTS.productId,
      licenseKey: LICENSE_KEY,
      trustedKeys: keys,
      fingerprint: FINGERPRINT,
      state: new SpyBackend(),
      ...base(),
      ...extra,
    });

  it.each([
    ["an upper-case account id", { accountId: TEST_DEFAULTS.accountId.toUpperCase() }],
    ["a malformed product id", { productId: "nope" }],
    ["a malformed licence id", { licenseId: "nope" }],
    ["an empty licence key", { licenseKey: "" }],
    ["no trusted keys", { trustedKeys: SigningKeySet.fromPublicKeys([]) }],
    ["trusted keys that are not a key set", { trustedKeys: {} }],
    ["a tolerance under a minute", { rollbackTolerance: 59 }],
    ["a tolerance over an hour", { rollbackTolerance: 3601 }],
    ["a fractional tolerance", { rollbackTolerance: 300.5 }],
    ["a product in the verify options that differs from the config", { verifyOptions: { expectedProductId: TEST_DEFAULTS.licenseId } }],
    ["a malformed policy id", { policyIds: ["x"] }],
    ["a missing fingerprint", { fingerprint: undefined }],
    ["an empty fingerprint", { fingerprint: "" }],
    ["a fingerprint with U+0000", { fingerprint: "a\u0000b" }],
    ["a fingerprint over 255 bytes", { fingerprint: "f".repeat(256) }],
    ["a fingerprint of the wrong type", { fingerprint: 5 }],
    ["a page base URL that is not a URL", { pageBaseUrl: "console" }],
  ])("refuses %s before any I/O", (_name, extra) => {
    const state = new SpyBackend();
    expect(() => config({ ...extra, state })).toThrow(OfflineError);
    expect(state.loads + state.stores).toBe(0);
  });

  it("accepts the same product in the verify options and the tolerance limits", () => {
    expect(() => config({ verifyOptions: { expectedProductId: TEST_DEFAULTS.productId }, rollbackTolerance: 60 })).not.toThrow();
    expect(() => config({ rollbackTolerance: 3600 })).not.toThrow();
  });

  it("rejects a clock that is not a number when it is read", async () => {
    const activator = config({ clock: () => Number.NaN });
    const error = await caught(activator.status());
    expect(error).toBeInstanceOf(OfflineError);
    expect((error as OfflineError).kind).toBe("config");
  });

  it("needs a StateBackend where there is no file system", () => {
    const original = Object.getOwnPropertyDescriptor(globalThis, "process");
    Object.defineProperty(globalThis, "process", { value: undefined, configurable: true });
    try {
      const attempt = (): unknown =>
        new OfflineActivator({
          accountId: TEST_DEFAULTS.accountId,
          productId: TEST_DEFAULTS.productId,
          licenseKey: LICENSE_KEY,
          trustedKeys: keys,
          fingerprint: FINGERPRINT,
        });
      expect(attempt).toThrow(/StateBackend/);
    } finally {
      if (original !== undefined) Object.defineProperty(globalThis, "process", original);
    }
  });
});

describe("the licence key stays secret (A11)", () => {
  it("is in no string, inspection, JSON or error of the activator", async () => {
    const h = harness();
    const shown = [String(h.activator), inspect(h.activator, { depth: 5, showHidden: true }), JSON.stringify(h.activator)].join("\n");
    expect(shown).not.toContain(LICENSE_KEY);
    expect(Object.keys(h.activator)).toEqual([]);
    const failures = [
      await caught(h.activator.importBundle("garbage")),
      await caught(h.activator.verifyInstalled()),
      await caught(h.activator.pendingRequest()),
    ];
    for (const error of failures) {
      expect(String((error as Error).message)).not.toContain(LICENSE_KEY);
      expect(inspect(error)).not.toContain(LICENSE_KEY);
    }
  });
});

describe("requests", () => {
  it("builds an activation request that carries the config, the clock and the sdk", async () => {
    const h = harness({ licenseId: TEST_DEFAULTS.licenseId, pageBaseUrl: "https://console.example.com" });
    const request = await h.activator.createRequest("activate", { name: "laptop", cores: 8 });
    const payload = JSON.parse(Buffer.from(request.text.slice(5), "base64url").toString("utf8")) as Record<string, unknown>;
    expect(payload).toMatchObject({
      v: 1,
      kind: "activate",
      account_id: TEST_DEFAULTS.accountId,
      product_id: TEST_DEFAULTS.productId,
      license_id: TEST_DEFAULTS.licenseId,
      machine_id: null,
      fingerprint: FINGERPRINT,
      fingerprint_meta: { scheme: "custom" },
      machine: { name: "laptop", cores: 8 },
      iat: T0,
    });
    expect(payload.sdk).toMatch(/^tamga-js\/\d+\.\d+\.\d+/);
    expect(base64UrlDecode(payload.nonce as string)?.length).toBe(32);
    expect(request.url).toBe(`https://console.example.com/${TEST_DEFAULTS.accountId}/activate#r=${request.text}`);
    expect(request.fileName).toMatch(/^tamga-activate-[0-9a-f]{8}\.req$/);
  });

  it("sends null for a licence id it does not know", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    expect(JSON.parse(Buffer.from(request.text.slice(5), "base64url").toString()).license_id).toBeNull();
  });

  it("is idempotent: the same pending request comes back, also after a restart, without consulting the machine info", async () => {
    const h = harness();
    const first = await h.activator.createRequest("activate", { name: "a" });
    const second = await h.activator.createRequest("activate", { name: "b" });
    const restarted = await h.restart().createRequest("activate");
    expect(second.text).toBe(first.text);
    expect(restarted.text).toBe(first.text);
    expect((await h.restart().pendingRequest()).text).toBe(first.text);
  });

  it("writes the state once for the first request and not again for a repeat", async () => {
    const h = harness();
    await h.activator.createRequest("activate");
    const stores = h.backend.stores;
    await h.activator.createRequest("activate");
    expect(h.backend.stores).toBe(stores);
  });

  it("returns the same request for two concurrent calls", async () => {
    const h = harness();
    const [a, b] = await Promise.all([h.activator.createRequest("activate"), h.activator.createRequest("activate")]);
    expect(b.text).toBe(a.text);
  });

  it("drops a pending request on request, and the next one is new", async () => {
    const h = harness();
    const first = await h.activator.createRequest("activate");
    await h.activator.discardPending();
    expect(await offlineCode(h.activator.pendingRequest())).toBe("OFFLINE_NO_PENDING_REQUEST");
    expect((await h.activator.createRequest("activate")).text).not.toBe(first.text);
  });

  it("discarding with nothing pending writes nothing", async () => {
    const h = harness();
    await h.activator.discardPending();
    expect(h.backend.stores).toBe(0);
  });

  it("has nothing to show before the first request", async () => {
    const h = harness();
    expect(await offlineCode(h.activator.pendingRequest())).toBe("OFFLINE_NO_PENDING_REQUEST");
  });

  it("forgets a request after 30 days", async () => {
    const h = harness();
    await h.activator.createRequest("activate");
    h.clock.now = T0 + PENDING_REQUEST_MAX_AGE_SECS;
    expect((await h.activator.status()).state).toBe("pending");
    h.clock.now += 1;
    expect((await h.activator.status()).state).toBe("none");
    expect(await offlineCode(h.activator.pendingRequest())).toBe("OFFLINE_NO_PENDING_REQUEST");
  });

  it("does not treat a request made while the clock ran ahead as live (A23)", async () => {
    const h = harness();
    h.clock.now = T0 + 1000;
    const early = await h.activator.createRequest("activate");
    const earlyBundle = await h.bundle(early);
    h.clock.now = T0;
    expect(await h.activator.status()).toEqual({ state: "none", receiptOutstanding: false });
    expect(await offlineCode(h.activator.pendingRequest())).toBe("OFFLINE_NO_PENDING_REQUEST");
    expect(await offlineCode(h.activator.importBundle(earlyBundle))).toBe("OFFLINE_NO_PENDING_REQUEST");
    const replacement = await h.activator.createRequest("activate");
    expect(replacement.text).not.toBe(early.text);
    await expect(h.activator.importBundle(await h.bundle(replacement))).resolves.toBeDefined();
  });

  it("keeps a request that is at most 300 seconds ahead of the trusted time (A23)", async () => {
    const h = harness();
    h.clock.now = T0 + 300;
    const request = await h.activator.createRequest("activate");
    h.clock.now = T0;
    expect((await h.activator.pendingRequest()).text).toBe(request.text);
    h.clock.now = T0 - 1;
    expect(await offlineCode(h.activator.pendingRequest())).toBe("OFFLINE_NO_PENDING_REQUEST");
  });

  it("refuses to build a deactivate request through createRequest", async () => {
    const h = harness();
    const error = await caught(h.activator.createRequest("deactivate" as never));
    expect((error as OfflineError).kind).toBe("config");
  });

  it("reports an invalid machine description as invalid-request and records nothing", async () => {
    const h = harness();
    const error = await caught(h.activator.createRequest("activate", { name: "bad\u0007name" }));
    expect((error as OfflineError).kind).toBe("invalid-request");
    expect(h.backend.stores).toBe(0);
  });

  it("names a field failure OFFLINE_CONFIG_INVALID and never reports the wire code OFFLINE_REQUEST_INVALID (A47)", async () => {
    const h = harness();
    const error = (await caught(h.activator.createRequest("activate", { name: "bad\u0007name" }))) as OfflineError;
    expect(error.kind).toBe("invalid-request");
    expect(error.code).toBe("OFFLINE_CONFIG_INVALID");
    expect(error.message).not.toContain("OFFLINE_REQUEST_INVALID");
  });

  it("reports a request over 1536 bytes as OFFLINE_REQUEST_TOO_LARGE", async () => {
    const h = harness({ fingerprint: "f".repeat(255) });
    const big = { name: "n".repeat(255), hostname: "h".repeat(255), platform: "p".repeat(255) };
    expect(await offlineCode(h.activator.createRequest("activate", big))).toBe("OFFLINE_REQUEST_TOO_LARGE");
  });
});

describe("importing the answer", () => {
  it("installs a valid bundle, clears the pending request and returns the verified files", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    const verified = await h.activator.importBundle(await h.bundle(request));
    expect(verified.bundle.kind).toBe("activate");
    expect(verified.license.license.id).toBe(TEST_DEFAULTS.licenseId);
    expect(verified.machine.machine.id).toBe(TEST_DEFAULTS.machineId);
    expect(verified.bundle.keyId).toBe(h.key.kid);
    expect(verified.bundle.issuedAt).toBe(T0);
    expect(verified.bundle.expiresAt).toBe(T0 + 365 * DAY);
    const state = await peek(h);
    expect(state.pending).toBeUndefined();
    expect(state.installed?.jti).toBe(verified.bundle.jti);
    expect(state.high_water).toBe(T0);
    expect(await h.activator.status()).toEqual({ state: "installed", expiresAt: T0 + 365 * DAY, receiptOutstanding: false });
  });

  it("accepts a bundle whose files never expire", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    const verified = await h.activator.importBundle(await h.bundle(request, { ttlSeconds: undefined as never, claims: { iat: T0 } }));
    expect(verified.bundle.expiresAt).toBeUndefined();
    expect((await h.activator.status()).expiresAt).toBeUndefined();
  });

  it("is refused as OFFLINE_NO_PENDING_REQUEST when nothing was requested", async () => {
    const h = harness();
    const other = harness();
    const request = await other.activator.createRequest("activate");
    expect(await offlineCode(h.activator.importBundle(await h.bundle(request)))).toBe("OFFLINE_NO_PENDING_REQUEST");
  });

  it("is refused as OFFLINE_NONCE_MISMATCH when it answers another request", async () => {
    const h = harness();
    const old = await h.activator.createRequest("activate");
    await h.activator.discardPending();
    await h.activator.createRequest("activate");
    expect(await offlineCode(h.activator.importBundle(await h.bundle(old)))).toBe("OFFLINE_NONCE_MISMATCH");
  });

  it("is refused as OFFLINE_NONCE_MISMATCH when the digest differs", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    const bundle = await h.bundle(request, { requestDigest: "0".repeat(64) });
    expect(await offlineCode(h.activator.importBundle(bundle))).toBe("OFFLINE_NONCE_MISMATCH");
  });

  it("is refused as OFFLINE_NONCE_MISMATCH when its kind is not the pending kind", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    expect(await offlineCode(h.activator.importBundle(await h.bundle(request, { kind: "renew" })))).toBe("OFFLINE_NONCE_MISMATCH");
  });

  it("is refused as OFFLINE_NONCE_MISMATCH when issued more than 5 minutes before the request, accepted at exactly 5", async () => {
    const early = harness();
    const request = await early.activator.createRequest("activate");
    expect(await offlineCode(early.activator.importBundle(await early.bundle(request, { claims: { iat: T0 - 301 } })))).toBe(
      "OFFLINE_NONCE_MISMATCH",
    );
    const edge = harness();
    const next = await edge.activator.createRequest("activate");
    await expect(edge.activator.importBundle(await edge.bundle(next, { claims: { iat: T0 - 300 } }))).resolves.toBeDefined();
  });

  it("a second import of the same bundle finds nothing pending (the first one answered it)", async () => {
    const h = harness();
    const bundle = await activate(h);
    expect(await offlineCode(h.activator.importBundle(bundle))).toBe("OFFLINE_NO_PENDING_REQUEST");
  });

  it("refuses an activation while a bundle is installed, at request time and at import time (A19)", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    const pending = (await peek(h)).pending as NonNullable<OfflineStateRecord["pending"]>;
    await h.activator.importBundle(await h.bundle(request));
    expect(await offlineCode(h.activator.createRequest("activate"))).toBe("OFFLINE_ALREADY_INSTALLED");
    // A record that holds an installed bundle and an unanswered activation, as a restored backup could.
    await seed(h, { ...(await peek(h)), pending });
    const second = await h.bundle(request, { claims: { iat: T0, jti: "01926b3e-0000-7000-8000-0000000000b2" } });
    expect(await offlineCode(h.restart().importBundle(second))).toBe("OFFLINE_ALREADY_INSTALLED");
  });

  it("is refused for a bundle whose licence file is plain (ENCRYPTION_REQUIRED)", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    const plain = await buildLicenseFile({ signingKey: h.key, encrypt: false, claims: { iat: T0, exp: T0 + DAY } });
    expect(await checkoutKind(h.activator.importBundle(await h.bundle(request, { licenseFile: plain, claims: { iat: T0, exp: T0 + DAY } })))).toBe(
      "encryption-required",
    );
  });

  it.each([
    ["another fingerprint", { fingerprint: "someone-elses-fingerprint" }, "fingerprint-mismatch"],
  ])("is refused for a bundle with %s", async (_name, options, kind) => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    expect(await checkoutKind(h.activator.importBundle(await h.bundle(request, options)))).toBe(kind);
    expect((await peek(h)).installed).toBeUndefined();
  });

  it("is refused as OFFLINE_BUNDLE_INVALID for another product (A37)", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    const bundle = await h.bundle(request, { productId: "01926b3e-0000-7000-8000-0000000000d2" });
    expect(await offlineCode(h.activator.importBundle(bundle))).toBe("OFFLINE_BUNDLE_INVALID");
    expect((await peek(h)).installed).toBeUndefined();
  });

  it("is refused as OFFLINE_BUNDLE_INVALID for another account", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    const bundle = await h.bundle(request, { accountId: "01926b3e-0000-7000-8000-0000000000a2" });
    expect(await offlineCode(h.activator.importBundle(bundle))).toBe("OFFLINE_BUNDLE_INVALID");
  });

  it("is refused as LICENSE_MISMATCH for another licence when licenseId is configured", async () => {
    const h = harness({ licenseId: OTHER_LICENSE_ID });
    const request = await h.activator.createRequest("activate");
    expect(await checkoutKind(h.activator.importBundle(await h.bundle(request)))).toBe("license-mismatch");
  });

  it("refuses files from a policy outside policyIds", async () => {
    const h = harness({ policyIds: ["01926b3e-0000-7000-8000-0000000000c9"] });
    const request = await h.activator.createRequest("activate");
    expect(await checkoutKind(h.activator.importBundle(await h.bundle(request)))).toBe("policy-mismatch");
  });

  it("accepts files from a policy inside policyIds", async () => {
    const h = harness({ policyIds: [TEST_DEFAULTS.policyId] });
    const request = await h.activator.createRequest("activate");
    await expect(h.activator.importBundle(await h.bundle(request))).resolves.toBeDefined();
  });

  it("is refused when the bundle names other ids than its files", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    const bundle = await h.bundle(request, { attributes: { machine_id: "01926b3e-0000-7000-8000-0000000000ff" } });
    expect(await offlineCode(h.activator.importBundle(bundle))).toBe("OFFLINE_BUNDLE_INVALID");
  });

  it("is refused when the bundle's expiry is not its machine file's", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    const machine = await buildMachineFile({
      signingKey: h.key,
      encrypt: true,
      licenseKey: LICENSE_KEY,
      fingerprint: FINGERPRINT,
      claims: { iat: T0, exp: T0 + 2 * DAY },
    });
    const bundle = await h.bundle(request, { machineFile: machine });
    expect(await offlineCode(h.activator.importBundle(bundle))).toBe("OFFLINE_BUNDLE_INVALID");
  });

  it("is refused for a licence file sealed under another licence key", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    const bundle = await h.bundle(request, { licenseKey: "ANOTHER-LICENCE-KEY" });
    await expect(h.activator.importBundle(bundle)).rejects.toBeInstanceOf(CheckoutError);
  });

  it("is refused for a bundle signed by a key outside the set, and by a retired key", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    const stranger = await h.bundle(request, { signingKey: TestSigningKey.generate() });
    expect(await offlineCode(h.activator.importBundle(stranger))).toBe("OFFLINE_BUNDLE_INVALID");
    const retiring = harness();
    const second = await retiring.activator.createRequest("activate");
    const bundle = await retiring.bundle(second);
    const retiredSet = testKeySet(TestSigningKey.generate(), { retired: [retiring.key] });
    const other = retiring.restart({ trustedKeys: retiredSet });
    expect(await offlineCode(other.importBundle(bundle))).toBe("OFFLINE_BUNDLE_INVALID");
  });

  it("keeps verifying an installed bundle after its key is retired (A15)", async () => {
    const h = harness();
    await activate(h);
    const retiredSet = testKeySet(TestSigningKey.generate(), { retired: [h.key] });
    await expect(h.restart({ trustedKeys: retiredSet }).verifyInstalled()).resolves.toBeDefined();
  });

  it("leaves the previous state alone when the store fails (A6)", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    const bundle = await h.bundle(request);
    h.backend.failStore = new Error("disk full");
    const error = await caught(h.activator.importBundle(bundle));
    expect((error as OfflineError).kind).toBe("backend");
    expect((error as OfflineError).cause).toBe(h.backend.failStore);
    h.backend.failStore = undefined;
    expect((await peek(h)).installed).toBeUndefined();
    await expect(h.activator.importBundle(bundle)).resolves.toBeDefined();
  });

  it("refuses a bundle issued after the system time, at the 60 second boundary", async () => {
    const future = harness();
    const request = await future.activator.createRequest("activate");
    expect(await checkoutKind(future.activator.importBundle(await future.bundle(request, { claims: { iat: T0 + 61 } })))).toBe(
      "file-not-yet-valid",
    );
    const edge = harness();
    const next = await edge.activator.createRequest("activate");
    const verified = await edge.activator.importBundle(await edge.bundle(next, { claims: { iat: T0 + 60 } }));
    expect(verified.bundle.issuedAt).toBe(T0 + 60);
    expect((await peek(edge)).high_water).toBe(T0 + 60);
  });

  it("reads the clock once per import and per verification (A20)", async () => {
    let reads = 0;
    const h = harness({ clock: () => (reads++, T0) });
    const request = await h.activator.createRequest("activate");
    const bundle = await h.bundle(request);
    reads = 0;
    await h.activator.importBundle(bundle);
    expect(reads).toBe(1);
    reads = 0;
    await h.activator.verifyInstalled();
    expect(reads).toBe(1);
  });
});

describe("renewals", () => {
  it("need an installed bundle", async () => {
    const h = harness();
    const error = await caught(h.activator.createRequest("renew"));
    expect((error as OfflineError).code).toBe("STATE_MISSING");
  });

  it("carry the installed licence and machine, replace the bundle and keep the seat", async () => {
    const h = harness();
    const first = await activate(h);
    h.clock.now = T0 + 10 * DAY;
    const request = await h.activator.createRequest("renew");
    const payload = JSON.parse(Buffer.from(request.text.slice(5), "base64url").toString()) as Record<string, unknown>;
    expect(payload).toMatchObject({ kind: "renew", license_id: TEST_DEFAULTS.licenseId, machine_id: TEST_DEFAULTS.machineId });
    expect((await h.activator.status()).pendingKind).toBe("renew");
    const verified = await h.activator.importBundle(await h.bundle(request));
    expect(verified.bundle.kind).toBe("renew");
    const state = await peek(h);
    expect(state.installed?.iat).toBe(T0 + 10 * DAY);
    expect(state.installed?.bundle).not.toBe(first.trim());
    expect(state.pending).toBeUndefined();
  });

  it("are refused as OFFLINE_BUNDLE_OUTDATED when not newer than the installed bundle", async () => {
    const h = harness();
    await activate(h);
    const request = await h.activator.createRequest("renew");
    expect(await offlineCode(h.activator.importBundle(await h.bundle(request)))).toBe("OFFLINE_BUNDLE_OUTDATED");
    expect((await peek(h)).installed?.iat).toBe(T0);
  });

  it("are refused as OFFLINE_BUNDLE_OUTDATED for another machine", async () => {
    const h = harness();
    await activate(h);
    h.clock.now = T0 + DAY;
    const request = await h.activator.createRequest("renew");
    const otherMachine = "01926b3e-0000-7000-8000-0000000000aa";
    const machine = await buildMachineFile({
      signingKey: h.key,
      encrypt: true,
      licenseKey: LICENSE_KEY,
      fingerprint: FINGERPRINT,
      id: otherMachine,
      claims: { iat: T0 + DAY, exp: T0 + DAY + 365 * DAY },
    });
    const bundle = await h.bundle(request, { machineId: otherMachine, machineFile: machine, claims: { iat: T0 + DAY } });
    expect(await offlineCode(h.activator.importBundle(bundle))).toBe("OFFLINE_BUNDLE_OUTDATED");
  });

  it("a renewal bundle cannot answer an activation request, and the reverse", async () => {
    const h = harness();
    await activate(h);
    h.clock.now = T0 + DAY;
    const renew = await h.activator.createRequest("renew");
    expect(await offlineCode(h.activator.importBundle(await h.bundle(renew, { kind: "activate" })))).toBe("OFFLINE_NONCE_MISMATCH");
  });
});

describe("trusted time", () => {
  it("is the later of the system clock and the stored mark", async () => {
    const h = harness();
    await activate(h);
    expect(await h.activator.trustedNow()).toBe(T0);
    h.clock.now = T0 + 1000;
    expect(await h.activator.trustedNow()).toBe(T0 + 1000);
  });

  it("is the system clock when nothing has been stored", async () => {
    expect(await harness().activator.trustedNow()).toBe(T0);
  });

  it("reports CLOCK_ROLLBACK when the clock is more than the tolerance behind the mark, and holds the mark inside it", async () => {
    const h = harness();
    await activate(h);
    h.clock.now = T0 - 300;
    await expect(h.activator.verifyInstalled()).resolves.toBeDefined();
    expect(await h.activator.trustedNow()).toBe(T0);
    h.clock.now = T0 - 301;
    expect(await offlineCode(h.activator.verifyInstalled())).toBe("CLOCK_ROLLBACK");
    expect(await offlineCode(h.activator.trustedNow())).toBe("CLOCK_ROLLBACK");
  });

  it("honours a configured tolerance", async () => {
    const h = harness({ rollbackTolerance: 3600 });
    await activate(h);
    h.clock.now = T0 - 3600;
    await expect(h.activator.verifyInstalled()).resolves.toBeDefined();
    h.clock.now = T0 - 3601;
    expect(await offlineCode(h.activator.verifyInstalled())).toBe("CLOCK_ROLLBACK");
  });

  it("raises the stored mark by at most one write a minute", async () => {
    const h = harness();
    await activate(h);
    const stores = h.backend.stores;
    h.clock.now = T0 + 59;
    await h.activator.verifyInstalled();
    expect(h.backend.stores).toBe(stores);
    h.clock.now = T0 + 60;
    await h.activator.verifyInstalled();
    expect(h.backend.stores).toBe(stores + 1);
    expect((await peek(h)).high_water).toBe(T0 + 60);
    h.clock.now = T0 + 90;
    await h.activator.verifyInstalled();
    expect(h.backend.stores).toBe(stores + 1);
  });

  it("remembers an unwritten rise in the process, so a clock set back right after is caught", async () => {
    const h = harness();
    await activate(h);
    h.clock.now = T0 + 50;
    await h.activator.verifyInstalled();
    h.clock.now = T0 + 50 - 301;
    expect(await offlineCode(h.activator.verifyInstalled())).toBe("CLOCK_ROLLBACK");
  });

  it("fails closed when the mark cannot be written (A6)", async () => {
    const h = harness();
    await activate(h);
    h.clock.now = T0 + 120;
    h.backend.failStore = new Error("read-only file system");
    const error = await caught(h.activator.verifyInstalled());
    expect((error as OfflineError).kind).toBe("backend");
  });

  it("reports an expired bundle at the trusted time, not the system time", async () => {
    const h = harness();
    await activate(h, { ttlSeconds: 2 * DAY });
    h.clock.now = T0 + 3 * DAY;
    expect(await checkoutKind(h.activator.verifyInstalled())).toBe("expired");
  });

  it("refuses an installed bundle issued after the trusted time (A12)", async () => {
    const h = harness();
    await activate(h);
    const state = await peek(h);
    await seed(h, { ...state, high_water: 0 });
    h.clock.now = T0 - 61;
    expect(await checkoutKind(h.restart().verifyInstalled())).toBe("file-not-yet-valid");
  });

  it("recovers from a stuck CLOCK_ROLLBACK by importing a renewal, which may lower the mark", async () => {
    const h = harness();
    await activate(h);
    h.clock.now = T0 + 100 * DAY;
    await h.activator.verifyInstalled();
    h.clock.now = T0 + 10 * DAY;
    expect(await offlineCode(h.activator.verifyInstalled())).toBe("CLOCK_ROLLBACK");
    const request = await h.activator.createRequest("renew");
    await h.activator.importBundle(await h.bundle(request));
    expect((await peek(h)).high_water).toBe(T0 + 10 * DAY);
    await expect(h.activator.verifyInstalled()).resolves.toBeDefined();
    expect(await h.activator.trustedNow()).toBe(T0 + 10 * DAY);
  });

  it("keeps the mark across a restart", async () => {
    const h = harness();
    await activate(h);
    h.clock.now = T0 + 5 * DAY;
    await h.activator.verifyInstalled();
    h.clock.now = T0;
    expect(await offlineCode(h.restart().verifyInstalled())).toBe("CLOCK_ROLLBACK");
  });

  it("verifies nothing when nothing is installed", async () => {
    const h = harness();
    const error = await caught(h.activator.verifyInstalled());
    expect((error as OfflineError).code).toBe("STATE_MISSING");
  });
});

describe("deactivation", () => {
  it("records it locally first: the bundle is revoked, removed and the licence stops verifying", async () => {
    const h = harness();
    await activate(h);
    const receipt = await h.activator.createDeactivationReceipt();
    const payload = JSON.parse(Buffer.from(receipt.text.slice(5), "base64url").toString()) as Record<string, unknown>;
    expect(payload).toMatchObject({ kind: "deactivate", license_id: TEST_DEFAULTS.licenseId, machine_id: TEST_DEFAULTS.machineId });
    const state = await peek(h);
    expect(state.installed).toBeUndefined();
    expect(state.tombstones).toHaveLength(1);
    expect(state.receipts).toHaveLength(1);
    expect((await caught(h.activator.verifyInstalled())) as OfflineError).toMatchObject({ kind: "state-missing" });
    expect(await h.activator.status()).toEqual({ state: "tombstoned", receiptOutstanding: true });
  });

  it("revokes a replay of the deactivated bundle, with or without a pending request", async () => {
    const h = harness();
    const bundle = await activate(h);
    await h.activator.createDeactivationReceipt();
    expect(await offlineCode(h.activator.importBundle(bundle))).toBe("OFFLINE_BUNDLE_REVOKED");
    await h.activator.createRequest("activate");
    expect(await offlineCode(h.activator.importBundle(bundle))).toBe("OFFLINE_BUNDLE_REVOKED");
  });

  it("returns the outstanding receipt again when nothing is installed (idempotent), and STATE_MISSING with none", async () => {
    const h = harness();
    expect((await caught(h.activator.createDeactivationReceipt())) as OfflineError).toMatchObject({ kind: "state-missing" });
    await activate(h);
    const first = await h.activator.createDeactivationReceipt();
    const second = await h.activator.createDeactivationReceipt();
    expect(second.text).toBe(first.text);
    expect((await h.activator.pendingReceipts()).length).toBe(1);
  });

  it("lists receipts, oldest first, exactly as created, and clears one by jti", async () => {
    const h = harness();
    await activate(h);
    const first = await h.activator.createDeactivationReceipt();
    h.clock.now = T0 + DAY;
    await activate(h, { claims: { iat: h.clock.now }, machineId: SECOND_MACHINE });
    const second = await h.activator.createDeactivationReceipt();
    const receipts = await h.restart().pendingReceipts();
    expect(receipts.map((r) => r.request.text)).toEqual([first.text, second.text]);
    expect(receipts.map((r) => r.machineId)).toEqual([TEST_DEFAULTS.machineId, SECOND_MACHINE]);
    expect(receipts.every((r) => r.licenseId === TEST_DEFAULTS.licenseId)).toBe(true);
    expect(receipts[0]?.request.kind).toBe("deactivate");
    await h.activator.clearDeactivationReceipt(receipts[0]?.jti as string);
    expect((await h.activator.pendingReceipts()).map((r) => r.request.text)).toEqual([second.text]);
    const stores = h.backend.stores;
    await h.activator.clearDeactivationReceipt("unknown");
    expect(h.backend.stores).toBe(stores);
    await h.activator.clearDeactivationReceipt(receipts[1]?.jti as string);
    expect(await h.activator.pendingReceipts()).toEqual([]);
  });

  it("the tombstone stays after the receipt is cleared, so the bundle stays revoked", async () => {
    const h = harness();
    const bundle = await activate(h);
    await h.activator.createDeactivationReceipt();
    const [receipt] = await h.activator.pendingReceipts();
    await h.activator.clearDeactivationReceipt(receipt?.jti as string);
    expect(await h.activator.status()).toEqual({ state: "tombstoned", receiptOutstanding: false });
    expect(await offlineCode(h.activator.importBundle(bundle))).toBe("OFFLINE_BUNDLE_REVOKED");
  });

  it("allows a fresh activation while a receipt is outstanding, and reports the device as installed", async () => {
    const h = harness();
    await activate(h);
    await h.activator.createDeactivationReceipt();
    h.clock.now = T0 + DAY;
    await activate(h, { claims: { iat: h.clock.now }, machineId: SECOND_MACHINE });
    expect(await h.activator.status()).toMatchObject({ state: "installed", receiptOutstanding: true });
  });

  describe("importing an activate or renew bundle voids that machine's receipts (A40)", () => {
    const OTHER_MACHINE = "01926b3e-0000-7000-8000-0000000000aa";

    /** Seeds a receipt for another machine next to the real one, so a filter that drops everything is caught. */
    async function withForeignReceipt(h: Harness): Promise<void> {
      const state = await peek(h);
      await seed(h, {
        ...state,
        receipts: [
          ...state.receipts,
          { jti: "foreign-jti", text: "tor1.x", license_id: TEST_DEFAULTS.licenseId, machine_id: OTHER_MACHINE, created: T0 },
        ],
      });
    }

    it("removes the pending receipt of the machine an activate bundle adopts, and keeps other machines' receipts", async () => {
      const h = harness();
      await activate(h);
      await h.activator.createDeactivationReceipt();
      await withForeignReceipt(h);
      expect((await h.activator.pendingReceipts()).map((r) => r.machineId)).toEqual([TEST_DEFAULTS.machineId, OTHER_MACHINE]);
      h.clock.now = T0 + DAY;
      await activate(h, { claims: { iat: h.clock.now } });
      expect((await h.activator.pendingReceipts()).map((r) => r.machineId)).toEqual([OTHER_MACHINE]);
      expect((await peek(h)).receipts.map((r) => r.jti)).toEqual(["foreign-jti"]);
    });

    it("removes it in the same write that installs the bundle", async () => {
      const h = harness();
      await activate(h);
      await h.activator.createDeactivationReceipt();
      h.clock.now = T0 + DAY;
      const request = await h.activator.createRequest("activate");
      const bundle = await h.bundle(request, { claims: { iat: h.clock.now } });
      const stores = h.backend.stores;
      await h.activator.importBundle(bundle);
      expect(h.backend.stores).toBe(stores + 1);
      const state = await peek(h);
      expect(state.installed).toBeDefined();
      expect(state.receipts).toEqual([]);
    });

    it("removes it when the import is a renewal", async () => {
      const h = harness();
      await activate(h);
      await withForeignReceipt(h);
      const state = await peek(h);
      await seed(h, {
        ...state,
        receipts: [
          ...state.receipts,
          { jti: "late-jti", text: "tor1.x", license_id: TEST_DEFAULTS.licenseId, machine_id: TEST_DEFAULTS.machineId, created: T0 },
        ],
      });
      h.clock.now = T0 + 2 * DAY;
      const request = await h.restart().createRequest("renew");
      await h.restart().importBundle(await h.bundle(request, { claims: { iat: h.clock.now } }));
      expect((await peek(h)).receipts.map((r) => r.jti)).toEqual(["foreign-jti"]);
    });

    it("keeps every receipt when the import is refused", async () => {
      const h = harness();
      const bundle = await activate(h);
      await h.activator.createDeactivationReceipt();
      await h.activator.createRequest("activate");
      expect(await offlineCode(h.activator.importBundle(bundle))).toBe("OFFLINE_BUNDLE_REVOKED");
      expect((await peek(h)).receipts).toHaveLength(1);
    });
  });

  it("drops a pending renewal", async () => {
    const h = harness();
    await activate(h);
    await h.activator.createRequest("renew");
    await h.activator.createDeactivationReceipt();
    expect((await peek(h)).pending).toBeUndefined();
  });

  it("keeps a pending activation", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    const pending = (await peek(h)).pending as NonNullable<OfflineStateRecord["pending"]>;
    await h.activator.importBundle(await h.bundle(request));
    await seed(h, { ...(await peek(h)), pending });
    await h.restart().createDeactivationReceipt();
    expect((await peek(h)).pending?.kind).toBe("activate");
  });

  describe("a receipt that waits (A21)", () => {
    const WEEK = 7 * DAY;

    async function deactivated(): Promise<{ h: Harness; first: string; jti: string }> {
      const h = harness();
      await activate(h);
      const first = (await h.activator.createDeactivationReceipt()).text;
      return { h, first, jti: (await peek(h)).receipts[0]?.jti as string };
    }

    it("exposes when each receipt was made", async () => {
      const { h } = await deactivated();
      expect((await h.activator.pendingReceipts())[0]?.createdAt).toBe(T0);
    });

    it("is shown as it was for a week, then re-minted: new nonce and iat, same jti, licence and machine", async () => {
      const { h, first, jti } = await deactivated();
      h.clock.now = T0 + WEEK;
      expect((await h.activator.pendingReceipts())[0]?.request.text).toBe(first);
      const writes = h.backend.stores;
      h.clock.now = T0 + WEEK + 1;
      const [fresh] = await h.activator.pendingReceipts();
      expect(fresh?.request.text).not.toBe(first);
      expect(fresh).toMatchObject({ jti, licenseId: TEST_DEFAULTS.licenseId, machineId: TEST_DEFAULTS.machineId, createdAt: T0 + WEEK + 1 });
      const payload = JSON.parse(Buffer.from((fresh?.request.text as string).slice(5), "base64url").toString()) as Record<string, unknown>;
      const old = JSON.parse(Buffer.from(first.slice(5), "base64url").toString()) as Record<string, unknown>;
      expect(payload).toMatchObject({ kind: "deactivate", license_id: TEST_DEFAULTS.licenseId, machine_id: TEST_DEFAULTS.machineId, iat: T0 + WEEK + 1 });
      expect(payload.nonce).not.toBe(old.nonce);
      expect(h.backend.stores).toBe(writes + 1);
      const stored = (await peek(h)).receipts;
      expect(stored).toHaveLength(1);
      expect(stored[0]).toMatchObject({ jti, text: fresh?.request.text, created: T0 + WEEK + 1 });
      // The fresh receipt is then shown as it is, without another write.
      expect((await h.restart().pendingReceipts())[0]?.request.text).toBe(fresh?.request.text);
      expect(h.backend.stores).toBe(writes + 1);
    });

    it("is re-minted when createDeactivationReceipt shows it again with nothing installed", async () => {
      const { h, first } = await deactivated();
      h.clock.now = T0 + WEEK + 5;
      const again = await h.activator.createDeactivationReceipt();
      expect(again.text).not.toBe(first);
      expect((await peek(h)).receipts[0]?.text).toBe(again.text);
    });

    it("re-mints every stale receipt in one write and leaves a young one alone", async () => {
      const { h } = await deactivated();
      h.clock.now = T0 + 5 * DAY;
      await activate(h, { claims: { iat: h.clock.now }, machineId: SECOND_MACHINE });
      const young = (await h.activator.createDeactivationReceipt()).text;
      const before = (await peek(h)).receipts;
      h.clock.now = T0 + WEEK + 10;
      const writes = h.backend.stores;
      const shown = await h.activator.pendingReceipts();
      expect(shown[0]?.request.text).not.toBe(before[0]?.text);
      expect(shown[1]?.request.text).toBe(young);
      expect(h.backend.stores).toBe(writes + 1);
      h.clock.now = T0 + 5 * DAY + WEEK + 1;
      const later = await h.activator.pendingReceipts();
      expect(later[1]?.request.text).not.toBe(young);
      expect(later.map((r) => r.jti)).toEqual(before.map((r) => r.jti));
    });

    it("does not re-mint when the clock is behind the receipt", async () => {
      const { h, first } = await deactivated();
      h.clock.now = T0 - 10 * DAY;
      expect((await h.activator.pendingReceipts())[0]?.request.text).toBe(first);
    });

    it("does not re-mint a waiting activation or renewal (a bundle for its nonce may be in flight)", async () => {
      const h = harness();
      const request = await h.activator.createRequest("activate");
      h.clock.now = T0 + 20 * DAY;
      expect((await h.activator.pendingRequest()).text).toBe(request.text);
    });
  });

  it("refuses the 17th receipt and leaves the installed bundle untouched (A3b)", async () => {
    const h = harness();
    await activate(h);
    const installed = await peek(h);
    const receipts = Array.from({ length: 16 }, (_unused, index) => ({
      jti: `old-${index}`,
      text: "tor1.x",
      license_id: TEST_DEFAULTS.licenseId,
      machine_id: TEST_DEFAULTS.machineId,
      created: T0,
    }));
    await seed(h, { ...installed, receipts });
    expect(await offlineCode(h.restart().createDeactivationReceipt())).toBe("OFFLINE_RECEIPT_LIMIT");
    const after = await peek(h);
    expect(after.installed?.jti).toBe(installed.installed?.jti);
    expect(after.receipts).toHaveLength(16);
    await expect(h.restart().verifyInstalled()).resolves.toBeDefined();
  });
});

describe("nothing installed, no state (A25)", () => {
  it("answers each call the same way for every SDK", async () => {
    const h = harness();
    const stranger = harness();
    const request = await stranger.activator.createRequest("activate");
    const activateBundle = await h.bundle(request);
    const renewBundle = await h.bundle(request, { kind: "renew" });
    // Import with no state record at all: no pending request, whatever the kind.
    expect(await offlineCode(h.activator.importBundle(activateBundle))).toBe("OFFLINE_NO_PENDING_REQUEST");
    expect(await offlineCode(h.activator.importBundle(renewBundle))).toBe("OFFLINE_NO_PENDING_REQUEST");
    // A renewal request with nothing installed, and verification with no record.
    expect(await offlineCode(h.activator.createRequest("renew"))).toBe("STATE_MISSING");
    expect(await offlineCode(h.activator.verifyInstalled())).toBe("STATE_MISSING");
    // The same once a record exists: a pending activation answers a renewal bundle as a mismatch, never STATE_MISSING or OUTDATED.
    await h.activator.createRequest("activate");
    expect(await offlineCode(h.activator.importBundle(renewBundle))).toBe("OFFLINE_NONCE_MISMATCH");
    expect(await offlineCode(h.activator.createRequest("renew"))).toBe("STATE_MISSING");
    expect(await offlineCode(h.activator.verifyInstalled())).toBe("STATE_MISSING");
  });
});

describe("tombstones on every read (A26)", () => {
  it("refuses an installed bundle whose jti was revoked, in verifyInstalled and in status", async () => {
    const h = harness();
    await activate(h);
    const state = await peek(h);
    await seed(h, { ...state, tombstones: [state.installed?.jti as string] });
    expect(await offlineCode(h.restart().verifyInstalled())).toBe("OFFLINE_BUNDLE_REVOKED");
    expect(await offlineCode(h.restart().status())).toBe("OFFLINE_BUNDLE_REVOKED");
  });
});

describe("no lost updates (A27)", () => {
  it("takes the backend's lock around every write and no lock for a plain read", async () => {
    const h = harness();
    await h.activator.status();
    await h.activator.pendingReceipts().catch(() => undefined);
    const readsOnly = h.backend.locks;
    await activate(h);
    expect(h.backend.locks).toBeGreaterThan(readsOnly);
    const afterActivation = h.backend.locks;
    await h.activator.status();
    await h.activator.trustedNow();
    expect(h.backend.locks).toBe(afterActivation);
  });

  it("keeps a deactivation that lands between verifyInstalled's check and its time-mark write", async () => {
    const h = harness();
    await activate(h);
    const other = h.restart();
    h.clock.now = T0 + 120; // far enough past the stored mark that verifyInstalled wants to write
    h.backend.beforeLock = async () => {
      await other.createDeactivationReceipt();
    };
    // The verification itself was fine when it ran; the stale record is not written back.
    const outcome = await caught(h.activator.verifyInstalled());
    expect(outcome).toBeInstanceOf(OfflineError);
    const state = await peek(h);
    expect(state.installed).toBeUndefined();
    expect(state.tombstones).toHaveLength(1);
    expect(state.receipts).toHaveLength(1);
    expect(state.high_water).toBeLessThanOrEqual(T0 + 120);
  });

  it("raises the mark on the fresh record when nothing else changed", async () => {
    const h = harness();
    await activate(h);
    const other = h.restart();
    h.clock.now = T0 + 120;
    h.backend.beforeLock = async () => {
      await other.createRequest("renew");
    };
    await h.activator.verifyInstalled();
    const state = await peek(h);
    expect(state.pending?.kind).toBe("renew");
    expect(state.high_water).toBe(T0 + 120);
  });

  it("serialises two activators' writes through the backend lock", async () => {
    const h = harness();
    const other = h.restart();
    const [a, b] = await Promise.all([h.activator.createRequest("activate"), other.createRequest("activate")]);
    expect(b.text).toBe(a.text);
  });
});

describe("receipts dated in the future (A28)", () => {
  it("are re-minted when more than 300 s ahead of the trusted time", async () => {
    const h = harness();
    await activate(h);
    h.clock.now = T0 + 1000; // the clock ran ahead while the receipt was made
    const first = (await h.activator.createDeactivationReceipt()).text;
    h.clock.now = T0;
    const [shown] = await h.activator.pendingReceipts();
    expect(shown?.request.text).not.toBe(first);
    expect(shown?.createdAt).toBe(T0);
  });

  it("are left alone at exactly 300 s ahead", async () => {
    const h = harness();
    await activate(h);
    h.clock.now = T0 + 300;
    const first = (await h.activator.createDeactivationReceipt()).text;
    h.clock.now = T0;
    expect((await h.activator.pendingReceipts())[0]?.request.text).toBe(first);
  });
});

describe("the result matches the record that was written (A34)", () => {
  it("verifies the fresh record once more when a renewal landed meanwhile, and reports that bundle (A34b)", async () => {
    const h = harness();
    await activate(h);
    const oldJti = (await peek(h)).installed?.jti as string;
    h.clock.now = T0 + 10 * DAY;
    h.backend.beforeLock = async () => {
      const other = h.restart();
      const request = await other.createRequest("renew");
      await other.importBundle(await h.bundle(request));
    };
    const verified = await h.activator.verifyInstalled();
    const state = await peek(h);
    expect(state.installed?.jti).not.toBe(oldJti);
    expect(verified.bundle.jti).toBe(state.installed?.jti);
    expect(verified.bundle.kind).toBe("renew");
    expect(state.high_water).toBe(T0 + 10 * DAY);
  });

  it("answers OFFLINE_BUNDLE_REVOKED when the bundle that replaced it is already revoked", async () => {
    const h = harness();
    await activate(h);
    h.clock.now = T0 + 120;
    const other = "01926b3e-0000-7000-8000-0000000000c9";
    h.backend.beforeLock = async () => {
      const state = await peek(h);
      await seed(h, { ...state, installed: { ...(state.installed as NonNullable<typeof state.installed>), jti: other }, tombstones: [other] });
    };
    expect(await offlineCode(h.activator.verifyInstalled())).toBe("OFFLINE_BUNDLE_REVOKED");
  });

  it("answers OFFLINE_BUNDLE_REVOKED when the swapped-out bundle was tombstoned", async () => {
    const h = harness();
    await activate(h);
    const jti = (await peek(h)).installed?.jti as string;
    h.clock.now = T0 + 120;
    h.backend.beforeLock = async () => {
      await h.restart().createDeactivationReceipt();
    };
    expect(await offlineCode(h.activator.verifyInstalled())).toBe("OFFLINE_BUNDLE_REVOKED");
    expect((await peek(h)).tombstones).toContain(jti);
  });

  it("never creates a record from nothing when the state vanished meanwhile", async () => {
    const h = harness();
    await activate(h);
    h.clock.now = T0 + 120;
    h.backend.beforeLock = async () => {
      h.backend.inner = new MemoryStateBackend();
    };
    expect(await offlineCode(h.activator.verifyInstalled())).toBe("STATE_MISSING");
    expect(await h.backend.inner.load()).toBeUndefined();
  });
});

describe("receipts are re-minted on trusted time and never hidden (A36)", () => {
  const DAYS = 24 * 3600;

  async function withReceipt(h: Harness): Promise<string> {
    await activate(h);
    return (await h.activator.createDeactivationReceipt()).text;
  }

  it("ages a receipt on the trusted time, so a rolled-back system clock cannot keep it", async () => {
    const h = harness();
    const first = await withReceipt(h);
    await seed(h, { ...(await peek(h)), high_water: T0 + 9 * DAYS });
    h.clock.now = T0 + DAYS; // the system clock was turned back behind the stored mark
    const tolerant = h.restart({ rollbackTolerance: 3600 });
    const [shown] = await tolerant.pendingReceipts();
    expect(shown?.request.text).not.toBe(first);
    expect(shown?.createdAt).toBe(T0 + 9 * DAYS);
  });

  it("still returns the re-minted receipt when persisting it fails", async () => {
    const h = harness();
    const first = await withReceipt(h);
    h.clock.now = T0 + 8 * DAYS;
    h.backend.failStore = new Error("disk full");
    const [shown] = await h.activator.pendingReceipts();
    expect(shown?.request.text).not.toBe(first);
    expect(shown?.createdAt).toBe(T0 + 8 * DAYS);
    h.backend.failStore = undefined;
    expect((await peek(h)).receipts[0]?.text).toBe(first); // nothing was stored
  });

  it("re-mints at most once per window even while persisting keeps failing", async () => {
    const h = harness();
    await withReceipt(h);
    h.clock.now = T0 + 8 * DAYS;
    h.backend.failStore = new Error("disk full");
    const a = (await h.activator.pendingReceipts())[0]?.request.text;
    h.clock.now += 5;
    const b = (await h.activator.pendingReceipts())[0]?.request.text;
    expect(b).toBe(a);
  });

  it("returns the receipt of createDeactivationReceipt with nothing installed although the persist fails", async () => {
    const h = harness();
    const first = await withReceipt(h);
    h.clock.now = T0 + 8 * DAYS;
    h.backend.failStore = new Error("disk full");
    const shown = await h.activator.createDeactivationReceipt();
    expect(shown.text).not.toBe(first);
  });
});

describe("read-only calls never touch the disk (A35)", () => {
  it("creates neither the state directory nor a lock for calls that change nothing", async () => {
    const dir = path.join(os.tmpdir(), `tamga-ro-${process.pid}-${Date.now()}`, "state");
    const h = harness({ state: new FileStateBackend(dir) });
    try {
      expect(await h.activator.pendingReceipts()).toEqual([]);
      await h.activator.discardPending();
      await h.activator.clearDeactivationReceipt("01926b3e-0000-7000-8000-0000000000aa");
      expect((await h.activator.status()).state).toBe("none");
      expect(await offlineCode(h.activator.verifyInstalled())).toBe("STATE_MISSING");
      expect(await offlineCode(h.activator.pendingRequest())).toBe("OFFLINE_NO_PENDING_REQUEST");
      expect(fs.existsSync(path.dirname(dir))).toBe(false);
    } finally {
      fs.rmSync(path.dirname(dir), { recursive: true, force: true });
    }
  });
});

describe("a third-party withLock is held to its contract (JTS-2)", () => {
  function backendWith(withLock: (task: () => Promise<unknown>) => Promise<unknown>): { activator: OfflineActivator; backend: SpyBackend } {
    const h = harness();
    const inner = h.backend.inner;
    const state = { load: () => inner.load(), store: (data: Uint8Array) => inner.store(data), withLock };
    return { activator: h.restart({ state: state as never }), backend: h.backend };
  }

  it("reports a lock that cannot be taken as a backend error", async () => {
    const { activator } = backendWith(() => Promise.reject(new Error("EACCES")));
    const error = await caught(activator.createRequest("activate"));
    expect(error).toBeInstanceOf(OfflineError);
    expect((error as OfflineError).kind).toBe("backend");
  });

  it("refuses a lock that returns without running the task", async () => {
    const { activator } = backendWith(() => Promise.resolve(undefined));
    expect(((await caught(activator.createRequest("activate"))) as OfflineError).kind).toBe("backend");
  });

  it("refuses a lock that runs the task twice", async () => {
    const { activator } = backendWith(async (task) => {
      await task();
      return task();
    });
    expect(((await caught(activator.createRequest("activate"))) as OfflineError).kind).toBe("backend");
  });

  it("keeps a committed write when only the release fails", async () => {
    const { activator, backend } = backendWith(async (task) => {
      await task();
      throw new Error("release failed");
    });
    const request = await activator.createRequest("activate");
    expect(request.text.startsWith("tor1.")).toBe(true);
    expect((await peek({ backend } as unknown as Harness)).pending).toBeDefined();
  });

  it("reports the task's own error rather than the lock's", async () => {
    const { activator } = backendWith(async (task) => {
      await task().catch(() => undefined);
      throw new Error("release failed too");
    });
    const error = await caught(activator.createRequest("renew"));
    expect((error as OfflineError).code).toBe("STATE_MISSING");
  });
});

describe("receipts survive a failing lock and a bad key set (R2-JSEC-2, R2-JSEC-L2, R2-JTS-L7)", () => {
  it("still lists a re-minted receipt when the lock cannot be taken", async () => {
    const h = harness();
    await activate(h);
    const first = (await h.activator.createDeactivationReceipt()).text;
    h.clock.now = T0 + 8 * DAY;
    const inner = h.backend.inner;
    const state = {
      load: () => inner.load(),
      store: (data: Uint8Array) => inner.store(data),
      withLock: () => Promise.reject(new Error("EACCES: the lock directory is read-only")),
    };
    const [shown] = await h.restart({ state: state as never }).pendingReceipts();
    expect(shown?.request.text).not.toBe(first);
    expect(shown?.createdAt).toBe(T0 + 8 * DAY);
  });

  it("refuses a key set whose size disagrees with its key ids", () => {
    const h = harness();
    const liar = { find: () => new Uint8Array(1), has: () => true, isLive: () => true, keyIds: ["a1", "b2"], size: 5 };
    expect(() => h.restart({ trustedKeys: liar as never })).toThrow(OfflineError);
  });

  it("refuses a key set that lists a key it cannot return", () => {
    const h = harness();
    const hollow = { find: () => undefined, has: () => true, isLive: () => true, keyIds: ["a1"], size: 1 };
    expect(() => h.restart({ trustedKeys: hollow as never })).toThrow(OfflineError);
  });
});

describe("no re-entrant locking (A36c)", () => {
  /** Fails the test, rather than hanging it, when the call does not settle in two seconds. */
  async function within2s<T>(promise: Promise<T>): Promise<T> {
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error("deadlocked: the call did not settle within 2 s")), 2000);
    });
    try {
      return await Promise.race([promise, timeout]);
    } finally {
      clearTimeout(timer);
    }
  }

  /** A stale receipt, then a second seat that another activator hands back inside the first one's lock hook. */
  async function staleReceiptAndConcurrentHandBack(): Promise<{ h: Harness; staleText: string }> {
    const h = harness();
    await activate(h);
    const staleText = (await h.activator.createDeactivationReceipt()).text;
    await activate(h, { claims: { iat: T0, jti: "01926b3e-0000-7000-8000-0000000000d7" }, machineId: SECOND_MACHINE });
    h.clock.now = T0 + 8 * DAY;
    h.backend.beforeLock = async () => {
      await within2s(h.restart().createDeactivationReceipt());
    };
    return { h, staleText };
  }

  it("createDeactivationReceipt re-shows and re-mints a stale receipt without taking the lock twice", async () => {
    const { h, staleText } = await staleReceiptAndConcurrentHandBack();
    const shown = await within2s(h.activator.createDeactivationReceipt());
    expect(shown.text.startsWith("tor1.")).toBe(true);
    const state = await peek(h);
    expect(state.installed).toBeUndefined(); // the other activator's hand-back did land
    expect(state.receipts).toHaveLength(2);
    expect(state.receipts.map((r) => r.text)).not.toContain(staleText);
  });

  it("pendingReceipts re-mints a stale receipt without taking the lock twice", async () => {
    const { h, staleText } = await staleReceiptAndConcurrentHandBack();
    const shown = await within2s(h.activator.pendingReceipts());
    expect(shown).toHaveLength(2);
    expect(shown.map((r) => r.request.text)).not.toContain(staleText);
  });
});

describe("the injected clock (JSEC-9)", () => {
  it.each([[-1], [1e300], [Number.NaN], [Infinity]])("refuses %s before any record is written", async (value) => {
    const h = harness();
    h.clock.now = value;
    const error = await caught(h.activator.createRequest("activate"));
    expect(error).toBeInstanceOf(OfflineError);
    expect((error as OfflineError).kind).toBe("config");
    expect(h.backend.stores).toBe(0);
  });

  it("rounds a fractional clock down", async () => {
    const h = harness();
    h.clock.now = T0 + 0.9;
    expect(await h.activator.trustedNow()).toBe(T0);
  });
});

describe("hostile keys in stored and signed JSON (JSEC-12)", () => {
  it("ignores a __proto__ member in a signed bundle payload without touching Object.prototype", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    const good = JSON.parse(Buffer.from((await h.bundle(request)).split("\n").filter((l) => !l.startsWith("-----")).join(""), "base64").toString()) as { enc: string };
    const payload = JSON.parse(Buffer.from(good.enc, "base64").toString()) as Record<string, unknown>;
    const text = JSON.stringify(payload).replace('"data":', '"__proto__":{"polluted":true},"data":');
    const bundle = await h.bundle(request, { payload: text });
    await h.activator.importBundle(bundle);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect((await peek(h)).installed).toBeDefined();
  });
});

describe("canonical storage (A29)", () => {
  it("stores the signed enc and sig re-armoured, never the raw text", async () => {
    const h = harness();
    const request = await h.activator.createRequest("activate");
    const bundle = await h.bundle(request, { envelope: { future: "x".repeat(50_000) } });
    const padded = `\n\n${bundle.replaceAll("\n", " \t\r\n")}${" ".repeat(100_000)}\n`;
    await h.activator.importBundle(padded);
    const stored = (await peek(h)).installed?.bundle as string;
    const body = bundle.split("\n").filter((line) => !line.startsWith("-----")).join("");
    const { enc, sig } = JSON.parse(Buffer.from(body, "base64").toString("utf8")) as { enc: string; sig: string };
    expect(stored).toBe(wrapOfflineBundle(enc, sig));
    expect(stored.length).toBeLessThan(bundle.length);
    expect(stored).not.toContain("future");
    expect(stored.startsWith("-----BEGIN TAMGA OFFLINE BUNDLE-----\n")).toBe(true);
    expect(stored.split("\n").every((line) => line.length <= 64)).toBe(true);
    await expect(h.restart().verifyInstalled()).resolves.toBeDefined();
  });
});

describe("trusted keys through the public constructor", () => {
  it("refuses a retired key at import and accepts it at verify", async () => {
    const { SigningKeySet: PublicKeySet } = await import("../src/index.js");
    const h = harness();
    const request = await h.activator.createRequest("activate");
    const bundle = await h.bundle(request);
    const newer = TestSigningKey.generate();
    const retiredSet = PublicKeySet.fromPublicKeys([newer.publicKeyBase64], { retired: [h.key.publicKeyBase64] });
    expect(await offlineCode(h.restart({ trustedKeys: retiredSet }).importBundle(bundle))).toBe("OFFLINE_BUNDLE_INVALID");
    await h.activator.importBundle(bundle);
    await expect(h.restart({ trustedKeys: retiredSet }).verifyInstalled()).resolves.toBeDefined();
  });
});

describe("less common configurations and branches", () => {
  it("uses the wall clock when none is injected", async () => {
    const h = harness();
    const live = new OfflineActivator({
      accountId: TEST_DEFAULTS.accountId,
      productId: TEST_DEFAULTS.productId,
      licenseKey: LICENSE_KEY,
      trustedKeys: h.keys,
      fingerprint: FINGERPRINT,
      state: new SpyBackend(),
    });
    const now = Math.floor(Date.now() / 1000);
    expect(Math.abs((await live.trustedNow()) - now)).toBeLessThan(5);
  });

  it("passes an OfflineError from a backend through unchanged", async () => {
    const h = harness();
    h.backend.failLoad = OfflineError.stateTampered("by the backend") as unknown as Error;
    expect(await offlineCode(h.activator.status())).toBe("STATE_TAMPERED");
  });

  it("accepts the optional verification rules", async () => {
    const h = harness({ verifyOptions: { requiredEntitlements: [], enforceLicenseState: true, requireExpiry: false } });
    const request = await h.activator.createRequest("activate");
    await expect(h.activator.importBundle(await h.bundle(request))).resolves.toBeDefined();
  });

  it("accepts a detected hardware fingerprint", async () => {
    const detected = detectFingerprintSync(TEST_DEFAULTS.accountId);
    const h = harness({ fingerprint: detected });
    const request = await h.activator.createRequest("activate");
    await expect(h.activator.importBundle(await h.bundle(request, { fingerprint: detected.value }))).resolves.toBeDefined();
  });

  it("renders as redacted text for both inspectors", () => {
    const h = harness();
    expect(inspect(h.activator)).not.toContain(LICENSE_KEY);
    const deno = (h.activator as unknown as Record<symbol, () => string>)[Symbol.for("Deno.customInspect")];
    expect(deno?.call(h.activator)).not.toContain(LICENSE_KEY);
  });

  it("works with a state backend that has no lock of its own", async () => {
    const h = harness();
    const inner = h.backend.inner;
    const lockless = { load: () => inner.load(), store: (data: Uint8Array) => inner.store(data) };
    const activator = h.restart({ state: lockless });
    const request = await activator.createRequest("activate");
    await activator.importBundle(await h.bundle(request));
    await expect(activator.verifyInstalled()).resolves.toBeDefined();
  });

  it("refuses a licence file whose id differs from the configured licence even when the payload names the configured one", async () => {
    const h = harness({ licenseId: TEST_DEFAULTS.licenseId });
    const request = await h.activator.createRequest("activate");
    const claims = { iat: T0, exp: T0 + 365 * DAY };
    const licenseFile = await buildLicenseFile({ signingKey: h.key, encrypt: true, licenseKey: LICENSE_KEY, id: OTHER_LICENSE_ID, claims });
    const machineFile = await buildMachineFile({
      signingKey: h.key,
      encrypt: true,
      licenseKey: LICENSE_KEY,
      fingerprint: FINGERPRINT,
      id: TEST_DEFAULTS.machineId,
      licenseId: OTHER_LICENSE_ID,
      claims,
    });
    const error = await caught(h.activator.importBundle(await h.bundle(request, { licenseFile, machineFile, claims })));
    expect(error).toBeInstanceOf(CheckoutError);
    expect((error as CheckoutError).kind).toBe("license-mismatch");
  });

  it("answers a renewal with STATE_MISSING when the record has a renewal pending and nothing installed", async () => {
    const h = harness();
    const pendingActivate = await h.activator.createRequest("activate");
    await activate(h);
    const renewal = await h.activator.createRequest("renew");
    const renewBundle = await h.bundle(renewal, { kind: "renew" });
    const state = await peek(h);
    await seed(h, withoutInstalled(state));
    expect(pendingActivate.text).not.toBe(renewal.text);
    expect(await offlineCode(h.restart().importBundle(renewBundle))).toBe("STATE_MISSING");
  });

  it("fails the time-mark write when the bundle vanished without a tombstone while verifying", async () => {
    const h = harness();
    await activate(h);
    h.clock.now = T0 + 120;
    h.backend.beforeLock = async () => {
      await seed(h, withoutInstalled(await peek(h)));
    };
    expect(await offlineCode(h.activator.verifyInstalled())).toBe("STATE_MISSING");
  });
});

describe("a damaged or foreign state record", () => {
  async function tamper(h: Harness): Promise<void> {
    const blob = (await h.backend.inner.load()) as Uint8Array;
    const copy = new Uint8Array(blob);
    copy[copy.length - 1] = (copy[copy.length - 1] ?? 0) ^ 1;
    await h.backend.inner.store(copy);
  }

  it("is STATE_TAMPERED from every read, and nothing but an activation resets it (A1)", async () => {
    const h = harness();
    await activate(h);
    await tamper(h);
    for (const call of [
      () => h.activator.status(),
      () => h.activator.verifyInstalled(),
      () => h.activator.pendingRequest(),
      () => h.activator.createRequest("renew"),
      () => h.activator.createDeactivationReceipt(),
      () => h.activator.trustedNow(),
      () => h.activator.discardPending(),
      () => h.activator.pendingReceipts(),
      () => h.activator.clearDeactivationReceipt("x"),
    ]) {
      expect(await offlineCode(call())).toBe("STATE_TAMPERED");
    }
  });

  it("restarts from an empty record on an activation request, losing the mark, tombstones and receipts (A1, A1a, A1b)", async () => {
    const h = harness();
    const bundle = await activate(h);
    await h.activator.createDeactivationReceipt();
    h.clock.now = T0 + 5 * DAY;
    await tamper(h);
    h.clock.now = T0;
    const request = await h.activator.createRequest("activate");
    const state = await peek(h);
    expect(state.tombstones).toEqual([]);
    expect(state.receipts).toEqual([]);
    expect(state.pending?.text).toBe(request.text);
    expect(await h.activator.trustedNow()).toBe(T0);
    await expect(h.activator.importBundle(bundle)).rejects.toBeInstanceOf(OfflineError);
  });

  it("does not open under another licence key or another fingerprint", async () => {
    const h = harness();
    await activate(h);
    expect(await offlineCode(h.restart({ licenseKey: "ANOTHER-KEY" }).status())).toBe("STATE_TAMPERED");
    expect(await offlineCode(h.restart({ fingerprint: "another-machine" }).status())).toBe("STATE_TAMPERED");
  });

  it("wraps what a failing backend throws into one backend error with the cause", async () => {
    const h = harness();
    h.backend.failLoad = new Error("io error");
    const error = await caught(h.activator.status());
    expect(error).toBeInstanceOf(OfflineError);
    expect((error as OfflineError).kind).toBe("backend");
    expect((error as OfflineError).cause).toBe(h.backend.failLoad);
  });

  it("starts empty for a store that has nothing", async () => {
    const h = harness();
    expect(await h.activator.status()).toEqual({ state: "none", receiptOutstanding: false });
    await seed(h, emptyState());
    expect(await h.restart().status()).toEqual({ state: "none", receiptOutstanding: false });
  });
});
