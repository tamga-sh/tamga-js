/**
 * Bundles minted by the real server code (`test/fixtures/offline/server-bundles`,
 * see PROVENANCE.md there), imported through the real activator: what the Rust
 * issuer signs is what this SDK installs, byte for byte.
 */

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { SigningKeySet } from "../src/checkout/keySet.js";
import { OfflineActivator } from "../src/offline/activator.js";
import { base64UrlDecode, sha256Hex } from "../src/offline/encoding.js";
import { OfflineError } from "../src/offline/errors.js";
import { MemoryStateBackend, StateSealer, emptyState } from "../src/offline/state.js";

interface ServerCase {
  after: string | null;
  bundle_file: string;
  device_fingerprint: string;
  expect: string;
  iat: number;
  jti: string;
  kind: "activate" | "renew";
  request_digest: string;
  request_nonce: string;
  request_text: string;
  valid_at: number;
  exp: number;
}

const dir = fileURLToPath(new URL("./fixtures/offline/server-bundles/", import.meta.url));
const manifest = JSON.parse(readFileSync(`${dir}manifest.json`, "utf8")) as {
  account_id: string;
  product_id: string;
  license_id: string;
  machine_id: string;
  license_key: string;
  fingerprint: string;
  public_key_b64: string;
  kid: string;
  cases: Record<string, ServerCase>;
};

const bundleText = (c: ServerCase): string => readFileSync(`${dir}${c.bundle_file}`, "utf8");

function requestIat(text: string): number {
  const bytes = base64UrlDecode(text.slice(5)) as Uint8Array;
  return (JSON.parse(new TextDecoder().decode(bytes)) as { iat: number }).iat;
}

/** An activator on `fingerprint` over `backend`, its clock at `clock.now`. */
function activatorFor(backend: MemoryStateBackend, fingerprint: string, clock: { now: number }): OfflineActivator {
  return new OfflineActivator({
    accountId: manifest.account_id,
    productId: manifest.product_id,
    licenseKey: manifest.license_key,
    trustedKeys: SigningKeySet.fromPublicKeys([manifest.public_key_b64]),
    fingerprint,
    state: backend,
    clock: () => clock.now,
  });
}

/** Records `c`'s request as the pending one, the way `createRequest` would have. */
async function seedPending(backend: MemoryStateBackend, fingerprint: string, c: ServerCase): Promise<void> {
  const sealer = new StateSealer(manifest.license_key, manifest.account_id, manifest.product_id, fingerprint);
  const current = (await backend.load()) === undefined ? emptyState() : await sealer.open((await backend.load()) as Uint8Array);
  await backend.store(
    await sealer.seal({
      ...current,
      pending: { kind: c.kind, nonce: c.request_nonce, digest: c.request_digest, text: c.request_text, created: requestIat(c.request_text) },
    }),
  );
}

async function importCase(
  backend: MemoryStateBackend,
  fingerprint: string,
  clock: { now: number },
  c: ServerCase,
): Promise<ReturnType<OfflineActivator["importBundle"]>> {
  await seedPending(backend, fingerprint, c);
  clock.now = c.valid_at;
  return activatorFor(backend, fingerprint, clock).importBundle(bundleText(c));
}

describe("server-minted bundles", () => {
  const cases = Object.entries(manifest.cases);

  it("the manifest names the key the bundles carry", () => {
    expect(Object.keys(manifest.cases).sort()).toEqual(["activate_valid", "activate_wrong_fingerprint", "renew_older_than_activation", "renew_valid"]);
    expect(SigningKeySet.fromPublicKeys([manifest.public_key_b64]).keyIds).toEqual([manifest.kid]);
  });

  it("installs the activation, then verifies it at its validity time", async () => {
    const c = manifest.cases.activate_valid as ServerCase;
    const backend = new MemoryStateBackend();
    const clock = { now: c.valid_at };
    const verified = await importCase(backend, c.device_fingerprint, clock, c);
    expect(verified.bundle).toMatchObject({
      kind: "activate",
      jti: c.jti,
      keyId: manifest.kid,
      licenseId: manifest.license_id,
      machineId: manifest.machine_id,
      issuedAt: c.iat,
      expiresAt: c.exp,
    });
    expect(verified.license.license.id).toBe(manifest.license_id);
    expect((await activatorFor(backend, c.device_fingerprint, clock).verifyInstalled()).bundle.jti).toBe(c.jti);
  });

  it("refuses the activation on a device with another fingerprint", async () => {
    const c = manifest.cases.activate_wrong_fingerprint as ServerCase;
    const error = await importCase(new MemoryStateBackend(), c.device_fingerprint, { now: c.valid_at }, c).catch((e: unknown) => e);
    expect(error).toMatchObject({ code: "FINGERPRINT_MISMATCH" });
  });

  it("installs a renewal over the activation", async () => {
    const first = manifest.cases.activate_valid as ServerCase;
    const renew = manifest.cases.renew_valid as ServerCase;
    const backend = new MemoryStateBackend();
    const clock = { now: first.valid_at };
    await importCase(backend, first.device_fingerprint, clock, first);
    const verified = await importCase(backend, renew.device_fingerprint, clock, renew);
    expect(verified.bundle).toMatchObject({ kind: "renew", jti: renew.jti, issuedAt: renew.iat, expiresAt: renew.exp });
    expect((await activatorFor(backend, renew.device_fingerprint, clock).verifyInstalled()).bundle.jti).toBe(renew.jti);
  });

  it("refuses a renewal issued before the installed activation as OFFLINE_BUNDLE_OUTDATED", async () => {
    const first = manifest.cases.activate_valid as ServerCase;
    const older = manifest.cases.renew_older_than_activation as ServerCase;
    const backend = new MemoryStateBackend();
    const clock = { now: first.valid_at };
    await importCase(backend, first.device_fingerprint, clock, first);
    const error = await importCase(backend, older.device_fingerprint, clock, older).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(OfflineError);
    expect((error as OfflineError).code).toBe("OFFLINE_BUNDLE_OUTDATED");
  });

  it.each(cases.map(([name, c]) => [name, c] as const))("%s: the request text digests to the manifest's digest", (_name, c) => {
    expect(sha256Hex(c.request_text)).toBe(c.request_digest);
  });
});
