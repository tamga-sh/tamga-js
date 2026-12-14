import { SigningKeySet } from "../../src/checkout/keySet.js";
import { OfflineActivator, type OfflineActivatorConfig } from "../../src/offline/activator.js";
import { MemoryStateBackend, type StateBackend } from "../../src/offline/state.js";
import type { OfflineRequest } from "../../src/offline/request.js";
import { buildOfflineBundle, type BuildOfflineBundleOptions } from "../../src/testing/offline.js";
import { TestSigningKey } from "../../src/testing/key.js";
import { testKeySet } from "../../src/testing/keySet.js";
import { TEST_DEFAULTS } from "../../src/testing/payloads.js";

export const T0 = 1_800_000_000;
export const FINGERPRINT = "offline-test-fingerprint-0001";
export const LICENSE_KEY = "TAMGA-OFFLINE-TEST-KEY-0001";
export const OTHER_LICENSE_ID = "01926b3e-0000-7000-8000-000000000099";

/** A state backend that counts its calls and can be made to fail. */
export class SpyBackend implements StateBackend {
  readonly inner = new MemoryStateBackend();
  stores = 0;
  loads = 0;
  failStore: Error | undefined;
  failLoad: Error | undefined;
  /** Runs just before the lock is taken, where a test lets another activator slip in. */
  beforeLock: (() => Promise<void>) | undefined;
  locks = 0;
  async withLock<T>(task: () => Promise<T>): Promise<T> {
    const hook = this.beforeLock;
    this.beforeLock = undefined;
    if (hook !== undefined) await hook();
    this.locks += 1;
    return this.inner.withLock(task);
  }
  async load(): Promise<Uint8Array | undefined> {
    this.loads += 1;
    if (this.failLoad !== undefined) throw this.failLoad;
    return this.inner.load();
  }
  async store(data: Uint8Array): Promise<void> {
    if (this.failStore !== undefined) throw this.failStore;
    this.stores += 1;
    await this.inner.store(data);
  }
}

export interface Harness {
  key: TestSigningKey;
  keys: SigningKeySet;
  backend: SpyBackend;
  clock: { now: number };
  activator: OfflineActivator;
  /** A second activator over the same store, key and clock (a restarted process). */
  restart(overrides?: Partial<OfflineActivatorConfig>): OfflineActivator;
  /** A bundle answering `request`, signed by the harness key. */
  bundle(request: OfflineRequest, options?: Partial<BuildOfflineBundleOptions>): Promise<string>;
}

export function harness(overrides: Partial<OfflineActivatorConfig> = {}): Harness {
  const key = TestSigningKey.generate();
  const keys = testKeySet(key);
  const backend = new SpyBackend();
  const clock = { now: T0 };
  const config = (extra: Partial<OfflineActivatorConfig>): OfflineActivatorConfig => ({
    accountId: TEST_DEFAULTS.accountId,
    productId: TEST_DEFAULTS.productId,
    licenseKey: LICENSE_KEY,
    trustedKeys: keys,
    fingerprint: FINGERPRINT,
    state: backend,
    clock: () => clock.now,
    ...overrides,
    ...extra,
  });
  return {
    key,
    keys,
    backend,
    clock,
    activator: new OfflineActivator(config({})),
    restart: (extra = {}) => new OfflineActivator(config(extra)),
    bundle: (request, options = {}) =>
      buildOfflineBundle({
        signingKey: key,
        request: request.text,
        licenseKey: LICENSE_KEY,
        fingerprint: FINGERPRINT,
        claims: { iat: clock.now },
        ttlSeconds: 365 * 24 * 3600,
        ...options,
      }),
  };
}
