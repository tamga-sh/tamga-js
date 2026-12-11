/**
 * A `SigningKeySet` built from test keys.
 *
 * TEST-ONLY.
 */

import { SigningKeySet } from "@tamga/sdk";

import type { TestSigningKey } from "./key.js";

/** Options for {@link testKeySet}. */
export interface TestKeySetOptions {
  /**
   * Keys held but not live: they still verify files and proofs (as keys
   * published before a rotation do) but not signed validation responses.
   */
  retired?: readonly TestSigningKey[];
}

/**
 * A `SigningKeySet` holding the public halves of `current` (live) and, with
 * `options.retired`, of retired keys — the shape of an application's embedded
 * key set across a signing-key rotation.
 *
 * **Test-only**: never ship a set built from test keys.
 */
export function testKeySet(
  current: TestSigningKey | readonly TestSigningKey[],
  options: TestKeySetOptions = {},
): SigningKeySet {
  const live = Array.isArray(current) ? current : [current as TestSigningKey];
  return SigningKeySet.fromPublicKeys(
    live.map((key) => key.publicKeyBase64),
    { retired: (options.retired ?? []).map((key) => key.publicKeyBase64) },
  );
}
