/**
 * Browser build of the native ML-DSA-87 lookup: there is no `node:crypto`, so
 * there is no native verifier and `src/crypto/mlDsa.ts` uses
 * `@noble/post-quantum`. `tsup.config.ts` substitutes this file for
 * `mlDsaNative.ts` in the browser bundle, which therefore never contains
 * `getBuiltinModule` (`scripts/bundle-check.mjs` proves it).
 */

import type { MlDsa87Verify } from "./mlDsaNative.js";

export type { MlDsa87Verify } from "./mlDsaNative.js";

export function loadNativeMlDsa87(_probeKeySpki: Uint8Array): MlDsa87Verify | undefined {
  return undefined;
}
