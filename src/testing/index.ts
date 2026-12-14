/**
 * `@tamga/sdk/testing` — a test-only signer and builders for signed artefacts.
 *
 * Since every Tamga signature is ML-DSA-87 under a per-format FIPS 204 context,
 * an application can no longer sign its own throwaway licence files with a
 * generic crypto library in a few lines. This module generates a throwaway
 * ML-DSA-87 key and builds licence files, machine files, offline proofs, offline-activation
 * bundles and signed validation responses in the exact server format, so your tests can
 * feed them to this SDK's public verifiers.
 *
 * ⚠️ **Test-only.** Import it from test code only; the main entry point
 * (`@tamga/sdk`) never imports it, so it is not part of a production bundle
 * unless you put it there. Never embed a test public key in a shipped build,
 * and never use a test key with real data.
 */

export { TestSigningKey, TEST_KEY_SEED_LENGTH } from "./key.js";
export {
  licensePayload,
  machinePayload,
  TEST_DEFAULTS,
} from "./payloads.js";
export type {
  TestFileClaims,
  TestLicensePayloadOptions,
  TestMachinePayloadOptions,
  TestPayload,
  TestPayloadOptions,
} from "./payloads.js";
export { buildLicenseFile, buildMachineFile, TEST_ALG_ENCRYPTED, TEST_ALG_PLAIN } from "./files.js";
export type { BuildLicenseFileOptions, BuildMachineFileOptions } from "./files.js";
export { buildOfflineBundle, wrapOfflineBundle, TEST_ALG_OFFLINE_BUNDLE } from "./offline.js";
export type { BuildOfflineBundleOptions } from "./offline.js";
export { buildOfflineProofV3 } from "./proof.js";
export type { BuildOfflineProofOptions } from "./proof.js";
export { buildSignedValidationResponse, validationResponseBody } from "./response.js";
export type { BuildSignedResponseOptions, TestValidationBodyOptions } from "./response.js";
export { testKeySet } from "./keySet.js";
export type { TestKeySetOptions } from "./keySet.js";
