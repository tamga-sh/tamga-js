---
"@tamga/sdk": patch
---

Add `@tamga/sdk/testing`, a test-only subpath for signing your own test fixtures. Every Tamga signature is ML-DSA-87 under a per-format FIPS 204 context, so an application could no longer sign a throwaway licence file in its own tests without re-implementing the wire format. The subpath generates a throwaway ML-DSA-87 key and builds signed artefacts in the exact server format, for the SDK's public verifiers to accept.

- `TestSigningKey`: `generate()`, `fromSeed(seed)`, `publicKeySpki`, `publicKeyBase64`, `kid`, `sign(message, context)` with one of `SIGNING_CONTEXTS` (and `signWithRawContext` for negative tests). It signs through `@noble/post-quantum`, so it runs on every runtime the SDK supports, and cannot import any other private key.
- `buildLicenseFile` and `buildMachineFile`, plain or encrypted, with `licensePayload` / `machinePayload` for a minimal valid payload (every field overridable) or a raw `payload` signed as is; `buildOfflineProofV3`; `buildSignedValidationResponse` and `validationResponseBody`; `testKeySet` for a key set with live and retired keys.

The main entry point never imports the subpath, so the production and browser bundles are unchanged. It is for test code only: never embed a test public key in a build you ship, and never use a test key with real data. The production verification path is untouched.
