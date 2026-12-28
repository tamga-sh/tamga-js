# @tamga/sdk

## 0.11.0

### Minor Changes

- 8b61880: Add verified artifact downloads (`downloadArtifact`), an `environment` client
  option (`Tamga-Environment`), an installation identity for containers
  (`InstallationIdentity`, accepted by `activateMachine`) and the heartbeat
  sequence (`pingHeartbeatWithSequence`, `startHeartbeat(…, { identity })`).

  `ValidationCode` now includes `CLONE_DETECTED`.

- 49358ea: Add `listReleases` and `getRelease`, the `package` option of `checkForUpgrade`
  (with `filetype: "oci"` it offers container image releases) and
  `attributes.releaseId` on artifacts.

### Patch Changes

- 8b61880: Fix `400` from `incrementEntitlementUsage` and `decrementEntitlementUsage` called
  without an amount: a request with no body no longer sends a `Content-Type`.
- 49358ea: A redirect answered by the artifact storage service is now an error instead of
  being followed.

## 0.10.0

### Minor Changes

- 2ebe124: Add offline (air-gapped) activation as the new `@tamga/sdk/offline` subpath, so the main entry does not grow: `OfflineActivator` builds activation, renewal and deactivation requests, imports the signed `.tamga` bundle, and re-verifies it at every start against a clock-rollback-proof trusted time, with a sealed state store (`FileStateBackend` on Node.js, any `StateBackend` elsewhere). `@tamga/sdk/testing` gains `buildOfflineBundle`, `wrapOfflineBundle` and `TEST_ALG_OFFLINE_BUNDLE`.

## 0.9.1

### Patch Changes

- d1d9b80: Add `@tamga/sdk/testing`, a test-only subpath for signing your own test fixtures. Every Tamga signature is ML-DSA-87 under a per-format FIPS 204 context, so an application could no longer sign a throwaway licence file in its own tests without re-implementing the wire format. The subpath generates a throwaway ML-DSA-87 key and builds signed artefacts in the exact server format, for the SDK's public verifiers to accept.

  - `TestSigningKey`: `generate()`, `fromSeed(seed)`, `publicKeySpki`, `publicKeyBase64`, `kid`, `sign(message, context)` with one of `SIGNING_CONTEXTS` (and `signWithRawContext` for negative tests). It signs through `@noble/post-quantum`, so it runs on every runtime the SDK supports, and cannot import any other private key.
  - `buildLicenseFile` and `buildMachineFile`, plain or encrypted, with `licensePayload` / `machinePayload` for a minimal valid payload (every field overridable) or a raw `payload` signed as is; `buildOfflineProofV3`; `buildSignedValidationResponse` and `validationResponseBody`; `testKeySet` for a key set with live and retired keys.

  The main entry point never imports the subpath, so the production and browser bundles are unchanged. It is for test code only: never embed a test public key in a build you ship, and never use a test key with real data. The production verification path is untouched.

## 0.9.0

### Minor Changes

- e91e1fb: Verify every Tamga signature as ML-DSA-87 (FIPS 204), each format under its own context string, as the Tamga API now signs. The API replaced Ed25519, ECDSA and every RSA scheme with no transition, so this release needs a server that signs with ML-DSA-87 and cannot read anything signed the old way.

  What you have to do:

  - Run on **Node.js 24.8 or later** (or Deno, Bun or a browser). 24.8 is the first Node whose `crypto.verify` takes the FIPS 204 `context`; Node 22 has no ML-DSA at all.
  - Embed your account's new ML-DSA-87 public key (the base64 `ml_dsa_87` key from `GET /signing-keys`, a 2614-byte SubjectPublicKeyInfo) and rebuild your `SigningKeySet` from it. Ed25519, ECDSA and RSA keys are refused.
  - Check out new license and machine files and generate new offline proofs. Anything issued under the old algorithms no longer verifies, and there is no fallback: an old `alg` string, a `v2.` or `v1x0.` proof, or a key that is not ML-DSA-87 is refused with an error.

  What changed in the code:

  - Files must declare exactly `base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87`. The signature must be 4627 bytes and verify under the format's own context: `tamga/license-file/v1`, `tamga/machine-file/v1`, `tamga/offline-proof/v3` or `tamga/validation-response/v1` (exported as `SIGNING_CONTEXTS`). The context comes from the verifier you call, never from the file; a machine file given to a licence-file verifier (or the reverse) is refused.
  - On Node the signature is checked by `node:crypto`, once a known signature has shown at load that it honours the context (Node 24.6 and 24.7 ignore it); on Deno, Bun and browsers, and wherever that check fails, by the new dependency `@noble/post-quantum`, pinned to exactly 0.8.0. `@noble/curves` is no longer a direct dependency. `mlDsa87Implementation()` reports which one runs.
  - Signed validation responses travel in the body. The SDK sends `Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce="…"`, verifies the `{"meta":{"signed":{…}}}` envelope strictly (an unknown, missing or duplicated member is refused; only the `keyid` key is tried) and returns the decoded inner body. It no longer sends `Accept-Encoding: identity`.
  - `signingKeyId` is the first 8 bytes of SHA-384 over the decoded public key (it used to be SHA-256 over the base64 text). `SigningKeySet.fromPublicKeys` throws `SigningKeyError` (`"invalid-key"`) for a key that is not ML-DSA-87, and `fromResources` keeps only `ml_dsa_87` keys.
  - `verifyAndDecryptMachineFile` and `verifyMachineFileWithClaims` no longer take a `scheme` argument: the public key now comes second.
  - Offline proofs are `v3.`: `verifyOfflineProofV2` is replaced by `verifyOfflineProofV3` (with `PROOF_V3_PREFIX` and the V3 types), `generateOfflineProof()` returns `{ machine, proof }` without `proofV2`, and `verifyOfflineProof`, `parseProofToken` and `PROOF_V2_PREFIX` are gone.
  - Removed exports: `verifyEd25519`, `verifyEcdsaP256`, `verifyRsaPkcs1`, `verifyRsaPss`, `UNBACKFILLED_ACCOUNT_KEY_ID`, and the `"scheme-not-supported"` (`CheckoutError`), `"no-published-signing-key"` (`SigningKeyError`) and `"verification-failed"` (`ProofError`) kinds. New: `verifyMlDsa87`, `isMlDsa87Spki`, `mlDsa87Implementation`, `SIGNING_CONTEXTS`, `SigningContext`, `ML_DSA_87_SIGNATURE_LENGTH`, `ML_DSA_87_SPKI_LENGTH`.
  - A file that no key in a `SigningKeySet` verifies is always `CheckoutError` `"crypto"`/`reason: "signature"`, with the set's kids in the message: the unverified file is no longer decoded or decrypted to read its `kid`. The `SigningKeyError` kind `"unknown-key-id"` and the `SigningKeyError.keyId` property are removed; an offline proof's `signature-invalid` message lists the kids too.
  - `SigningKeySet.fromResources` indexes each key by the kid computed from it and leaves out a resource whose served `id` disagrees (still reported in `mismatches`). Signed validation responses accept only a live key (`isLive`): a fetched key whose `status` is exactly `"active"` with no `retired` value, or a pinned key not passed in the new `fromPublicKeys(keys, { retired })` option. Files and offline proofs still accept every held key.
  - A `now` (files, proofs) or offline-proof `maxAge` that is not a finite number throws `RangeError`; `NaN` or `±Infinity` used to switch the expiry or age check off.
  - `LicenseScheme` is now `"ML_DSA_87_SIGN"` (null means the same). Reading a policy or license never throws on an unfamiliar `scheme` string.

## 0.8.0

### Minor Changes

- 02bf098: Model how the server rates a machine's fingerprint (tamga-api 0.5.2). Additive: every new property is optional, so existing code and older servers keep working.

  - `Machine.attributes` gains `fingerprint_scheme`, `fingerprint_source`, `fingerprint_strength` and `fingerprint_below_minimum` (read-only). `fingerprintStrengthOf(attributes)` reads an absent strength (an older server, or a `.mach` file issued before it) as `"UNREPORTED"`.
  - New `FingerprintStrength` type: `"HARDWARE" | "HARDWARE_WEAK" | "OS_INSTALL" | "CUSTOM" | "UNREPORTED"` plus `(string & {})`, so a level a newer server adds keeps its string. It is the server's rating, not the lower-case `strength` that `detectFingerprint` returns.
  - `Policy.attributes.fingerprint_min_strength` (optional, `null` or absent means no minimum). Warn-only: the server never refuses an activation over it.
  - `listMachines({ fingerprintStrength: [...] })` sends one comma-separated `filter[fingerprint_strength]`; an empty array sends nothing.

## 0.7.0

### Minor Changes

- b8f4f12: Hardware fingerprint detection, opt in and additive.

  `detectFingerprint(accountId, { sources, allowOsInstallIds })` (and `detectFingerprintSync`, and `client.detectFingerprint()`) reads one hardware identifier of the machine and returns a `HardwareFingerprint`: a namespaced SHA-256 `value` plus the `source` it came from and its `strength`. Linux reads files and needs nothing. Windows and macOS go through `koffi`, an **optional peer dependency** (`npm i koffi`); without it those platforms report `not-on-this-platform` with that hint. No process is spawned, no raw identifier is logged, formatted or cached, and OS-install ids (`machine-id`, `MachineGuid`) are refused unless `allowOsInstallIds` is set. The browser build contains neither `node:fs` nor `koffi`; Deno and Bun are not supported by this feature yet. New errors: `NoUsableSourceError`, `InvalidNamespaceError`, `FingerprintUsageError`.

  `activateMachine` now accepts `string | HardwareFingerprint` and writes `metadata.fingerprint` (`{ scheme: "custom" }` for a string, `{ scheme, source, strength }` for a detected one).

  **Behaviour change of the existing string path:** a plain-string `activateMachine` call now also sends `metadata.fingerprint = { scheme: "custom" }`, and the key is reserved: a caller whose own `metadata` already holds a top-level `fingerprint` key (any value, `null` included) now gets a `FingerprintUsageError` before any request is sent, instead of having it sent through. A `metadata` argument that is not a plain object (a string, number, array, `Map` or class instance; an object from another realm or with no prototype is fine) now throws `FingerprintUsageError` (`kind: "invalid-metadata"`) before any request, where it used to be reshaped by the object spread or sent as it was. Signatures are source-compatible. `computeFingerprint` is unchanged, and no stored fingerprint is ever rewritten.

## 0.6.2

### Patch Changes

- d8a8b5f: `baseUrl` trailing-slash trimming is now linear. The previous regular expression was quadratic on a long run of slashes that did not end the string (80 000 of them took about 15 s in the constructor); reported by CodeQL as `js/polynomial-redos`. The input is the application's own configuration, so this is hardening, not a remotely reachable flaw.

## 0.6.1

### Patch Changes

- 481bd12: Signed validation replies are verified over the bytes the server sent. A signed
  request now carries `Accept-Encoding: identity`, and a signed reply that nevertheless
  declares a content-coding (`gzip`, `br`, ...) is refused with
  `RESPONSE_SIGNATURE_INVALID` instead of being hashed after decompression. Also
  documents that `SIGNING_KEY_MISSING` (422) surfaces from signed validation calls as
  `SigningKeyMissingError` even with `require: false`. The mapping of
  `LICENSE_SUSPENDED` / `LICENSE_EXPIRED` (401 and 422) and `BODY_INVALID` (422) keys on
  the error code, not the HTTP status, and is now pinned by tests.

## 0.6.0

### Minor Changes

- d107711: Node floor, dependency majors and required machine ids.

  **Node.js ≥22.12 is now required** (`engines.node`; was ≥18). Node 18 and 20 are
  end of life, and the fix for the open advisories on the test tooling (vitest ≥4.1.11
  → tinypool ≥2.1.2, vite 7.3.x) needs Node ≥20.19 / ≥22.12. CI now tests Node 22.12
  (the floor), 24 and 26. Deno, Bun and browsers are unaffected.

  **`@noble/curves` and `@noble/hashes` 2.x** (ESM-only; loaded from the CJS build
  through `require(esm)`, hence 22.12). The ECDSA P-256 verify passes `prehash: false`,
  `lowS: false` and `format: "der"` explicitly, so signatures the server emits with a
  high `s` are still accepted. Every shared vector (response-signature 11/11,
  offline-proof-v2 7/7) and the 12 server-minted machine files still verify.

  **Behaviour change: `license_id` and `policy_id` are required on every verified
  `.mach`**, at every verify entry point (`verifyAndDecryptMachineFile`,
  `verifyMachineFileWithClaims`, `verifyMachineFileWithKeySet`,
  `verifyLicenseAndMachine`). An absent id is a payload error (`invalid-json`), never
  a pass. The server signs them since 2026-09-06 (tamga-api 748edba), so a machine
  file issued earlier is now refused: check it out again.

  Dev tooling: vitest 4, `@vitest/coverage-v8` 4 and tsup 9; the `pnpm.overrides` that
  patched transitive packages are gone. `pnpm audit` reports no known vulnerabilities.

## 0.5.0

### Minor Changes

- 58a22c7: 2026-11 security hardening. Several defaults change (see "Changed behaviour"),
  so this is a minor: 0.4.6 becomes 0.5.0.

  **New API.** `LicenseVerifyOptions` / `MachineVerifyOptions` on every
  `verifyLicenseFile*` / `verifyMachineFile*` (`expectedProductId`,
  `expectedPolicyIds`, `requireEncrypted`, `requireExpiry`, `enforceLicenseState`,
  `requiredEntitlements`, `now`); `verifyLicenseAndMachine`; `raw` on every
  verified result; typed `CheckoutError.code` and `.result`; `TamgaClientConfig.productId`
  and `responseSigning`; `validateByKey(key, { scope })`; `activateMachine(...,
{ scope, reuseExistingMachine })`; `generateOfflineProof().proofV2` and
  `verifyOfflineProofV2`; `EncryptionRequiredError`, `ResponseSignatureError`,
  `ActivationRollbackError`; `policy_id`, `product_id`, `license_id`, `owner_id`,
  `group_id`, `environment_id`, `max_cores/memory/disk/processes` and `entitlements`
  on the license and machine models.

  **Changed behaviour.**

  - A verified `.lic` must carry the signed `policy_id`/`product_id`. A `.mach`
    must carry `license_id`/`policy_id` in `verifyLicenseAndMachine` and whenever
    `expectedLicenseId` / `expectedPolicyIds` is set; a stand-alone `.mach` verify
    may leave them absent for now.
  - Offline `.lic` check order: product/policy come before `exp`/`iat`/state, so an
    expired file of another product is `PRODUCT_MISMATCH`. Required entitlements
    match exactly and case-sensitively.
  - `enforceLicenseState` is on by default: a suspended license, or one whose
    `expiry` passed more than 60 s ago, is refused (`LICENSE_SUSPENDED` /
    `LICENSE_EXPIRED`, with the verified file on `error.result`).
  - A plain `.lic` is compared with the license key you pass (`LICENSE_KEY_MISMATCH`);
    a `.mach` is compared with the fingerprint you pass (`FINGERPRINT_MISMATCH`).
  - An `iat` more than 60 s in the future is refused (`FILE_NOT_YET_VALID`).
  - `activateMachine` deletes the machine it created on **any** verdict but `VALID`
    or `HEARTBEAT_NOT_STARTED`, and throws `ActivationRollbackError`
    (`ACTIVATION_ROLLBACK_FAILED`) if that delete fails; `autoDeleteOnOverage` is a
    no-op.
  - Every validate verdict is checked against the requested `product`/`policy`;
    a mismatch **or an absent id** becomes `valid: false` with
    `PRODUCT_SCOPE_MISMATCH` / `POLICY_SCOPE_MISMATCH`. `quickValidate` is flat,
    not product-bound and not covered: use `validateById` with a pin.
  - Signed validation replies bind the request body (5-component form); a
    downgrade to the 4-component form is `RESPONSE_SIGNATURE_INVALID`.
  - Check-out defaults to `encrypt: true` under license-key auth.
  - `client.config` and parsed licenses hide credentials from `JSON.stringify`,
    spread and `util.inspect` (`attributes.key` is non-enumerable).
  - `CheckoutError.kind` gained twelve values (a compile-time change for an
    exhaustive `switch`), and `ProofError.kind` several.
  - `verifyOfflineProof` (`v1x0`) is deprecated.
  - Docs: a fetched signing-key set is for vendor backends only; an installed
    application verifies only against keys compiled into its build.

## 0.4.6

### Patch Changes

- c94b8e8: Security hardening. Network error messages no longer include the request query string, which carries the credential when the `{ kind: "query" }` auth transport is used. Offline license and machine files now refuse a signed `exp` claim that is present but not a number instead of treating it as "never expires". Dev-tooling dependency resolutions were refreshed within their existing ranges (vite, esbuild, brace-expansion, glob, minimatch, source-map-js, and others).

## 0.4.5

### Patch Changes

- 245c594: Replace the retired global per-license usage counter with named,
  per-entitlement meters, matching the server's entitlement-metering
  migration.

  - Removed (no back-compat shim): `LicenseAttributes.uses`,
    `LicenseAttributes.max_uses`, `PolicyAttributes.max_uses`, and the
    `TOO_MANY_USES` `ValidationCode` member. The server no longer emits any of
    these on the wire.
  - Added `kind: "flag" | "meter"` to `EntitlementAttributes` (always present).
    License-scoped entitlement reads also carry `max_value` (the effective
    cap, `null` = unlimited) and `current_value` (the running count);
    policy-scoped reads carry `max_value` only.
  - Added three new `TamgaClient` methods mirroring the existing
    `pingHeartbeat`/`resetHeartbeat` pair: `incrementEntitlementUsage`,
    `decrementEntitlementUsage`, `resetEntitlementUsage` — each posts to
    `/licenses/{id}/entitlements/{entitlementId}/actions/{verb}` and decodes
    back into the full, fresh entitlement resource.
  - Added `MeterLimitExceededError` (`422 METER_LIMIT_EXCEEDED`), exposing
    `entitlementId` from `meta.entitlement_id`, replacing the retired
    `TOO_MANY_USES` validation code as the way this condition surfaces.

  See `docs/entitlement-metering-migration.md` for the full wire-contract
  spec.

  ## Why this is released as a `patch`, not a `minor` or `major`

  By real SemVer, this is a breaking change — the migration spec itself says
  so explicitly ("no back-compat shim... every SDK's next release is a major
  version bump"), and this repo has its own on-point precedent for treating
  an equivalent change (the 0.4.0 removal of `PolicyAttributes.max_memory`/
  `max_disk`) as at least a `minor`, specifically because a `minor` is the
  smallest bump a `^0.x` consumer range actually receives.

  This release is a deliberate, explicitly-confirmed exception to that norm,
  scoped to this one coordinated fleet-wide rollout (see
  `docs/plans/2026-09-12-entitlement-metering-sdk-rollout.plan.md`, "Patch-only
  enforcement"): every one of the 8 Tamga SDKs in this migration is being
  released as a patch, on purpose, so the mechanism differs per package (this
  one is Changesets; the others are release-please/release-plz) but the
  outcome — patch, never major or minor — is the same everywhere. The
  tradeoff (a consumer pinned to `.uses`/`.max_uses`/`TOO_MANY_USES` gets a
  silent break on what looks like a safe patch upgrade) is accepted knowingly,
  not overlooked; it is documented here, in the PR body, and in
  `docs/entitlement-metering-migration.md` so it is not a dangling reference.

## 0.4.4

### Patch Changes

- 5fb12fb: Audit D15–D18 and API-patch fallout. `parseApiErrors` accepts a numeric `status`; `TamgaApiError.meta` and `FingerprintTakenError.existingMachineId` expose the machine a post-patch `409 FINGERPRINT_TAKEN` names, and `activateMachine` adopts it with one `GET` before falling back to the license-scoped search; `SigningKeyMissingError`/`SecretKeyMissingError` type the two new `422`s. The license-file `alg` gate now runs before the signature on every entry point, and both key-set verifiers try every held key against the signature before decoding a byte of `enc`; `CheckoutError.reason` (`"signature"` | `"decryption"`) says which check failed. Docs: 19 of 24 validation codes reachable; key set published from account creation.

## 0.4.3

### Patch Changes

- 8fb7b79: Drop the redundant direct devDependencies on `@typescript-eslint/eslint-plugin` and `@typescript-eslint/parser`. `eslint.config.js` only ever used the `typescript-eslint` meta-package, which already ships both, so the two direct entries only produced duplicate Dependabot PRs. No change to the published package.

## 0.4.2

### Patch Changes

- c972944: Add `computeFingerprint`, so two spellings of one machine stop consuming two
  seats.

  A machine's `fingerprint` is what a seat is counted against, and the server
  stores it as `fingerprint TEXT NOT NULL` — no length limit, no `CHECK`, no
  normalisation, unique per `(license_id, fingerprint)`. Every Tamga SDK sent the
  caller's string byte for byte, so `"ABC-123"`, `"abc-123"` and `" ABC-123 "`
  were three machines holding three seats. The third is the common case: a value
  read from a file, a command's stdout or an environment variable, with a trailing
  newline nobody sees.

  **New, and additive — no existing signature, type or error kind changed.**

  - `computeFingerprint(components)` — canonicalises caller-chosen
    `{ label, value }` components and returns a 64-character lowercase hex
    SHA-256. Pure and synchronous.
  - `canonicalFingerprintString(components)` — the string that gets hashed, for
    localising a disagreement between two SDKs.
  - `FingerprintComponent`, `FINGERPRINT_DOMAIN`, and a `FingerprintError` whose
    `kind` names which rule was broken.

  **It reads no hardware identifiers, on purpose.** What identifies a machine is a
  product decision, not a library's: a cloned VM template shares its identifiers,
  a container has none, a replaced motherboard changes them, and a browser has
  nothing sane to read. No default is right for both a desktop application and a
  Kubernetes sidecar, and a wrong one spends your customers' seats. You choose the
  components; this makes the choice stable.

  Order does not matter, surrounding ASCII whitespace does not matter, and case
  does. Values are deliberately **not** Unicode-normalised: NFC would be free in
  JavaScript and is not available without a new dependency in Rust and Go or ICU
  in C11, and a rule the eight SDKs cannot implement identically would give one
  machine two fingerprints depending on which SDK an application was written with.
  Normalise your own values first if they can arrive in more than one form.

  Invalid input throws rather than being repaired — an empty component list, an
  empty or non-ASCII label, a label containing `=`, a duplicate label, or a value
  still holding an ASCII control character after trimming. Repairing any of them
  would map two genuinely different inputs onto one seat, which is the bug this
  exists to close.

  The vectors are the ones shared across all eight SDKs, generated by an
  independent SHA-256 implementation and committed under
  `test/fixtures/fingerprint/` so the suite runs offline.

- afd8346: Model the artifact read and download routes, so an embedded updater can reach
  the build a release points at.

  They were excluded from every Tamga SDK because `artifact.download` appeared in
  no role's permission set — the licensed client fetching its own update was the
  route's primary caller and it was a flat `403`. The licence-key role has always
  held `artifact.read`, so listing and showing an artifact were reachable, but
  metadata you cannot act on is not worth a surface. The server now grants that
  role `artifact.download` as well and gates the download on the owning release,
  so the whole flow works and is worth modelling.

  **New, and additive — no existing signature, type or error kind changed.**

  - `listReleaseArtifacts(releaseId, opts?)` — the builds attached to a release,
    keyset-paginated like `listComponents`.
  - `getArtifact(artifactId)` — one artifact's metadata, including the `checksum`
    and `signature` an updater verifies downloaded bytes against.
  - `getArtifactDownloadUrl(artifactId, opts?)` — resolves a short-lived presigned
    storage URL, with an optional `ttlSeconds`.
  - `Artifact` / `ArtifactAttributes` / `ArtifactDownloadUrl` /
    `ArtifactDownloadOptions` types, and the `ARTIFACT_TTL_MIN_SECONDS` /
    `ARTIFACT_TTL_MAX_SECONDS` bounds the server validates against.

  Create, update, delete and upload stay unmodelled: those verbs are not in the
  licence-key role's permission set, so nothing this SDK could send would be
  authorized.

  **`getArtifactDownloadUrl` returns a URL rather than bytes, on purpose.** The
  route's default answer is a `303 See Other` at the presigned URL, and `fetch`
  follows redirects unless told not to. The Fetch standard drops `Authorization`
  only when a redirect crosses an _origin_, so a deployment serving path-style
  object storage from the API's own origin would receive the licence key verbatim
  — measured on Node 22, Deno 2.9 and Bun 1.3. This SDK sends `?redirect=false`
  and additionally pins the request to `redirect: "manual"`, so the URL comes back
  in the body and a redirect that arrives anyway is thrown rather than chased.
  Fetch the URL yourself, with no credentials.

  Two more traps this records. `ArtifactAttributes` is `rename_all = "camelCase"`
  _and_ renames both timestamps back, so the wire names are `redirectUrl` but bare
  `created`/`updated` — an SDK applying camelCase uniformly gets two null
  timestamps. And a `403` from the download action is not necessarily an auth
  problem: the handler enforces the owning release's read gate too, so a `CLOSED`
  release refuses its binary even to a caller holding `artifact.download`.

- a85a739: Verify offline files against the signing key their `kid` claim names, so a key
  rotation no longer locks out a paying customer holding a valid file.

  Both file formats have carried a `kid` claim inside their signed payload since
  v2, and this SDK parsed it and then ignored it. Verification took one embedded
  public key, so a `.lic` or `.mach` file signed _before_ the account rotated its
  Ed25519 signing key failed — with exactly the error a forged file produces. The
  file was authentic and the license was often still valid, but the caller had no
  way to tell "my key set is stale" from "this file was tampered with". The first
  calls for fetching the key set; the second calls for refusing the customer.
  Those are different incidents and they now surface as different errors.

  **New, and additive — no existing signature, type or error kind changed.**

  - `verifyLicenseFileWithKeySet` and `verifyMachineFileWithKeySet` select the
    public key by the file's own `kid` from a set the caller already trusts.
  - `SigningKeySet`, built from the account's published keys
    (`SigningKeySet.fromResources`, or `client.getSigningKeySet()` in one call) or
    from keys pinned in the application binary with no network at all
    (`SigningKeySet.fromPublicKeys`).
  - `client.listSigningKeys()` for `GET /signing-keys`, plus the `SigningKey`
    resource type. ⚠️ Gated on `account.read`, which the license-key role does not
    hold — an embedded license-key client gets `403` here regardless of the
    account's `authentication_strategy`. Fetch the set with a back-office token
    and ship the public keys with the application, or proxy the call.
  - `signingKeyId(publicKeyBase64)` computes the `kid` for a key you hold.
  - `SigningKeyError`, a new error class, carrying the three conditions apart from
    a signature failure: `"unknown-key-id"` (stale key set — refresh it and
    retry), `"no-published-signing-key"` (the issuing account never published an
    Ed25519 key, so it signed with the empty string and no key set can ever verify
    the file), and `"invalid-key"` (a key handed to `fromPublicKeys` is not base64
    of exactly 32 bytes, raised at construction so a typo in a pinned key fails at
    startup rather than in the field).

  A `kid` that **is** in the set and whose signature then fails still raises
  `CheckoutError` of kind `"crypto"`, unchanged. That one is a forgery.

  Three details worth knowing:

  - **The `kid` is `SHA-256` of the public key's base64 STRING, not of its 32
    decoded bytes.** The natural assumption is the wrong one, and getting it
    wrong makes every authentic file report as signed by an unknown key. Pinned
    by vectors this repository did not generate, including a negative vector for
    the decode-first result, and cross-checked against the `kid`s the server
    itself stamped into the 12 certificates in `test/fixtures/machine-file-v2/`.
  - **Retired keys are kept, deliberately.** Filtering a key set down to active
    keys reintroduces the exact defect this fixes.
  - **There is no "try every key" fallback.** Trying them all would verify the
    same files while destroying the distinction above, which is the defect rather
    than the fix. A key set built from `GET /signing-keys` is indexed by the
    server's own resource `id`; the local computation cross-checks it and any
    disagreement is reported on `SigningKeySet.mismatches` rather than thrown.

  `verifyMachineFileWithKeySet` handles Ed25519-signed machine files only, and
  refuses the other three schemes on the `alg` gate. That is a server-side limit,
  not a shortcut: `GET /signing-keys` publishes Ed25519 keys and nothing else, so
  no set built from it can hold a key that would verify an RSA or ECDSA signature.
  Verify those with `verifyAndDecryptMachineFile` and the license's own `scheme`.

  Semver note: `patch`, deliberately. This package is `0.4.x`, where npm treats a
  minor as the breaking channel — a `^0.4` consumer does not receive `0.5.0`
  automatically, so shipping a security-correctness fix as a minor would keep it
  away from the installs that need it. Nothing here removes or reshapes an
  existing declaration; the generated `dist/index.d.ts` gains eleven exported
  names and loses none.

- 1488d1a: Surface the `x-ratelimit-*` budget on `ResponseInfo`. The server sets all four
  headers on every response it handles, throttled or not, so `remaining` read off
  a successful call is what lets a caller slow down before it is throttled. The
  transport documentation previously said these headers were "not set by any
  server handler", which was wrong. Additive: `ResponseInfo` gains one optional
  field and a new `RateLimitInfo` type is exported.

## 0.4.1

### Patch Changes

- 696146e: Add a documentation version guard. Nothing in this package's docs pins a version
  on purpose — the install line, the Deno `npm:` import and the browser `esm.sh`
  import all resolve whatever is current — and CI now fails if that stops being
  true without the pin being annotated. Annotated versions are rewritten from
  `package.json` inside the Version Packages PR.

## 0.4.0

### Minor Changes

- b7899f4: Correct two `Policy` type declarations that could not describe any policy the server can serve. Both are breaking at the type level and neither changes a single byte of runtime behaviour — nothing that compiled against 0.3.x and worked stops working; code that only _appeared_ to work stops compiling.

  **`CheckInInterval` now reads `"daily" | "weekly" | "monthly" | "yearly"`**, replacing the noun spellings `"day" | "week" | "month" | "year"`. The `policies.check_in_interval` column carries a `CHECK` constraint admitting only the adverbial forms, and `policies::enums::CHECK_IN_INTERVALS` repeats it, so the old union matched nothing that could be stored. Comparing the field against `"day"` is now `TS2367` ("no overlap"); assigning `"week"` to a `CheckInInterval` is now `TS2322`. Both diagnostics point at code that was already reading a value the server never sends.

  ⚠️ Knowing the cadence still does not tell you when a check-in is due. The server's own overdue calculation matches on the same noun spellings its database rejects, so every configured cadence falls through to a 30-day default and `check_in_interval_count` is discarded with it — a `"daily"` policy is enforced at thirty days. That defect is upstream (`tamga-api-internal#3`) and no SDK can correct it. Read `require_check_in` to decide whether to call `checkIn`; treat `check_in_interval` as configuration, not as a deadline.

  **`PolicyAttributes.max_memory` and `PolicyAttributes.max_disk` are removed.** Both limits exist on the server's policy model and are genuinely enforced — during validation and at machine create — but the policy serializer never emits them, so neither property could ever be populated by `getPolicy` or `getLicensePolicy`. They were declared as optional and documented as "always `undefined`", which only invited callers to branch on a value that never arrives. Reading either is now `TS2339`; including either in a policy-attributes object literal is now `TS2353`. The two limits remain observable exactly where they always were: as `TOO_MUCH_MEMORY`/`TOO_MUCH_DISK` on a failed validation, or `MEMORY_LIMIT_EXCEEDED`/`DISK_LIMIT_EXCEEDED` on a refused machine create.

  Held back from the 0.3.x patch line deliberately: on a `0.x` package a minor is not picked up by a `^0.3` range, so this ships behind the correctness fixes in 0.3.4 rather than in front of them.

## 0.3.4

### Patch Changes

- 4590698: Stop a hand-composed heartbeat from busy-looping the licensing server.

  `startHeartbeatFromPolicy` already floored its computed interval at one second.
  The primitives it is built from did not: `resolveHeartbeatWindowMs` returns the
  policy's window verbatim, and `startHeartbeat(machineId, intervalMs)` handed
  `intervalMs` straight to `setInterval`. Wiring the two together by hand — a
  reasonable reading of two public methods that look designed to compose — could
  therefore start a timer on a zero interval.

  `heartbeat_duration` really can be zero or negative. The column carries no
  `CHECK` constraint and `effective_heartbeat_duration_secs` returns whatever it
  holds; only `NULL` takes the 600s fallback. And `setInterval` does not honour a
  degenerate delay, it shortens it: `0`, a negative number, `NaN`, `Infinity` and
  anything past the signed-32-bit ceiling all tick every 1 ms. The result is not
  a crash but a silent spin — roughly a thousand `ping-heartbeat` requests a
  second, from every machine running that code, each one individually valid and
  correctly authenticated, so nothing looks wrong from either end.

  `startHeartbeat` now confines `intervalMs` to `[1s, 2147483647ms]`, with a
  non-finite value falling back to the floor. `startProcessHeartbeat` takes the
  same guard — it wraps the same `setInterval` and spins the same way on an
  explicit `0`, even though its 10s default is safe. `startHeartbeatFromPolicy`
  now inherits the floor from the primitive rather than applying its own, so
  there is one definition of it.

  The clamp is a flat floor rather than a guard on only the values `setInterval`
  refuses to honour, and that distinction was decided on measurement rather than
  taste. The runtime rewrite is not what does the damage — the resulting rate is,
  and `setInterval` honours `1` _exactly_: `0` ticks at 1.4 ms and `1` at 1.35 ms,
  about 740 pings a second either way (`2` → 2.55 ms, `3` → 3.75 ms, all
  honoured). A rule clamping `0` while passing `1` through would give two inputs
  with identical observable behaviour opposite treatment, describing where a
  number came from rather than what it does.

  The cost is one behaviour change: an interval in `1..999` is retimed rather
  than honoured, so a caller passing `500` now pings once a second instead of
  twice. That cannot break a working consumer's licensing. `heartbeat_duration`
  is an integer-**seconds** column, so the shortest window the server can express
  is 1 s and a once-a-second ping is inside every policy that exists — the
  retiming is invisible in the only dimension this SDK promises anything about.

  Nothing legitimate is clamped: the server's heartbeat window is an
  integer-seconds column, so a sub-second ping interval is never a real request.
  `resolveHeartbeatWindowMs` and `effectiveHeartbeatWindowMs` are deliberately
  _not_ floored — their job is to report what the server will judge the machine
  on, and rounding a misconfigured policy up to something friendlier here would
  hide it. Guarding at the scheduler keeps both properties.

  The floor was then checked against the server's real liveness rule rather than
  a paraphrase of it, because a 1 s ping against a 1 s window looks like a
  boundary case. It is not. `heartbeat_status_within` compares
  `(now - last_heartbeat_at).num_seconds() <= window_secs`, and chrono's
  `num_seconds()` truncates to whole seconds — so a machine reads `DEAD` only
  once its age reaches `window_secs + 1` seconds. Every window carries one free
  second, and a 1 s window has 2 s of slack at a 1 s ping. What the floor does
  cost is `MACHINE_HEARTBEAT_INTERVAL_DIVISOR`'s "two consecutive losses"
  promise: `heartbeat_duration` 3 is the first window where floor and divisor
  agree, 2 keeps one spare ping, 1 keeps none. A non-positive window is handled separately, and not by the floor at all:
  `startHeartbeatFromPolicy` now substitutes the 600 s platform default before
  dividing, landing on a 200 s interval rather than the 1 s the floor produced
  from a raw `0`. Such a window is unsatisfiable at any ping rate — the cull job
  claims rows with
  `last_heartbeat_at < NOW() - make_interval(secs => COALESCE(p.heartbeat_duration, 600))`,
  and `COALESCE` replaces only `NULL`, so a stored `0` reduces that to
  `last_heartbeat_at < NOW()`, true for every machine that has ever pinged at
  every instant. (The cull job and `heartbeat_status` disagree here: the status
  comparison truncates, so a sub-second ping keeps a `0` window _reporting_
  `ALIVE` while the SQL comparison still claims the row. Survival follows the cull
  job.) Since no rate saves the row, the only thing a rate can change is what the
  futility costs: 18 requests an hour instead of 3600, forever, from every machine
  under that policy. It also lands on the right cadence for free if the policy is
  later corrected. This substitutes a _rate_, not a _window_ —
  `effectiveHeartbeatWindowMs` and `resolveHeartbeatWindowMs` still report `0`
  verbatim, and hand-composing the primitives still yields the 1 s floor, because
  `startHeartbeat` gets a bare number with no provenance. A table naming every window value pins the
  interaction, which previously had to be re-derived from two constants in
  different files.

  Separately documented, because the SDK was recommending a route to the same
  bug: `heartbeatWindowMsFromMachine` returns `number | undefined`, and
  `undefined` is the _normal_ answer for a machine that has not been pinged yet
  — every freshly activated one. The composition the docs suggested,
  `heartbeatWindowMsFromMachine(m)! / 3`, is therefore `NaN` exactly when a
  scheduler is starting up. Every site that recommends it now says to branch on
  the `undefined` instead of asserting it away.

  No exported declaration changed; the generated `.d.ts` differs only in JSDoc.

- 24309a8: Fix offline machine-file verification, which could not open a certificate the
  server had ever issued.

  Five defects on one path, all found by testing against certificates minted by
  the Tamga API's own encoder rather than by this SDK:

  - **`alg` carries a mandatory `+v2` suffix.** The server emits
    `base64+ed25519+v2` / `aes-256-gcm+rsa-pss-sha256+v2`, and this SDK split at
    the first `+` and compared the whole remainder against the expected signing
    suffix — so `"ed25519+v2" !== "ed25519"` rejected every real file. `alg` is
    now cut at the **first** and **last** `+` (both the encoding prefix and two
    signing suffixes contain hyphens), and the version marker is matched exactly:
    a file without `+v2` is refused, as are `+v3` and `+v2junk`, which a
    substring check would let through. A v1 file carried no `meta.exp` inside the
    signed payload and derived its AES key by zero-padding the license key, so
    accepting one silently reinstates both weaknesses. `alg` is not covered by
    the signature, so this gate does not lean on signature validity.

  - **An encrypted `enc` is `"<nonce_b64>.<cipher_b64>"`.** The two halves are
    base64-encoded separately and the ciphertext half already carries the 16-byte
    GCM tag. This SDK treated `enc` as one blob and sliced a nonce off the first
    12 decoded bytes; because the strict base64 decoder rejects the `.`, every
    encrypted file failed with "invalid base64" before decryption was attempted.
    The halves are now decoded independently, still strictly after the signature
    over `enc`'s string bytes has verified — the order is verify, split, decode,
    decrypt, so no attacker-controlled byte reaches a decoder unauthenticated —
    and the branch is on the encoding prefix from `alg`, not on whether a dot
    happens to be present.

  - **`meta.exp` is now enforced.** The signed payload is
    `{"data": <Machine>, "meta": {iat, exp?, jti, kid}}` and nothing read it, so
    an expired machine file verified forever. Expiry is checked with the
    license-file path's own `CLOCK_SKEW_TOLERANCE_SECONDS` (60s, now shared
    rather than duplicated) and an expired file throws the same
    `CheckoutError` of kind `"expired"` a license file does, so a caller can tell
    "fetch a fresh one" from "forged or corrupt". A missing `exp` is legitimate —
    checkout without a `ttl` produces a file that genuinely never expires — and
    is not an error. A payload with no signed `meta` at all is rejected.

  - **RSA public keys are accepted in the encoding the API actually publishes.**
    `aws-lc-rs` hands back a PKCS#1 `RSAPublicKey` DER, and that blob is what the
    server stores and publishes; this SDK imported it as SPKI, which fails at
    `importKey` with `Invalid keyData` before any signature is examined. Both
    encodings are now accepted (`src/crypto/rsa.ts::toRsaSpki`), which fixes
    `verifyRsaPkcs1`, `verifyRsaPss`, the RSA branches of machine-file
    verification, and `verifyOfflineProof`.

  - **ECDSA P-256 verification now hashes the message.** `@noble/curves` takes a
    message _digest_; handing it raw bytes does not throw, it silently truncates
    and verifies against the wrong value. The server signs `SHA-256(enc)`, so no
    server-issued `ECDSA_P256_SIGN` machine file verified. The round trip looked
    correct only because the test fixture builder made the identical mistake on
    the signing side.

  Additions: `verifyMachineFileWithClaims` returns the signed
  `iat`/`exp`/`jti`/`kid` alongside the machine, mirroring
  `verifyLicenseFileWithClaims`, which is now re-exported from the package
  entrypoint along with the `LicenseFileClaims` / `VerifiedLicenseFile` /
  `MachineFileClaims` / `VerifiedMachineFile` types.
  `verifyAndDecryptMachineFile` takes an optional trailing `now` (Unix seconds)
  so a caller can supply a trusted timestamp instead of the local clock, which
  belongs to whoever holds the file. No existing signature, type or error kind
  changed. `kid` is exposed but nothing selects a key by it yet — key rotation is
  a separate change.

  Also fixed: a `"meta": null` payload reached the license-file expiry check and
  died on a property access instead of returning a typed `CheckoutError`; an
  array `meta` would have read `exp` as `undefined` and skipped expiry
  enforcement silently, so both formats now reject any `meta` that is not a plain
  object; and `CheckoutError.expired`'s message said "license file" for both
  formats.

  Semver note: `verifyEcdsaP256` is an exported primitive whose behaviour
  changes, so `patch` is a deliberate call rather than an oversight. The previous
  behaviour verified against a truncation of the message instead of its SHA-256
  digest, which never accepted a real server signature — it was fail-closed, not
  a working contract, and there is nothing a caller could have built on it. An
  external caller who pre-hashed as a workaround should stop doing so.

  Testing: `test/fixtures/machine-file-v2/` holds 12 certificates produced by the
  server's `encode_machine_file` — four signing schemes by three variants —
  iterated from their manifest by `test/machine-file-server-fixtures.spec.ts`, so
  a fixture added there needs no test edit. `scripts/smoke.mjs` re-runs the whole
  set against the built output on Node, Deno and Bun. The self-generated builders
  in `test/helpers/checkoutFixtures.ts` are corrected and marked as what they are:
  they encode this SDK's belief about the wire format, which is exactly how these
  defects stayed green in CI, and they are kept only for the negative cases the
  server will not mint.

- 309cacf: Reach the endpoints this SDK named but could not call.

  Fourteen new `TamgaClient` methods, no existing signature changed. Each covers a
  route that exists on the server and had no client-side path, and several close a
  failure mode rather than adding convenience.

  **Machine reads and update.** `getMachine`, `listMachines`,
  `findMachineByFingerprint`, `updateMachine`. `getMachine` matters beyond
  convenience: it is a **read**, so its query joins the policy — which makes it
  the first route here whose `heartbeat_status` can genuinely report `DEAD`, and
  whose `next_heartbeat_at` reflects the policy instead of the 600s fallback.
  `updateMachine` cannot clear a field back to `null` (the server's statement is
  `name = COALESCE($3, name)`, so an omitted field and an explicit `null` are the
  same no-op) and its `cores`/`memory`/`disk` move the license's running totals,
  so the megabytes-not-bytes rule applies there too.

  ⚠️ `updateMachine` is also a **counterexample to the write-vs-read heartbeat
  rule** this SDK documents elsewhere, and the docs are corrected accordingly. The
  rule is about what a request does to `last_heartbeat_at`, not about whether it
  writes at all: a write that _sets_ the column cannot report `"DEAD"`, because
  the status is then derived from the timestamp it just wrote. `PATCH` touches
  only the descriptive columns, so it still derives a status from whatever was
  already there — and its `UPDATE … RETURNING` joins no policy, so it judges
  against the 600s fallback rather than the policy's window. Under a 3600s policy
  a machine last seen 700s ago reads `DEAD` from a patch and `ALIVE` from
  `getMachine`; under a 60s policy the disagreement runs the other way. Do not
  read heartbeat state off a patch response.

  ⚠️ **Machine routes are not license-scoped.** `machine.read`, `machine.update`
  and `machine.delete` are all in the license-key role's default permission set,
  and no machine route applies the server's `require_license_scope` guard — so a
  license key can read, patch and delete any machine in the account, not only its
  own. This is an upstream issue; the SDK cannot fix it and does not describe that
  surface as scoped.

  ⚠️ **`listMachines` is offset-paginated and every other list here is keyset.**
  It takes `page`/`size` and returns `{ items, page: { number, size, total,
totalPages } }`; `listComponents` and `listMachineProcesses` take `limit`/`after`
  and return a bare array. Sending the wrong style is silent in both directions —
  a cursor at an offset route and a page number at a keyset route are both
  ignored. This repo has already shipped that mistake once in the other direction,
  modelling a working cursor for a route that ignores `page[after]` entirely.
  `listMachines` also has no `filter[fingerprint]`: the only fingerprint lookup on
  offer is `filter[q]`, an `ILIKE '%term%'` spanning `name`/`hostname`/
  `fingerprint`, so `findMachineByFingerprint` searches and then re-checks the
  field exactly. It takes `licenseId` as a required argument because the
  `machines` resource does not serialize `license_id` — a machine found without
  that filter cannot be shown to belong to the license the caller asked about.

  **Idempotent re-activation.** `activateMachine` gains a trailing
  `reuseExistingMachine` flag, off by default. The server reports re-registering a
  known fingerprint as `409 FINGERPRINT_TAKEN` deliberately — its own comment
  reads "already activated, carry on" — but the response does not name the machine
  holding the fingerprint, so a restarting client had no way to actually carry on
  short of persisting the machine id locally. With the flag set, the conflict
  resolves to the existing machine and the call becomes idempotent: run it twice
  and you get the same machine, the same verdict, and no second seat. The lookup
  is confined to the license being activated and a miss re-throws, because
  `machine_uniqueness_strategy` can be `UNIQUE_PER_POLICY` or
  `UNIQUE_PER_ACCOUNT`, under which the conflicting machine belongs to a
  _different_ license and this activation genuinely did not happen.
  `ValidationResult` gains an optional `machine` reporting what the activation
  resolved to, and `autoDeleteOnOverage` now only ever deletes a machine the call
  created — never a reused one.

  **License and policy reads.** `getLicense`, `getLicensePolicy`, `getPolicy`,
  plus `resolveHeartbeatWindowMs` and `startHeartbeatFromPolicy`, which close the
  loop on the policy-driven heartbeat window: one extra request at startup and the
  scheduler stops guessing 600s at a policy that asked for 60. Sizing against the
  fallback under a shorter policy window leaves the machine outside its window
  between pings, which is what makes it cullable under `require_heartbeat`, with
  nothing in a ping response to reveal it. `effectiveHeartbeatWindowMs(policy)`
  and `heartbeatWindowMsFromMachine(machine)` are exported for callers scheduling
  their own timers.

  ⚠️ **`getPolicy` is unreachable with a license key.** `GET /policies/{id}`
  requires the `policy.read` permission, which the license-key role's default set
  does not hold, so it answers `403` whatever the policy's
  `authentication_strategy` says. `getLicensePolicy` reaches the same resource
  through `GET /licenses/{id}/policy`, which needs only `license.read` — that is
  the one an embedded client should call.

  ⚠️ **Neither license-scoped read is confined to the caller's own license.** The
  server's `require_license_scope` guard is called by `validate`, `validate-key`
  and `check-out`, but not by `GET /licenses/{id}` or `GET /licenses/{id}/policy`.
  Since the license-key role holds `license.read` by default, a key can read any
  license in the account through `getLicense`, and `attributes.key` comes back in
  plaintext. This is a server-side issue reported upstream; the SDK cannot fix it
  and this release does not describe those reads as safe.

  **Process teardown.** `deleteProcess`, `listMachineProcesses`, and `dispose()`.
  Nothing server-side reaps a stale process row — the reaper exists but the job
  scheduler never dispatches it, and `max_processes` is only decremented by an
  explicit delete — so a client that registers a process per launch and never
  deletes one eventually gets `422 TOO_MANY_PROCESSES` on every start with no
  client-side recovery. `dispose()` clears every timer the client started;
  `startHeartbeat` and `startProcessHeartbeat` now register theirs, and the stop
  functions they return deregister. A `setInterval` holds a Node process open, so
  this is what a teardown path needs. It stops timers only, and deliberately
  deletes nothing.

  **Auto-update and health.** `checkForUpgrade` and `health`.

  ⚠️ **`checkForUpgrade` returning `undefined` does not mean "you are up to
  date".** `GET /releases/actions/upgrade` answers `204 No Content` in two
  different situations and will not distinguish them: no release newer than the
  version you sent exists, _and_ a newer release exists that this license is not
  entitled to. The collapse is deliberate — a distinct refusal would leak "there
  is a newer version and you cannot have it", which is exactly what the expiry
  gate withholds. Word it to users as _no update is available to you_, never as
  _you are on the latest version_: the second is a claim this endpoint cannot
  support, and it is wrong precisely for the customers whose licence lapsed. A
  suspended licence is the third outcome and is not collapsed — it throws
  `ForbiddenError`, and an unknown `productId` is a `404` raised before the check
  runs at all, which is worth distinguishing from the `204` because it means the
  updater is pointed at the wrong product rather than that it is current.
  `enforce_distribution_strategy` can also answer `401`/`403` for a `Licensed` or
  `Closed` product reached without an adequate credential. Two more traps: leaving `constraint` unset is not "no
  constraint" (the server substitutes a pessimistic `~{major}.{minor}.{patch}`, so
  an updater on 1.2.0 is never offered 1.3.0), and `channel` is required by this
  SDK even though the server allows omitting it, because omitting it drops the
  channel predicate entirely and lets alpha and dev builds answer a production
  updater.

  `health()` is the only non-account-scoped route here, so the client keeps a
  second transport rooted at the bare origin. It is also the only route exempt
  from the server's `Host`-header check, which makes it the test that tells a
  `TAMGA_ALLOWED_HOSTS` misconfiguration from a bad credential: if every other
  call is returning `403 "The Host header does not match any configured host"` and
  this one succeeds, the fault is the deployment's configuration, not the caller's
  key.

  **Not included.** `GET|PATCH /machines/{id}/group` and `.../owner` are left
  out. They answer with `groups` and `users` resources — two entirely new resource
  domains no Tamga SDK models, and `users` is camelCase besides — and setting
  either requires a group or user id an embedded client has no way to enumerate.
  They are an admin-console concern, and pulling two new resource models into a
  machine-lifecycle release to reach them would be the wrong trade.

  New exported types: `ListMachinesOptions`, `MachineSortField`, `SortOrder`,
  `UpdateMachineOptions`, `UpgradeCheckOptions`, `OffsetPage`, `OffsetPageMeta`,
  `Release`, `ReleaseAttributes`, `HealthStatus`, and the constant
  `MACHINE_HEARTBEAT_INTERVAL_DIVISOR`. Note that `Release`'s attributes are
  **camelCase** (`productId`), unlike every other resource in this API — modelled
  as the server emits it rather than normalized.

  Semver note: `patch` is deliberate and is the whole point. Every change here is
  additive — the exported surface was diffed against the previous release's
  generated `.d.ts`, with zero removals; the only two altered declarations are
  `activateMachine`'s trailing optional parameter and `ValidationResult`'s new
  optional property, both of which stay assignable to their previous shapes
  (`test/additive-surface.spec.ts` proves it at compile time). Under 0.x
  semantics a minor would be 0.4.0, which consumers pinned to `^0.3` would never
  receive.

- 7018c68: Align the SDK with the current tamga-api server contract.

  Behaviour fixes: `activateMachine` now handles the create-time `422` limit
  refusal (`NO_OVERAGE` policies) and normalizes its code onto the validate-time
  `ValidationCode`, while keeping the existing create→validate→rollback path for
  overage-permitting policies; `validateById` strips `scope.version` /
  `scope.checksum`, which the server rejects with `422 SCOPE_NOT_SUPPORTED`,
  failing the whole call; `listEntitlements` no longer sends the `page[after]`
  cursor the server ignores on that route, and both list methods now send an
  explicit `limit=100` instead of falling into the server's silent 25-row
  default; `/actions/ping-heartbeat` and `/actions/reset-heartbeat` are now
  retried after a `429` like the other idempotent actions; requests have a 45s
  per-attempt deadline (`TamgaClientConfig.timeoutMs`, `0` disables it) where
  they previously had none, and that deadline stays armed across the
  response-body read rather than being released once headers arrive — `fetch`
  resolves on headers alone, so a peer that stalls the body could otherwise hang
  a call with no client-side ceiling.

  Additions: typed subclasses for `MACHINE_LIMIT_EXCEEDED`,
  `CORE_LIMIT_EXCEEDED`, `MEMORY_LIMIT_EXCEEDED`, `DISK_LIMIT_EXCEEDED`,
  `TOO_MANY_PROCESSES`, `LICENSE_SUSPENDED`, `LICENSE_EXPIRED` and
  `LICENSE_NOT_ALLOWED`; an optional `inherited` flag on `EntitlementAttributes`;
  `ExpirationStrategy.REVOKE_ACCESS` and `AuthenticationStrategy.NONE`;
  `MAX_PAGE_SIZE` and `DEFAULT_TIMEOUT_MS`.

  Documentation corrections: auth **is** enforced server-side and license-key
  auth requires the policy's `authentication_strategy` to be `LICENSE` or
  `MIXED` (it defaults to `TOKEN`); machine `memory` / `disk` are megabytes, not
  bytes; `scope.entitlements` and `scope.fingerprint` are genuinely enforced;
  `quickValidate` does not record the validation when the request carries an
  `Origin` header, which a browser always adds; `resetHeartbeat` and
  `generateOfflineProof` are role-gated and always `403` under license-key auth;
  the release/auto-update endpoint works and the earlier "it crashes" note was
  wrong.

  Also corrected: a machine's `heartbeat_status` of `"DEAD"` was documented
  throughout as "the row was culled — re-activate instead of pinging". Both
  halves of that are wrong. No response built off a row the request just wrote can
  report `DEAD` — `pingHeartbeat` writes `last_heartbeat_at = NOW()` and then
  derives the status from that same timestamp, so it answers `ALIVE` or
  `RESURRECTED`; `resetHeartbeat` nulls the column (`NOT_STARTED`);
  `createMachine` never sets it (`NOT_STARTED`); and validate never emits
  `HEARTBEAT_DEAD`. Read-backed responses do carry it: machine checkout and
  offline-proof both resolve the machine through a lookup that joins the policy,
  so the `Machine` returned by `verifyAndDecryptMachineFile`, and the `machine`
  half of `generateOfflineProof`, carry a genuine staleness verdict that may be
  `DEAD`. Branch on it there if useful; never on a ping response, where it cannot
  appear. And `DEAD` does not mean the row was culled: the cull job runs
  exclusively for policies with
  `require_heartbeat = true`, which defaults to `false`, so under a default policy
  no row is ever culled and a machine stays `DEAD` indefinitely with its row and
  its seat intact — and a ping revives it regardless (bare
  `last_heartbeat_at = now`, no resurrection check). What remains is the positive
  rule: a heartbeat scheduler must not stop on **any** status, and `startHeartbeat`
  does not — it discards the response entirely. The only terminal signal is a
  `404 NOT_FOUND` (`NotFoundError`) from the ping, meaning the row is gone, which
  is where re-activation belongs. Docs, JSDoc and
  `docs/examples/machine-heartbeat.ts` (whose dead `DEAD` branch is gone) are
  updated accordingly, and the scheduler has a regression test proving the timer
  survives three consecutive unexpected statuses.

  `ValidationCode`'s own doc is brought in line with the enforced scope fields:
  `ENTITLEMENTS_MISSING` and `FINGERPRINT_SCOPE_MISMATCH` move out of the
  "modeled but not reachable" group, so the reachable count goes from 14 to 16
  (and the unreachable one from ten to eight) in `src/models/validation.ts`,
  `README.md` and `CLAUDE.md`. The union itself is unchanged — all 24 literals
  plus the `string & {}` escape hatch are still there.

  Finally, the machine heartbeat window was documented throughout as a hardcoded
  600s that `policy.heartbeat_duration` does not drive. It is the opposite: the
  server uses `heartbeat_duration` seconds when that column is set and falls back
  to 600s only when it is null (`Policy::effective_heartbeat_duration_secs`, and
  `COALESCE(p.heartbeat_duration, 600)` in the cull job's claim query).
  `MACHINE_HEARTBEAT_WINDOW_MS` is now documented as the 600s **fallback** and
  `startHeartbeat` as a scheduler you size yourself: dividing the constant is safe
  only while `heartbeat_duration` is unset. The real value is recoverable without
  a policy getter — on a read-backed machine (`verifyAndDecryptMachineFile`, or
  `generateOfflineProof`'s `machine`, whose queries join the policy)
  `next_heartbeat_at - last_heartbeat_at` **is** the effective window, and
  `MachineAttributes.next_heartbeat_at` now documents that recipe with its three
  caveats: not from a ping response (no policy join there, so it always reads
  `+600s`), `null` until the machine has been pinged once, and a snapshot from
  issue time. Learn the window out of band only when no machine file is
  available. The 30s process window really is hardcoded and is unchanged.

## 0.3.3

### Patch Changes

- 3f59993: CI now fails a pull request that changes the package without declaring a release intent.

  Versioning here reads `.changeset/*.md` files rather than commit messages, so a PR that omits
  one publishes nothing and does so silently — that happened once already. The new check makes the
  omission visible; when a change genuinely needs no release, `pnpm changeset --empty` records that
  decision explicitly. No package code changed.

## 0.3.2

### Patch Changes

- 24e52a0: Release automation now opens its version PR with a GitHub App token.

  Release PRs were previously opened with the default `GITHUB_TOKEN`, which GitHub refuses to let
  trigger workflows. CI therefore never reported on the version PR, branch protection blocked it,
  and every release needed an admin override. No package code changed.

## 0.3.1

### Patch Changes

- 3e0ded6: Correct the published documentation and align package metadata.

  The README and the doc comments that render on the package page described
  behaviour the code no longer has: license-file keys documented as a
  zero-pad/truncate transform when they are derived with HKDF-SHA256, and HTTP 429
  documented as never returned and unhandled when the transport parses
  `Retry-After`, backs off with jitter, and retries every `GET` plus the five safe
  `POST` actions. The offline format-v2 compatibility break was undocumented.

  Package keywords and the description are now the same set used across every
  official SDK. No runtime behaviour changed.

## 0.3.0

### Minor Changes

- 74197e1: License-file key derivation replaced with HKDF-SHA256 (the old zero-pad/truncate transform is
  removed, not deprecated). Offline license-file format v2: `alg` must end in `+v2`, signed
  `meta` claims (iat/exp/jti/kid), `exp` enforced with a 60s clock-skew tolerance. HTTP 429
  handling: capped and parsed `Retry-After`, jittered exponential backoff, auto-retry scoped to
  `GET` plus the five safe `POST` actions (`validate`, `validate-key`, `check-in`, `check-out`,
  `ping`) -- creates are deliberately excluded.

  **Compatibility note:** offline license files must be format v2. v1 files are rejected outright
  with no fallback path -- this is a real behavioral break for any caller holding a v1-issued
  `.lic` file, released as a minor version by deliberate choice rather than because the change is
  backward compatible. Treat this note as the actual compatibility warning regardless of the
  semver level.

## 0.2.2

### Patch Changes

- 4db546a: Fix canonical-JSON key sorting to use UTF-8 byte order instead of JS's default UTF-16 code-unit order, matching the server's serde_json BTreeMap ordering. Without this, an offline machine proof whose dataset has keys spanning certain non-ASCII Unicode ranges (BMP Private-Use vs supplementary-plane characters) could fail client-side verification even though it was legitimately signed server-side.

## 0.2.1

### Patch Changes

- 27338ea: Switch npm publishing to Trusted Publishing (OIDC) instead of a stored NPM_TOKEN secret. Fixes a release workflow bug where the auto-generated .npmrc expected NODE_AUTH_TOKEN but the workflow only ever set NPM_TOKEN, so CI publishes were running unauthenticated.

## 0.2.0

### Minor Changes

- 7b6a431: Implement the full `@tamga/sdk` client surface: license validation (by key/by id/quick-validate), check-in, offline license/machine file checkout with signature verification and decryption (Ed25519 + multi-scheme RSA/ECDSA, HKDF and naive-key derivation), machine/component/process management with heartbeat schedulers, machine offline proof generation and verification, entitlements, and a typed JSON:API error hierarchy. Built on native `fetch` and `crypto.subtle` (WebCrypto) plus `@noble/curves`/`@noble/hashes` for cross-runtime (Node/Deno/Bun/browser) consistency.
- 4317819: Initial project scaffold: package/build tooling, stub module layout, CI, and release automation for the `@tamga/sdk` JavaScript/TypeScript SDK. No client, transport, crypto, or checkout logic is implemented yet.
