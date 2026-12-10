# Security Policy

## Scope

`@tamga/sdk` implements, from scratch, the client-side cryptographic verification for Tamga's offline license/machine file formats (`src/checkout/*.ts`) and offline proof tokens (`src/proof.ts`), using `node:crypto` for ML-DSA-87 on Node.js, `@noble/post-quantum` for ML-DSA-87 on Deno, Bun and browsers, `@noble/hashes` and native `crypto.subtle` (WebCrypto) — see `src/crypto/*.ts`. A vulnerability in this surface could allow a forged or tampered offline license/machine file to be accepted as genuine by any application embedding this SDK.

The properties this surface is expected to hold:

- **Both file formats derive their AES-256-GCM key with HKDF-SHA256** (`src/crypto/hkdf.ts::deriveHkdfKey`), never from the license key's raw bytes. License files use `salt = "tamga:license-file-key-v1"`, `ikm = <license key>`, `info = "license-file"` (`src/crypto/hkdf.ts::deriveLicenseFileKey`); machine files use `salt = "tamga:machine-file-key-v1"`, `ikm = <license key>`, `info = <fingerprint>` (`src/checkout/machineFile.ts::verifyAndDecryptMachineFile`). The earlier zero-pad/truncate transform and the module that implemented it were deleted, not deprecated — a caller cannot opt back into the weaker derivation.
- **ML-DSA-87 (FIPS 204, pure) is the only signature accepted, and it is verified strictly.** The server produces no other, so this SDK has no code, key format, `alg` string or proof prefix for any earlier algorithm: an old one is an error, never a fallback. The public key must be the exact 2614-byte SPKI (`id-ml-dsa-87` header compared whole), the signature exactly 4627 bytes, and the message the raw signed bytes (`src/crypto/mlDsa.ts::verifyMlDsa87`). The key id is the first 8 bytes of SHA-384 over the SPKI bytes (`src/crypto/keyId.ts`).
- **Each format is signed under its own FIPS 204 context, and the caller picks it.** Licence file `tamga/license-file/v1`, machine file `tamga/machine-file/v1`, offline proof `tamga/offline-proof/v3`, signed validation response `tamga/validation-response/v1` (`src/crypto/mlDsa.ts::SIGNING_CONTEXTS`). The context comes from the verifier that was called, never from the input: a PEM's `BEGIN` label is outside the signed bytes, so it is only required to match the kind the caller expects. The context is passed to ML-DSA as FIPS 204 defines it (`node:crypto`'s `context` option, `@noble/post-quantum`'s `context` option); it is never emulated by prepending it to the message, and an empty or unknown context is refused.
- **Which ML-DSA-87 verifier runs, and what it rests on.** On Node.js ≥ 24.8 it is OpenSSL 3.5 through `node:crypto`, and only after a self-test at load: an embedded known signature (`src/crypto/mlDsaSelfTest.ts`) must verify under its own context and fail under another, because Node 24.6 and 24.7 accept the `context` option and silently ignore it. Anywhere that check fails, and always on Deno, Bun and browsers, the verifier is `@noble/post-quantum`, pinned to exactly `0.8.0`. ⚠️ `@noble/post-quantum` has **not** had an independent security audit (unlike `@noble/hashes`); it runs the same conformance vectors as the native path in this suite, but on those runtimes its correctness is the whole of the signature check. Treat an upgrade of it as a crypto change: review the diff and re-run the vectors.
- **Signed validation responses are verified from the body envelope, strictly.** `{"meta":{"signed":{"body","content_digest","signature_input","signature"}}}` with no unknown, missing or duplicated member and nothing beside it; the key is the one `keyid` names, with no fallback, and only if the key set holds it as live (responses are always signed with the active key: a key is live only when it was fetched with `status` exactly `"active"` and no `retired` value, or pinned with `fromPublicKeys` and not passed as `retired`; any missing or unknown status is not live; files and proofs still accept every held key because they can predate a rotation); a failure is an error, never the unsigned body (`src/internal/responseSignature.ts`).
- **Offline verification is tested against independently produced vectors.** `test/fixtures/ml-dsa/` holds the Tamga API's own conformance vectors, generated with Python `cryptography` (a licence file, an encrypted licence file, a machine file, a `v3.` offline proof, signed validation responses and a `wrong_context` set that must all fail; see its `PROVENANCE.md`), driven by `test/ml-dsa-vectors.spec.ts`, `test/offline-proof-v3.spec.ts` and `test/response-signature.spec.ts` through both ML-DSA implementations. ML-DSA signing is randomised, so they are verify-only vectors. Do not add a fixture this repository generated as evidence of interop: a builder that mirrors the verifier's own misreading of the wire format keeps CI green over a verifier that cannot open anything the server emits, which is how four defects in this path went unnoticed for two years.
- **Both offline file formats carry their expiry inside the signature, and it is enforced.** `meta.exp` is checked against the clock with a 60-second skew tolerance (`src/checkout/licenseFile.ts::verifyLicenseFileWithClaims`, `src/checkout/machineFile.ts::verifyMachineFileWithClaims`, sharing one `CLOCK_SKEW_TOLERANCE_SECONDS`), and a file whose `alg` is not exactly `base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87` — or whose payload carries no signed `meta` — is rejected. In the earliest format the requested TTL lived only in the unsigned response envelope, so a 24-hour trial file stayed cryptographically valid forever. `alg` is not covered by the signature (nor by the context), so the `alg` gate is an exact-match check that does not rely on signature validity.

## Reporting a vulnerability

Please **do not** open a public GitHub issue for a suspected security vulnerability. Instead:

1. Email the maintainers (see the `bugs`/`repository` fields in `package.json` for the current contact channel) with a description of the issue, affected version(s), and — if possible — a minimal reproduction.
2. Allow a reasonable window for a fix and coordinated disclosure before any public write-up.

We will acknowledge receipt, investigate, and aim to ship a patched release (with a `SECURITY_ADVISORY`-labeled changeset) as quickly as the severity warrants.

## What counts as a security issue here

- A `.lic`/`.mach` file that should fail signature verification but is accepted (or vice versa: a genuine, correctly-signed file that is incorrectly rejected, which is a functional bug but usually not itself a security issue unless it masks a deeper verification defect).
- A `.lic` file whose signed `meta.exp` has passed but which still verifies, or a file of an older format (an `alg` other than the two ML-DSA-87 strings, or no signed `meta`) that is accepted through any path.
- An offline proof (`"v3.<payload>.<signature>"`) that verifies against a payload it wasn't actually signed for (e.g. a field-order or serialization mismatch that happens to still pass), or an older proof prefix (`v1x0.`, `v2.`) accepted through any path.
- Any timing side-channel in signature/MAC comparison.
- Algorithm or context confusion — e.g. a key of another parameter set, a wrong-length signature, a signature made for one format (context) verifying as another, a file whose `BEGIN` label picks its own context, or a removed algorithm's `alg` string being accepted instead of rejected.
- A signed validation response whose envelope is accepted with an extra, missing or duplicated member, or whose failure falls back to the unsigned body.
- Key material (license keys, derived AES keys) appearing in logs, error messages, or thrown exceptions.
- Any dependency (`@noble/post-quantum`, `@noble/hashes`) advisory, or a Node.js/OpenSSL advisory in its ML-DSA verifier, that affects a primitive this SDK actually uses.

## Review process for this repo

Per `CONTRIBUTING.md`, every change touching `src/checkout/*.ts`, `src/crypto/*.ts`, or `src/proof.ts` requires a dedicated security review before merge — a general code review alone does not satisfy this gate. This is a human review requirement enforced at PR time; `.github/workflows/ci.yml` runs lint, typecheck, tests with coverage, a build, and a Deno/Bun smoke test, and does not automate the security review.

## Supported versions

Only the latest published major version of `@tamga/sdk` receives security fixes. See `CHANGELOG.md` (generated by Changesets) for release history once available.
