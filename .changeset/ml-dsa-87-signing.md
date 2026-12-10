---
"@tamga/sdk": minor
---

Verify every Tamga signature as ML-DSA-87 (FIPS 204), each format under its own context string, as the Tamga API now signs. The API replaced Ed25519, ECDSA and every RSA scheme with no transition, so this release needs a server that signs with ML-DSA-87 and cannot read anything signed the old way.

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
