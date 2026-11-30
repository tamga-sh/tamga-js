---
"@tamga/sdk": minor
---

2026-11 security hardening. Several defaults change (see "Changed behaviour"),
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
