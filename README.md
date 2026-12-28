# @tamga/sdk

[![CI](https://github.com/tamga-sh/tamga-js/actions/workflows/ci.yml/badge.svg)](https://github.com/tamga-sh/tamga-js/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/%40tamga%2Fsdk.svg)](https://www.npmjs.com/package/@tamga/sdk)
[![coverage](https://codecov.io/gh/tamga-sh/tamga-js/branch/main/graph/badge.svg)](https://codecov.io/gh/tamga-sh/tamga-js)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

Official JavaScript/TypeScript SDK for Tamga. Integrate license activation,
offline verification, and machine management into your JavaScript/TypeScript
applications.

## Install

```bash
npm install @tamga/sdk
```

Also available via `pnpm add @tamga/sdk` or `yarn add @tamga/sdk`. Published on
the npm registry under the `@tamga` scope; the bare `tamga` name on npm belongs
to an unrelated package.

Node.js ≥24.8, Deno, Bun, and browsers are all supported from a single dual
ESM/CJS build. CI runs lint, typecheck and tests on Node 24.8 (the floor), 24
and 26, then executes the built `dist/` output on Deno and Bun in a separate job
(`.github/workflows/ci.yml`).

Every Tamga signature is ML-DSA-87 (FIPS 204) under a per-format context
string. Node.js verifies ML-DSA since 24.6 and takes the FIPS 204 `context`
option since **24.8**, which is why 24.8 is the floor; on Node the SDK uses
`node:crypto` (OpenSSL 3.5). Deno, Bun and browsers have no synchronous ML-DSA
verifier, so there the SDK verifies with
[`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum)
(pure TypeScript, with the same context handling); `mlDsa87Implementation()`
tells you which one is in use. Node 22 has no ML-DSA at all and is no longer
supported.

- **Node.js / Bun** — install as above.
- **Deno** — import via an `npm:` specifier, no install step:
  [`docs/examples/deno-quickstart.ts`](./docs/examples/deno-quickstart.ts).
- **Browser** — import the built ESM bundle in a `<script type="module">`:
  [`docs/examples/browser-quickstart.html`](./docs/examples/browser-quickstart.html).

## Quickstart

```ts
import { TamgaClient } from "@tamga/sdk";

const licenseKey = "YOUR-LICENSE-KEY";

// One account has one signing key set for ALL its products, so say which
// product this app sells: `productId` pins every validation to it.
const client = new TamgaClient({
  accountId: "your-account-id",
  baseUrl: "https://api.tamga.sh",
  auth: { kind: "license", key: licenseKey },
  productId: "your-product-id",
});

// With the pin, a license of another product comes back `valid: false` with
// `PRODUCT_SCOPE_MISMATCH` — even from a server that silently ignores scopes.
const { license, meta } = await client.validateByKey(licenseKey);

if (meta.valid) {
  console.log(`License ${license.id} is valid.`);
} else {
  // Match on `meta.code` — it is the stable, machine-readable outcome.
  // `meta.detail` is human text whose wording changes between server versions.
  console.log(`License ${license.id} is not valid: ${meta.code}`);
}
```

Every networked operation is a method on `TamgaClient`. `licenseId` /
`machineId` / `processId` / `entitlementId` are the resource's UUID, and every
method sends whatever `auth` transport was configured.

| Method | Endpoint |
|---|---|
| `validateByKey(key, { scope? })` | `POST /licenses/actions/validate-key` |
| `validateById(licenseId, { scope?, skipTouch? })` | `POST /licenses/{id}/actions/validate` |
| `quickValidate(licenseId)` | `GET /licenses/{id}/actions/validate` |
| `checkIn(licenseId)` | `POST /licenses/{id}/actions/check-in` |
| `checkOutLicense(licenseId, { encrypt?, ttl? })` | `GET /licenses/{id}/actions/check-out` (raw PEM) |
| `checkOutLicenseJson(licenseId, { encrypt?, ttl? })` | `POST /licenses/{id}/actions/check-out` (JSON:API resource) |
| `checkOutMachine(machineId, { encrypt?, ttl? })` | `GET /machines/{id}/actions/check-out` (raw PEM) |
| `checkOutMachineJson(machineId, { encrypt?, ttl? })` | `POST /machines/{id}/actions/check-out` (JSON:API resource) |
| `createMachine(licenseId, fingerprint, opts?)` | `POST /machines` |
| `activateMachine(licenseId, fingerprint, opts?, { scope?, reuseExistingMachine? })` | composed: create + validate, rolled back on any verdict but `VALID` |
| `getLicense(licenseId)` | `GET /licenses/{id}` |
| `getLicensePolicy(licenseId)` | `GET /licenses/{id}/policy` |
| `getPolicy(policyId)` | `GET /policies/{id}` |
| `getMachine(machineId)` | `GET /machines/{id}` |
| `listMachines(opts?)` | `GET /machines` (**offset**-paginated) |
| `findMachineByFingerprint(licenseId, fingerprint, opts?)` | composed: search + exact re-check |
| `updateMachine(machineId, attrs)` | `PATCH /machines/{id}` |
| `pingHeartbeat(machineId)` | `POST /machines/{id}/actions/ping-heartbeat` |
| `pingHeartbeatWithSequence(machineId, identity)` | the same route, carrying the installation's heartbeat sequence |
| `resetHeartbeat(machineId)` | `POST /machines/{id}/actions/reset-heartbeat` |
| `deleteMachine(machineId)` | `DELETE /machines/{id}` (a licence-key bearer can get `422 TRANSFER_LIMIT_EXCEEDED` or `409 CLONE_STATUS_LOCKED`, see below) |
| `startHeartbeat(machineId, intervalMs)` | convenience scheduler around `pingHeartbeat` |
| `startHeartbeatFromPolicy(machineId, licenseId, opts?)` | `startHeartbeat`, interval read off the policy |
| `resolveHeartbeatWindowMs(licenseId)` | the policy's real heartbeat window, in ms |
| `generateOfflineProof(machineId, dataset?)` | `POST /machines/{id}/actions/generate-offline-proof` |
| `createComponent(machineId, fingerprint, name, metadata?)` | `POST /components` |
| `listComponents(machineId, { limit?, after? })` | `GET /machines/{id}/components` |
| `createProcess(machineId, pid, metadata?)` | `POST /processes` |
| `pingProcess(processId)` | `POST /processes/{id}/actions/ping` |
| `deleteProcess(processId)` | `DELETE /processes/{id}` |
| `listMachineProcesses(machineId, { limit?, after? })` | `GET /machines/{id}/processes` |
| `startProcessHeartbeat(processId, intervalMs?)` | convenience scheduler around `pingProcess` |
| `listEntitlements(licenseId, { limit?, after? })` | `GET /licenses/{id}/entitlements` |
| `getEntitlement(licenseId, entitlementId)` | `GET /licenses/{id}/entitlements/{entitlementId}` |
| `hasEntitlement(licenseId, code, limit?)` | convenience wrapper around `listEntitlements` |
| `incrementEntitlementUsage(licenseId, entitlementId, increment?)` | `POST /licenses/{id}/entitlements/{entitlementId}/actions/increment` |
| `decrementEntitlementUsage(licenseId, entitlementId, decrement?)` | `POST /licenses/{id}/entitlements/{entitlementId}/actions/decrement` |
| `resetEntitlementUsage(licenseId, entitlementId)` | `POST /licenses/{id}/entitlements/{entitlementId}/actions/reset` |
| `checkForUpgrade(opts)` | `GET /releases/actions/upgrade` |
| `listReleases({ page?, size?, productId?, channel?, status? })` | `GET /releases` |
| `getRelease(releaseId)` | `GET /releases/{id}` |
| `listReleaseArtifacts(releaseId, { limit?, after? })` | `GET /releases/{id}/artifacts` |
| `getArtifact(artifactId)` | `GET /artifacts/{id}` |
| `getArtifactDownloadUrl(artifactId, { ttlSeconds? })` | `GET /artifacts/{id}/actions/download` (presigned URL, never followed) |
| `downloadArtifact(artifactId, destination)` | the download route, then a streamed, verified fetch from storage |
| `health()` | `GET /v1/health` (not account-scoped) |
| `dispose()` | stops every timer this client started |

Several of these need a caveat before you wire them in:

- `quickValidate` does not record the validation when the request carries an
  `Origin` header — which a browser always adds. See **Known gaps**.
- `resetHeartbeat` and `generateOfflineProof` are role-gated and always `403`
  for a license-key credential. So is `getPolicy`, which needs `policy.read`;
  use `getLicensePolicy` instead, which needs only `license.read`. See
  **Auth transports**.
- `listEntitlements` ignores `after`: that route is not paginable server-side.
- `incrementEntitlementUsage` / `decrementEntitlementUsage` / `resetEntitlementUsage`
  only work on an entitlement **directly attached** to the license — one only
  inherited through the license's policy has no counter row and these `404`.
  See **Entitlements and meters** below.
- **`listMachines` is offset-paginated and every other list here is not.** It
  takes `page` / `size` and returns `{ items, page: { number, size, total,
  totalPages } }`; `listComponents` and `listMachineProcesses` take
  `limit` / `after` and return a bare array. Sending the wrong one is silent in
  both directions.
- `createMachine`'s `memory` / `disk` are **megabytes**, and so are
  `updateMachine`'s — which also cannot clear a field back to `null`.
- `startHeartbeat` never stops on a `heartbeat_status` value — and a ping
  cannot report `"DEAD"` in the first place (a machine *read* can). See
  **Known gaps**.
- `checkForUpgrade` returning `undefined` does **not** mean you are up to
  date. See **Known gaps**.
- `deleteProcess` is not optional housekeeping: nothing server-side reaps a
  stale process row. See **Known gaps**.

Errors are typed subclasses of `TamgaError` (`NotFoundError`,
`FingerprintTakenError`, `MachineLimitExceededError`, `MeterLimitExceededError`,
`LicenseNotAllowedError`, `CheckInNotRequiredError`, …). Match on the stable
`.code`, never on `.message` / `.detail`.

More runnable examples — scoped validation, machine heartbeats, offline `.lic` /
`.mach` verification, offline proof tokens, Deno and browser quickstarts — live
in [`docs/examples/`](./docs/examples).

## Entitlements and meters

Every entitlement is either a `kind: "flag"` (a plain boolean grant —
the only kind that existed before entitlement metering) or a `kind: "meter"` —
a named, per-license counter with its own cap. `kind` is always present on
every response; a license-scoped listing also carries `max_value` (the
effective cap — `null` means unlimited) and `current_value` (the running
count, `0` if never incremented or if this entitlement is only inherited from
the license's policy and has never been directly attached).

```ts
const [entitlement] = await client.listEntitlements(licenseId);

if (entitlement.attributes.kind === "meter") {
  console.log(`${entitlement.attributes.current_value}/${entitlement.attributes.max_value ?? "∞"}`);
}

// Bump a directly-attached meter's usage by 1 (or pass a custom amount) and
// read back the fresh current_value from the same response.
const updated = await client.incrementEntitlementUsage(licenseId, entitlement.id);
console.log(updated.attributes.current_value);

// Give some usage back.
await client.decrementEntitlementUsage(licenseId, entitlement.id, 3);

// Start a billing period over.
await client.resetEntitlementUsage(licenseId, entitlement.id);
```

```ts
import { MeterLimitExceededError } from "@tamga/sdk";

try {
  await client.incrementEntitlementUsage(licenseId, entitlement.id, 100);
} catch (error) {
  if (error instanceof MeterLimitExceededError) {
    // error.entitlementId names which meter hit its cap (meta.entitlement_id).
    console.log(`entitlement ${error.entitlementId} is at its limit`);
  } else {
    throw error;
  }
}
```

## Auth transports

Five transports are modelled; pass one as `auth` in `TamgaClientConfig`
(`src/transport.ts::authHeaders`, `src/transport.ts::authQueryParam`).

```ts
import type { AuthCredentials } from "@tamga/sdk";

// The primary transport for embedded/client SDKs.
const license: AuthCredentials = { kind: "license", key: "YOUR-LICENSE-KEY" };

const bearer: AuthCredentials = { kind: "bearer", token: "tok-..." };

// Basic has three sub-forms: "email-password", "token", "license-key".
const basic: AuthCredentials = { kind: "basic", form: "token", token: "tok-..." };

// Browser/portal-only — requires a matching Origin header.
const cookie: AuthCredentials = {
  kind: "cookie",
  sessionId: "00000000-0000-0000-0000-000000000000",
  origin: "https://app.example.com",
};

// Sent as ?token=… instead of a header.
const query: AuthCredentials = { kind: "query", token: "tok-..." };
```

Tokens are treated as opaque strings throughout — there is no prefix-based type
detection. A raw license key embedded in browser-shipped code is inherently
visible to the end user; that is expected for the `license` transport. Never
embed a Bearer or Basic *account* credential in client-side code.

> [!IMPORTANT]
> **Auth is enforced server-side, and a license key is not automatically a
> valid credential.** The server accepts `Authorization: License <key>` only
> when the license's policy sets `authentication_strategy` to `"LICENSE"` or
> `"MIXED"`. That column **defaults to `"TOKEN"`**, and `"NONE"` rejects the
> key the same way — so against a default policy every call returns
> `401 LICENSE_NOT_ALLOWED` (`LicenseNotAllowedError`). It is a configuration
> precondition, not a retryable auth failure: no retry, key rotation, or
> re-prompt can fix it, only a policy change.
>
> Two further limits on a license-key credential:
>
> - `resetHeartbeat` and `generateOfflineProof` are **role**-gated, not
>   permission-gated, and always answer `403` for it. Proofs have to be minted
>   by a backend holding an account-level token; `verifyOfflineProofV3` needs no
>   credential and is the half a client can run.
> - An expired license whose policy uses `expiration_strategy:
>   "REVOKE_ACCESS"` is rejected at the auth gate with `401 LICENSE_EXPIRED`,
>   so validate is not reachable to report the expiry. Under the other three
>   strategies it authenticates and comes back as an `EXPIRED` validation code.

## Offline verification

These functions never touch the network once the relevant public key is embedded
in your application, so they work in air-gapped environments.

| Function | Purpose |
|---|---|
| `verifyLicenseAndMachine(licPem, machPem, licenseKey, fingerprint, keySet, options?)` | **Recommended.** Verify a `.lic` and its `.mach` as a pair against an embedded key set |
| `verifyAndDecryptLicenseFile(pem, publicKey, licenseKey?, now?, options?)` | Verify, decrypt and check a `.lic` file |
| `verifyLicenseFileWithClaims(pem, publicKey, licenseKey?, now?, options?)` | The same, also returning the signed `iat`/`exp`/`jti`/`kid` and the `raw` payload |
| `verifyAndDecryptMachineFile(pem, publicKey, keyMaterial?, now?, options?)` | Verify, decrypt and check a `.mach` file |
| `verifyMachineFileWithClaims(pem, publicKey, keyMaterial?, now?, options?)` | The same, also returning the signed claims and the `raw` payload |
| `verifyLicenseFileWithKeySet(pem, keySet, licenseKey?, now?, options?)` | Verify a `.lic` file against the signing key its `kid` names — survives a key rotation |
| `verifyMachineFileWithKeySet(pem, keySet, keyMaterial?, now?, options?)` | The same for a `.mach` file |
| `verifyOfflineProofV3(proof, keySet, expectations)` | Verify a `"v3."` offline proof: signed, time-bound and license-bound |
| `verifyMlDsa87(message, signature, publicKeySpki, context)` | The raw primitive: pure ML-DSA-87 over a 4627-byte signature, under one of `SIGNING_CONTEXTS` |
| `computeFingerprint(components)` | Canonicalise labelled components into a stable machine fingerprint |
| `canonicalFingerprintString(components)` | The string `computeFingerprint` hashes — for debugging a cross-SDK disagreement |

```ts
import { TamgaClient, CheckoutError, verifyAndDecryptLicenseFile } from "@tamga/sdk";

declare const client: TamgaClient;
declare const licenseId: string;
// Your account's ML-DSA-87 public key: the 2614-byte SubjectPublicKeyInfo DER
// (what `GET /signing-keys` publishes as base64), embedded at build time.
// Fetching it at verify time would defeat the point of offline verification.
declare const publicKey: Uint8Array;

// Encrypted by default under license-key auth; say so anyway.
const pem = await client.checkOutLicense(licenseId, { encrypt: true, ttl: 24 * 3600 });

try {
  const license = await verifyAndDecryptLicenseFile(pem, publicKey, "YOUR-LICENSE-KEY", undefined, {
    expectedProductId: "your-product-id", // one account, one key set, many products
    requireEncrypted: true,
    requireExpiry: true,
  });
  // The signed ids and limits are typed: policy_id, product_id, max_cores, entitlements, ...
  console.log(`Verified offline: ${license.id} (${license.attributes.status}, product ${license.attributes.product_id})`);
} catch (error) {
  if (error instanceof CheckoutError) {
    // `error.code` is the cross-SDK name; `error.kind` the finer variant.
    switch (error.code ?? error.kind) {
      case "LICENSE_EXPIRED":
      case "LICENSE_SUSPENDED":
        // The verified file rides on the error, for apps with a grace period.
        console.log("Authentic, but the license is no longer in force.", error.result?.raw);
        break;
      case "expired":
        console.log("Authentic, but past its signed file expiry — check out a fresh file.");
        break;
      default:
        throw error;
    }
  } else {
    throw error;
  }
}
```

Beyond the signature, a verified `.lic` is checked in this order: encryption
requirement, decryption, payload shape (`policy_id`/`product_id` must be
signed), the key of a plain file against yours (`LICENSE_KEY_MISMATCH`), product
and policy (`PRODUCT_MISMATCH` / `POLICY_MISMATCH`), `exp` and `iat`
(`FILE_NOT_YET_VALID` for an `iat` in the future — the signal of a rolled-back
clock), the license's own state, entitlements. Product and policy come first on
purpose: an expired or suspended file of another product is a
`PRODUCT_MISMATCH` that exposes nothing, never a `LICENSE_EXPIRED` whose
`error.result` would hand the other product's license to a grace-period
handler. Required entitlement codes are matched **exactly and case-sensitively**
against the signed list (`"Pro"` is not `"pro"`), unlike the online scope.
`enforceLicenseState` is **on by default**: a suspended license, or one whose
`expiry` passed more than 60 s ago, is refused with `LICENSE_SUSPENDED` /
`LICENSE_EXPIRED`. Pass `enforceLicenseState: false` — or catch the error and
read `error.result` — if you run a grace period.

The `exp` of a file is `min(now + ttl, license.expiry)` when the license has an
expiry, and is **absent** when the license has none and no `ttl` was asked for:
that file never expires, which is what an on-premises product that must keep
working offline wants. If your app wants a bounded offline period, pass `ttl`
at check-out and `requireExpiry: true` here.

Pass a trusted timestamp (`options.now` or the fourth argument, in Unix seconds)
when you are defending against a user winding the local clock back.

There is one signing algorithm, ML-DSA-87, so a machine file needs no scheme
from you: its `alg` must be exactly `base64+ml-dsa-87` or
`aes-256-gcm+ml-dsa-87`, and anything else is refused.

```ts
import { verifyAndDecryptMachineFile } from "@tamga/sdk";

declare const machPem: string;
declare const publicKey: Uint8Array;

const machine = await verifyAndDecryptMachineFile(machPem, publicKey, {
  licenseKey: "YOUR-LICENSE-KEY",
  fingerprint: "fp-abc123",
}, undefined, { requireEncrypted: true });
```

`publicKey` is your account's ML-DSA-87 public key as SubjectPublicKeyInfo DER,
exactly 2614 bytes (the base64 value `GET /signing-keys` publishes, decoded). A key
of any other algorithm or shape is refused.

### Signing contexts

Each format is signed under its own FIPS 204 context string, so a signature
made for one format never verifies as another:

| Format | Context |
|---|---|
| Licence file (`-----BEGIN LICENSE FILE-----`) | `tamga/license-file/v1` |
| Machine file (`-----BEGIN MACHINE FILE-----`) | `tamga/machine-file/v1` |
| Offline proof (`v3.`) | `tamga/offline-proof/v3` |
| Signed validation response (`meta.signed`) | `tamga/validation-response/v1` |

The context comes from **the function you call**, never from the file: the
licence-file verifiers use the licence-file context and the machine-file
verifiers the machine-file one. The `BEGIN` label is outside the signed bytes,
so it is only checked to match: a machine file handed to a licence-file
verifier is refused as a malformed PEM, and a machine file relabelled
`LICENSE FILE` fails its signature. The strings are exported as
`SIGNING_CONTEXTS`.

A machine file carries the same signed `meta.exp` a license file does, and it is
enforced here too, so pass a trusted timestamp (the fourth argument, `now`)
when the local clock cannot be trusted. A plain `.mach` is **not** bound to a
machine by encryption, so its signed `fingerprint` is compared with the one you
pass (`FINGERPRINT_MISMATCH`) — without that a plain file copies to any number
of machines. Prefer `requireEncrypted: true`, and `verifyLicenseAndMachine`
below, which also checks that the machine file belongs to *that* license.

### Surviving a signing-key rotation

Verifying against a single embedded key has one failure mode worth designing
around: when the account rotates its signing key, every file signed
*before* the rotation stops verifying. The file is authentic and the license
may well still be valid, so a paying customer gets locked out.

Verify through a `SigningKeySet` holding the current key and every retired
one, and files from either side of a rotation keep verifying:

```ts
import { SigningKeySet, CheckoutError, verifyLicenseFileWithKeySet } from "@tamga/sdk";

declare const pem: string;

// Every public key your account has ever signed with, standard base64 of the
// 2614-byte ML-DSA-87 SubjectPublicKeyInfo — the newest first, the retired ones
// after it. Pinned in the binary, so this stays fully offline.
const keySet = SigningKeySet.fromPublicKeys([
  "<current key>",
  "<key retired at the last rotation>",
]);

try {
  const { license, claims } = await verifyLicenseFileWithKeySet(pem, keySet);
  console.log(`Verified offline: ${license.id}, signed by key ${claims.kid}`);
} catch (error) {
  if (error instanceof CheckoutError && error.kind === "crypto" && error.reason === "signature") {
    // No key in the set verified it. The message lists the set's kids. Either
    // the set predates a rotation (ship an update carrying the new public key;
    // never fetch keys at runtime to "fix" it) or the file is not genuine.
    console.warn(error.message);
  }
  throw error;
}
```

**Trust anchor — read this before you reach for `getSigningKeySet()`.** A key
set fetched at runtime (`client.getSigningKeySet()`, `listSigningKeys()`) is
only trustworthy in a backend the vendor controls. An application installed on
a customer's machine or site must verify **only against keys compiled into its
build** and must **never merge fetched keys into that set**: a rogue host, a
TLS-intercepting proxy or an edited config would inject its own key and sign any
license. Rotation is handled by shipping the new public key in a release
*before* rotating, and keeping retired keys in the set. (A raw license key could
not call `GET /signing-keys` anyway — it is gated on `account.read`, which the
license-key role does not hold.)

Three things about this are deliberate and worth knowing before you build on it:

- **Retired keys belong in the set.** Filtering down to the active key
  reintroduces the very problem this solves.
- **Every held key is tried against the signature before a byte of the file is
  decoded.** When none verifies, the result is `CheckoutError` `"crypto"` with
  `reason: "signature"` and the set's kids in the message; the unverified file
  is never decoded, decrypted or parsed to say more, so a stale set and a
  forgery look the same. Once a signature has verified, `reason: "decryption"` usually
  means the wrong license key — except that `alg` is **not** covered by the
  signature, so a verified license file whose `alg` was flipped from the
  plain to the encrypted variant produces the same `reason: "decryption"`
  even with the correct key. Trust `alg` only when it comes from a source you
  control, not merely because the file verified.
- **`SigningKeyError` has one kind, `"invalid-key"`**: a key you passed in is
  not a 2614-byte ML-DSA-87 SubjectPublicKeyInfo. `fromPublicKeys` refuses it
  rather than skipping it, because a pinned key that silently vanished would
  refuse every genuine file in the field.

`signingKeyId(publicKeyBase64)` computes the `kid` for a key you hold: the first
8 bytes of SHA-384 over the **decoded** SPKI DER bytes, as 16 lower-case hex
characters. ⚠️ Not over the base64 string, and not SHA-256 — those were the rules
of an earlier key format and produce an id that matches nothing a current server emits.
It throws `SigningKeyError` (`"invalid-key"`) for input that is not an ML-DSA-87
SPKI.

`GET /signing-keys` publishes keys with `algorithm: "ml_dsa_87"` only;
`SigningKeySet.fromResources` keeps those and ignores anything else, so a
resource of another algorithm can never end up trusted. It indexes each key by
the kid computed from the key itself and leaves out (and lists in
`mismatches`) any resource whose served `id` disagrees. Every key in the set
verifies files and offline proofs, but a signed validation response is accepted
only from a live key (`isLive`), because responses are always signed with the
active key: a fetched key is live only when its `status` is exactly `"active"`
and it has no `retired` value (any other or missing status is not), and a
pinned key is live unless you pass it as retired:
`SigningKeySet.fromPublicKeys([current], { retired: [previous] })`.

> **Upgrade note — `@tamga/sdk` 0.9.0: ML-DSA-87 only.** The Tamga API replaced
> Ed25519, ECDSA and every RSA scheme with ML-DSA-87 (FIPS 204), with no
> transition period, because every elliptic-curve and RSA signature falls to a
> quantum computer. This SDK follows, so it needs a server that signs with
> ML-DSA-87, and:
>
> - **Node.js 24.8 or later** (or Deno, Bun or a browser). Node 22 cannot verify
>   ML-DSA-87.
> - You must embed your account's **new ML-DSA-87 public key**. Fetch it once, in
>   a vendor-controlled backend, from `GET /v1/accounts/{id}/signing-keys` (the
>   `ml_dsa_87` key, base64 SPKI of 2614 bytes) and ship it in your application's
>   key set. Ed25519, ECDSA and RSA keys are refused.
> - Licence files, machine files, offline proofs and public keys issued under
>   the old algorithms no longer verify, and there is no fallback: an old `alg`
>   (`ed25519`, `rsa-*`, `ecdsa-*`, any `+v2` string), a `v2.` or `v1x0.` proof, or
>   a key that is not ML-DSA-87 is an error, never a downgrade. Check out fresh
>   files and request fresh proofs.
> - Signed validation responses now travel in the body: the SDK sends
>   `Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce="…"`, verifies the
>   `{"meta":{"signed":{…}}}` envelope and returns the decoded inner body. There
>   are no signature headers, and the reply may be compressed.
> - A policy or licence `scheme` is `ML_DSA_87_SIGN` or null (null means the
>   same). Reading a resource never throws on an unfamiliar scheme string.
> - The `scheme` parameter of `verifyAndDecryptMachineFile` /
>   `verifyMachineFileWithClaims` is gone, `verifyOfflineProof` (`v1x0.`) and
>   `verifyOfflineProofV2` became `verifyOfflineProofV3`, `generateOfflineProof`
>   no longer returns `proofV2`, and the Ed25519, ECDSA and RSA verifier exports
>   were removed in favour of `verifyMlDsa87`.
> - A file that no key in your `SigningKeySet` verifies is now always
>   `CheckoutError` `"crypto"`/`reason: "signature"`, with the set's kids in the
>   message. The SDK no longer opens an unverified file to read its `kid`, so
>   the `SigningKeyError` kind `"unknown-key-id"` and its `keyId` property are
>   gone: catch the signature failure instead.
> - `SigningKeySet.fromResources` indexes by the kid computed from each key and
>   drops a resource whose served `id` disagrees (still listed in `mismatches`).
>   Signed validation responses accept only a live key: fetched as exactly
>   `"active"` with no `retired` value, or pinned and not passed as `retired`.
> - A `now` or offline-proof `maxAge` that is not a finite number throws
>   `RangeError` instead of switching the expiry or age check off.

> **Compatibility warning — only ML-DSA-87 files are accepted.** `alg` must be
> exactly `base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87`, the signature must
> verify under the format's own context, and the signed payload must carry its
> `meta` claims; any older file is **rejected outright, with no fallback path**
> (`src/checkout/licenseFile.ts::verifyLicenseFileWithClaims`,
> `src/checkout/machineFile.ts::verifyMachineFileWithClaims`). Re-run checkout
> to obtain a current file.

## Offline (air-gapped) activation

A machine that never reaches the network can still be activated, renewed and
released. `OfflineActivator` builds a **request** for the customer to carry to the
offline activation page on any connected device, imports the signed **bundle** that
comes back (a `.tamga` file: a licence file and a machine file, both encrypted,
under one ML-DSA-87 signature) and re-verifies it at every start. It does no
networking and works in Node.js with a file-backed state store; Deno, Bun and
browsers pass their own `StateBackend`. The example is
[`docs/examples/offline-activation.ts`](docs/examples/offline-activation.ts).

```ts
import { detectFingerprintSync, SigningKeySet } from "@tamga/sdk";
import { OfflineActivator, OfflineError } from "@tamga/sdk/offline";

const activator = new OfflineActivator({
  accountId, productId,
  licenseKey,                                   // read it from the user or the environment, never a literal
  trustedKeys: SigningKeySet.fromPublicKeys(EMBEDDED_PUBLIC_KEYS), // compiled into the build
  fingerprint: detectFingerprintSync(accountId), // or a string
  pageBaseUrl: "https://console.example.com",   // optional: requests then carry the page URL
});

// At start-up: look before you create. A request already waiting is shown again.
let status;
try {
  status = await activator.status();               // none | pending | installed | tombstoned
} catch (error) {
  if (!(error instanceof OfflineError) || error.code !== "STATE_TAMPERED") throw error;
  // The record is damaged, or the licence key is wrong: the two look the same. Starting over
  // forgets the time mark, the revoked-bundle list and any outstanding receipt, so ask first.
  if (!(await askOperator("The activation record cannot be read. Start a new activation?"))) throw error;
  status = { state: "none" as const };
}
if (status.state === "installed") {
  await activator.verifyInstalled();              // throws on expiry, CLOCK_ROLLBACK, damage (STATE_TAMPERED: same recovery)
} else {
  const request = status.state === "pending"
    ? await activator.pendingRequest()
    : await activator.createRequest("activate", { name: "Lab PC" }); // also the (confirmed) recovery from STATE_TAMPERED
  // show request.url, or save request.fileBytes as request.fileName, for the customer
}

// Later, with the bundle the page produced:
await activator.importBundle(bundleText);
```

- **Renewal** is `createRequest("renew")` then `importBundle`; **deactivation** is
  `createDeactivationReceipt()`, which disables the licence locally first and returns a
  receipt the customer carries to the page. Receipts are kept (up to 16) until
  `clearDeactivationReceipt(jti)`; `pendingReceipts()` lists them. A receipt older
  than 7 days is re-minted when shown again, so it is never shown stale. Importing an
  activate or renew bundle for a machine removes that machine's pending receipts in the
  same write: a receipt says "this device has disabled itself", which is no longer true
  once the device adopts the machine again. Receipts of other machines stay.
- **Time.** Every start verifies at `max(system clock, highest time ever seen)`. The
  stored mark rises at most once a minute and a failed write fails the call. A clock set back more
  than `rollbackTolerance` (60 to 3600 s, default 300) is `CLOCK_ROLLBACK`. Importing a
  renewal is the way out of a clock that was once set far ahead: its issue time becomes the new mark.
- **Cost.** `verifyInstalled()` is not cached: each call repeats two ML-DSA-87 verifications and the
  decryption of both files (milliseconds natively, tens of milliseconds in pure JavaScript). Verify at start
  and at feature boundaries, not in a hot loop.
- **State.** One sealed record (AES-256-GCM under a key derived from the licence key, the account,
  the product and the fingerprint) in `FileStateBackend` (default `$XDG_DATA_HOME/tamga/<account>/<product>/`,
  `~/Library/Application Support/tamga/...`, `%LOCALAPPDATA%\tamga\...`), written atomically with mode 0600 as `offline-state-js-v1.bin` (each SDK has its own file name, so two SDKs on one host for the same account and product never open each other's record; an explicit directory is unaffected) under a lock file (`offline-state.lock`) so two processes cannot lose each other's update; a stored bundle is the signed envelope re-armoured, never the raw text.
  Implement `StateBackend` (with `withLock`, if two writers can reach it) to keep it in the operating system's keychain (or a TPM-backed store) instead.
- **One module system per process.** `@tamga/sdk/offline` shares its error classes with `@tamga/sdk`, so load
  both through the same format: both `import` or both `require`. Mixing them (the main entry as ESM and the
  offline subpath as CJS, or the reverse) gives two copies of `OfflineError`'s parent classes, and an
  `instanceof TamgaError` or `instanceof CheckoutError` taken across the two is `false`. Match on the stable
  `.code` / `.kind` if you cannot avoid it. A trusted key set is checked by its methods, not by class, so a
  set built by the other copy still works; build it with `SigningKeySet.fromPublicKeys`, which validates the keys.
- **Local disk only.** The state directory must be on a local filesystem: the lock's age is a file mtime read
  against this machine's clock, and a network share with skewed clocks or weak `O_EXCL` semantics can break a
  live lock or keep a dead one.
- **Recovery.** A damaged record is `STATE_TAMPERED`, and so is a wrongly set licence key: an AEAD
  failure cannot tell the two apart. `createRequest("activate")` is the only call that starts over
  from a damaged record, exactly as if the file had been deleted: the time mark, the revoked-bundle list and
  outstanding receipts are lost (a lost receipt means the vendor frees that seat in the console). Check the
  licence key before concluding that the file is damaged.
- **Errors.** `OfflineError` carries `kind` and `code` (`OFFLINE_BUNDLE_INVALID`, `OFFLINE_NO_PENDING_REQUEST`,
  `OFFLINE_NONCE_MISMATCH`, `OFFLINE_BUNDLE_OUTDATED`, `OFFLINE_BUNDLE_REVOKED`, `OFFLINE_ALREADY_INSTALLED`,
  `OFFLINE_RECEIPT_LIMIT`, `CLOCK_ROLLBACK`, `STATE_TAMPERED`, `STATE_MISSING`, `OFFLINE_REQUEST_TOO_LARGE`,
  `OFFLINE_CONFIG_INVALID`). The last two are SDK-local: `OFFLINE_REQUEST_TOO_LARGE` is a built request over 1536
  bytes and `OFFLINE_CONFIG_INVALID` a field of the request being built that is not acceptable. Neither is the
  server's own `OFFLINE_REQUEST_INVALID`, which only a server answer carries and this SDK never reports for a local failure.
  A bundle that fails up to its signature check is always the same opaque `OFFLINE_BUNDLE_INVALID`.
  Failures of the licence and machine files (`FINGERPRINT_MISMATCH`, an expired file, ...) are the
  `CheckoutError`s you already handle. The licence key never appears in an error, `toString`, `inspect` or JSON.
- **What to do when.**

  | You see | Do this |
  | --- | --- |
  | The page or server answers `OFFLINE_REQUEST_EXPIRED` (the request is more than 30 days old) | `discardPending()`, then create a new request. |
  | The page or server answers `OFFLINE_REPLAY_EXPIRED`, or `importBundle` fails because the bundle has already expired | `discardPending()`, then `createRequest(...)` for a new request and take that one to the page. |
  | `importBundle` throws `FILE_NOT_YET_VALID` (a `CheckoutError`) | The device clock is more than 60 s behind real time and the bundle is newer than it. Correct the device clock and import the same bundle again; a replay at the page returns the same bundle. |
  | The page answers a receipt with `404` (the seat is already gone) or with another 4xx that cannot succeed later | `clearDeactivationReceipt(jti)`. An uncleared receipt still counts toward the 16-receipt cap (`OFFLINE_RECEIPT_LIMIT`). |
- **Online deactivation can be refused.** `deleteMachine` with a licence-key credential can answer
  `422 TRANSFER_LIMIT_EXCEEDED` once the policy's `max_transfers_per_year` is used up (`0` refuses every
  licence-key deactivation). It is thrown as an `ApiError` whose `code` is `"TRANSFER_LIMIT_EXCEEDED"`
  (this SDK has no dedicated class for it); it is never swallowed, so handle it where you deactivate. The
  rollback `activateMachine` performs after a verdict other than `VALID` is covered by the server's exemption for a machine that was never used and was created minutes ago, so it needs no handling.

**Residual risks (read before relying on it).** The state is sealed with a key the licence holder
can derive, so the seal stops other users and casual edits, not the holder. Restoring an older copy of the
state file (or the whole disk) rewinds the stored time mark and the revoked-bundle list; a keychain-backed
`StateBackend` closes that for most users, and the bundle's own expiry (the account's `offline_ttl`) bounds
the rest. A machine whose clock is set forward permanently ages its bundle out early, and
one set back by less than the tolerance gains that much. A cloned disk image is the same machine to the
state store; the server's seat limits are what count clones. None of this replaces server-side
enforcement for licences that can be online.

## Environments (EE)

Pass `environment` (an environment id or code) to `TamgaClient` and every request
carries `Tamga-Environment`. Environments are an EE server feature: a CE server
answers `402 EE_REQUIRED`. Without it, reads are unscoped and writes are global;
a license key inherits its own environment either way.

## Finding an update

```ts
const release = await client.checkForUpgrade({
  productId,
  platform: "darwin",
  filetype: "dmg",
  channel: "stable",
  version: "1.2.0",        // plain semver: a "v" prefix is 422 INVALID_VERSION
  constraint: ">=1.0.0",   // without it only patch releases are offered
});
if (release) {
  const artifacts = await client.listReleaseArtifacts(release.id);
  // Choose by platform, arch and status; never take "the first one".
  const artifact = artifacts.find(
    ({ attributes }) =>
      attributes.platform === "darwin" && attributes.arch === "arm64" && attributes.status === "UPLOADED",
  );
  if (artifact) await client.downloadArtifact(artifact.id, "./downloads/app.dmg");
}
```

With no `constraint` the server offers **patch releases only** (`~x.y.z` of the version you send).
`undefined` (`204`) means nothing newer is available to you.

A container image release is offered with `filetype: "oci"`; `platform` is `os[/arch[/variant]]`,
and `package` (the package key) narrows the offer to that package:

```ts
const image = await client.checkForUpgrade({
  productId,
  platform: "linux/amd64",
  filetype: "oci",
  package: "api",
  channel: "stable",
  version: "1.2.0",
  constraint: ">=1.0.0",
});
```

## Downloading artifacts

`downloadArtifact` streams the file and reports success only when both the size
and the published checksum (SHA-256, SHA-384 or SHA-512) match:

```ts
await client.downloadArtifact(artifactId, "./downloads/app.dmg"); // Node, Deno, Bun
await client.downloadArtifact(artifactId, writableStream);        // any runtime
```

With a file path the data goes to a temporary file that is renamed into place
after verification, so a failed download leaves nothing behind and keeps an
existing file. A `WritableStream` receives the bytes as they arrive and is
`abort()`ed rather than `close()`d on failure: do not use what it received unless
the call resolved. A mismatch, or an artifact without a usable checksum, throws
`ArtifactIntegrityError`. The check proves the bytes match what the API
published; it is not a publisher signature. A redirect from the storage service is an error. A
download URL is valid for at most 300 seconds for license-key and anonymous callers; vendor and
product tokens may ask for up to a week.

The browser build has no file system: pass a `WritableStream` (for example from
`showSaveFilePicker().createWritable()`), and the storage service must allow
cross-origin requests from your page.

## Licensing in containers

A container has no stable hardware identity, so let the application carry its
own. `InstallationIdentity` creates a random installation id once, keeps it in
storage you control, and derives the fingerprint from it.

```ts
import { InstallationIdentity, TamgaClient } from "@tamga/sdk";

// Keep this with the application's data (a volume or its database), not in the image.
const identity = InstallationIdentity.fromFile("/var/lib/myapp/tamga-installation");

await client.activateMachine(licenseId, await identity.fingerprint());
client.startHeartbeat(machineId, 200_000, {
  identity,
  onSequenceStatus: (status) => log.warn("tamga heartbeat sequence", status),
  onSequenceError: (error) => log.error(error),
});
```

`InstallationStorage` is the offline module's `StateBackend` (`load`, `store`,
`withLock`), so a database row works too; do not share one record with an
`OfflineActivator`. A browser has no durable trusted storage, so there you must
pass your own storage to `new InstallationIdentity(storage)`. A stored blob the
SDK cannot read is never replaced silently: a new identity is a new machine (a
new seat).

**Heartbeat sequence.** With an identity, each ping sends the value the server
issued last time and a random per-process boot nonce, and saves the next value
before returning. Every `sequenceStatus` other than `OK` reaches
`onSequenceStatus` (`ENROLLED` is normal on the first ping). If the identity
cannot be read, the scheduler sends a heartbeat without the sequence, so the
machine is not culled, and reports the error to `onSequenceError` (without one,
as a process warning). Without an
identity the heartbeat is unchanged.

**Clone detection.** A new boot nonce alone is not a clone signal. A clone is
detected by sequence conflicts: a value presented again, or an older one, by a
boot other than the one that advanced it (`DUPLICATE`, `REGRESSED`). The first
conflict marks the machine `SUSPECTED`, sustained conflicts `CONFIRMED`;
`SUSPECTED` clears by itself after the policy's grace period. A restored backup
can look like a copy. A licence-key delete of a `CONFIRMED` machine is refused
with `409 CLONE_STATUS_LOCKED`.

**Several processes and replicas.** Cluster or PM2 workers, worker threads and a
CLI beside a daemon may share one identity, but only through shared storage with
a working cross-process lock: the lock is held from reading the value until the
next one is saved. `fromFile` does this with a lock file (local file systems
only; a volume without hard links, such as FAT or exFAT, creates the first
record with a weaker guarantee against writers that ignore the lock); a storage of your own must implement `withLock` across processes, for
example with a database advisory lock. Replicas with separate storage are
separate machines. Copies of one record that do not share a lock conflict.

**Stateless workloads.** If no storage survives a restart, do not claim a stable
identity: use a random fingerprint per process, delete the machine on shutdown,
and use a policy that deactivates dead machines (`require_heartbeat` with
`DEACTIVATE_DEAD`) under a seat or process limit, with overage for rolling
deploys.

**Live tests.** `test/live.spec.ts` runs against a real server and only when
`TAMGA_TEST_URL`, `TAMGA_TEST_ACCOUNT` and `TAMGA_TEST_LICENSE_KEY` are all set
(the license's policy must allow license-key authentication); otherwise the group
is not run.

## Secure integration checklist

One Tamga account has **one** signing key set for **all** its products, so a
license file of product A verifies in product B unless you say otherwise. An
integration that is correct does all six of these (the full, type-checked
version is [`docs/examples/secure-integration.ts`](./docs/examples/secure-integration.ts)):

1. **Embed the public key set; never fetch it at runtime.** An application
   installed on a customer's machine or site must verify only against keys
   compiled into its build, and must never merge fetched keys into that set — a
   rogue host, a TLS-intercepting proxy or an edited config would inject its own
   key and sign any license. A set fetched from `GET /signing-keys`
   (`getSigningKeySet()`) is for backends the vendor controls; licence keys
   cannot call it anyway (`account.read`). Rotation: ship the new public key in a
   release *before* rotating, and keep retired keys in the set.
2. **Verify the pair with `verifyLicenseAndMachine`**, with `expectedProductId`,
   `requireEncrypted: true`, `requireExpiry: true` and a trusted clock.
3. **Pin the client to your product** with `productId` (or `scope.product` per
   call). A validate-key reply for another product — or one that names no
   product at all — then comes back `PRODUCT_SCOPE_MISMATCH`, even from a server
   that ignores scopes. Use `validateByKey` / `validateById`, **never
   `quickValidate`**: its reply is flat with no license, so it is not
   product-bound and the assertion cannot run on it.
4. **Require signed validation responses**: `responseSigning: { keySet, require: true }`.
5. **Gate entitlements only on the signed `entitlements` list** (or signed
   `metadata`) — never on `included`, which is unsigned. A file without the list
   fails closed with `ENTITLEMENTS_UNAVAILABLE`.
6. **Use offline proofs (`v3.`)** with a verifier nonce in `dataset` and a `maxAge`.

```ts
import {
  SigningKeySet,
  TamgaClient,
  verifyLicenseAndMachine,
  verifyOfflineProofV3,
} from "@tamga/sdk";

// 1. Keys compiled into this build: the current one first, retired ones after.
//    Shipping the NEW key in a release *before* the account rotates is the
//    rotation procedure. Never merge keys fetched from `GET /signing-keys`
//    into this set — that endpoint is for vendor backends.
const KEY_SET = SigningKeySet.fromPublicKeys([
  process.env.TAMGA_PUBLIC_KEY ?? "<current ML-DSA-87 public key, base64 SPKI>",
]);

const PRODUCT_ID = process.env.TAMGA_PRODUCT_ID ?? "your-product-id";
const licenseKey = process.env.TAMGA_LICENSE_KEY ?? "YOUR-LICENSE-KEY";
const fingerprint = process.env.TAMGA_MACHINE_FINGERPRINT ?? "fp-abc123";

// 3 + 4. Product-pinned, and every validation verdict must be signed.
const client = new TamgaClient({
  accountId: process.env.TAMGA_ACCOUNT_ID ?? "your-account-id",
  baseUrl: process.env.TAMGA_BASE_URL ?? "https://api.tamga.sh",
  auth: { kind: "license", key: licenseKey },
  productId: PRODUCT_ID,
  responseSigning: { keySet: KEY_SET, require: true },
});

const verdict = await client.validateByKey(licenseKey);
if (!verdict.meta.valid) {
  throw new Error(`license refused: ${verdict.meta.code}`);
}

// A trusted clock: here a server-anchored time you obtained earlier. The
// system clock is the user's to wind back.
const trustedNowSeconds = Math.floor(Date.now() / 1000);

// 2. Both files, as a pair.
declare const licPem: string; // checked out with encrypt: true and a ttl
declare const machPem: string;

const { license, machine } = await verifyLicenseAndMachine(licPem, machPem, licenseKey, fingerprint, KEY_SET, {
  expectedProductId: PRODUCT_ID,
  requireEncrypted: true,
  requireExpiry: true,
  now: trustedNowSeconds,
});
console.log(`Offline OK: license ${license.license.id}, machine ${machine.machine.id}`);

// 5. Gate features on the SIGNED entitlements list, never on `included`
//    (unsigned). A file without the list fails closed with
//    ENTITLEMENTS_UNAVAILABLE.
await verifyLicenseAndMachine(licPem, machPem, licenseKey, fingerprint, KEY_SET, {
  expectedProductId: PRODUCT_ID,
  requireEncrypted: true,
  requireExpiry: true,
  requiredEntitlements: ["export"],
  now: trustedNowSeconds,
});

// 6. A proof minted by your backend over a dataset that carries a fresh
//    verifier nonce, checked with a maxAge.
declare const machineId: string;
declare const offlineProof: string;
declare const nonce: string; // the one you sent the backend, then forgot
const proof = verifyOfflineProofV3(offlineProof, KEY_SET, {
  accountId: process.env.TAMGA_ACCOUNT_ID ?? "your-account-id",
  machineId,
  fingerprint,
  licenseId: license.license.id,
  productId: PRODUCT_ID,
  dataset: { nonce },
  maxAge: 15 * 60,
  now: trustedNowSeconds,
});
console.log(`Proof OK, issued at ${proof.payload.iat}`);
```

Defaults worth knowing: `enforceLicenseState` is on (a suspended or expired
license is refused, with the verified file on `error.result` for a grace
period); a plain `.mach` is compared with your fingerprint; `activateMachine`
deletes the machine it just created on any verdict but `VALID` (and but
`HEARTBEAT_NOT_STARTED`, which a fresh machine reports on every activation under
a heartbeat policy, so the machine is kept) and throws `ActivationRollbackError`
(`ACTIVATION_ROLLBACK_FAILED`) if that delete fails; checkout files are encrypted by
default under license-key auth. `quickValidate` is not product-bound — use `validateById` when the product
matters. Every verified `.mach` must carry the signed `license_id` and `policy_id` (the server signs them since 2026-09-06): a machine file issued earlier is refused at every verify entry point, so check it out again.

## Testing your integration

Every Tamga signature is ML-DSA-87 under a per-format context string, so a test
cannot sign its own licence file with a few lines of a generic crypto library any
more. `@tamga/sdk/testing` is a **test-only** subpath that generates a throwaway
ML-DSA-87 key and builds licence files, machine files, offline proofs and signed
validation responses in the exact format the server writes, so your tests can
feed them to the SDK's public verifiers:

```ts
import { verifyLicenseAndMachine, verifyOfflineProofV3 } from "@tamga/sdk";
import {
  TestSigningKey,
  buildLicenseFile,
  buildMachineFile,
  buildOfflineProofV3,
  testKeySet,
} from "@tamga/sdk/testing";

const key = TestSigningKey.generate(); // or TestSigningKey.fromSeed(32 bytes) for a stable fixture
const keySet = testKeySet(key); // add { retired: [oldKey] } to test a rotation

const licenseKey = "TEST-0000-0000-0000-0000";
const fingerprint = "test-fingerprint";
const lic = await buildLicenseFile({ signingKey: key, encrypt: true, licenseKey, entitlements: ["PRO"] });
const mach = await buildMachineFile({ signingKey: key, encrypt: true, licenseKey, fingerprint });

const { license, machine } = await verifyLicenseAndMachine(lic, mach, licenseKey, fingerprint, keySet, {
  requireEncrypted: true,
  requiredEntitlements: ["PRO"],
});

const proof = buildOfflineProofV3({ signingKey: key, machine: { fingerprint }, dataset: { nonce: "n-1" } });
verifyOfflineProofV3(proof, keySet, {
  accountId: "01926b3e-0000-7000-8000-0000000000a1", // TEST_DEFAULTS.accountId
  machineId: "01926b3e-0000-7000-8000-000000000002", // TEST_DEFAULTS.machineId
  fingerprint,
  maxAge: 60,
  dataset: { nonce: "n-1" },
});
```

What it gives you:

- `TestSigningKey`: `generate()`, `fromSeed(seed)`, `publicKeySpki` (the 2614-byte
  SPKI DER the verifiers take), `publicKeyBase64` (what `SigningKeySet.fromPublicKeys`
  takes), `kid`, and `sign(message, context)` with one of `SIGNING_CONTEXTS`.
  `signWithRawContext` exists to prove that a signature under the wrong context is
  refused. There is no way to import any other private key.
- `buildLicenseFile` / `buildMachineFile`: plain or `encrypt: true`, with a minimal
  valid payload whose every field is overridable (`licensePayload` and
  `machinePayload` expose it), or your own `payload` signed as is for payloads the
  server would never mint. `claims` and `ttlSeconds` set `iat`, `exp`, `jti` and `kid`.
- `buildOfflineProofV3`: a `v3.` proof, with `dataset` for the verifier's nonce.
- `buildSignedValidationResponse`: the `{"meta":{"signed":{…}}}` envelope for a
  request nonce, method, path and request body. Mock `fetch` with it and give the
  client `responseSigning: { keySet, require: true, generateNonce: () => nonce }`.
- `testKeySet(current, { retired })`: a `SigningKeySet` with live and retired keys.

> **Test-only.** Import `@tamga/sdk/testing` from test code only; the main entry
> never imports it, so it is not in a production bundle unless you put it there.
> Never embed a test public key in a build you ship (anyone with the signer can
> then mint files your application accepts), and never use a test key with real
> licences, machines or customer data. Keys live in private fields: logging or
> serialising one shows only its `kid`. Signatures are randomised, so compare what
> a verifier returns, never the signed bytes.

## Fingerprint canonicalisation

A machine's `fingerprint` is what a seat is counted against, and the server
stores it as `fingerprint TEXT NOT NULL` — no length limit, no `CHECK`, no
normalisation, unique per `(license_id, fingerprint)`. Every Tamga SDK sent
whatever string the caller supplied, byte for byte. So `"ABC-123"`, `"abc-123"`
and `" ABC-123 "` were three machines holding three seats, and the third is the
common case: a value read from a file, a command's stdout or an environment
variable, carrying a trailing newline nobody sees.

`computeFingerprint` is a pure function that turns caller-chosen labelled
components into one stable string.

```ts
import { computeFingerprint } from "@tamga/sdk";

const fingerprint = computeFingerprint([
  { label: "machine-id", value: machineId },
  { label: "disk", value: diskSerial },
]);

await client.activateMachine(licenseId, fingerprint);
```

**`computeFingerprint` reads no hardware identifiers, and that is deliberate.**
What identifies a machine is a product decision, not a library's: a cloned VM
template shares its identifiers, a container has none, a replaced motherboard
changes them, and in a browser there is nothing sane to read at all. No default
is right for both a desktop application and a Kubernetes sidecar, and a wrong
default here spends your customers' seats. You choose the components; this makes
the choice stable. To read the hardware instead, opt in with
[`detectFingerprint`](#machine-fingerprints).

Three properties, each pinned by a pair of shared cross-SDK vectors:

- **Order does not matter.** The components are sorted, so the order you pass
  them in is your convenience, not part of the machine's identity.
- **Surrounding ASCII whitespace does not matter.** It is trimmed from values
  before hashing — the trailing-newline footgun above.
- **Case does matter.** Case folding is absent on purpose: lowercasing a base64
  or hex identifier corrupts it.

**Values are not Unicode-normalised.** JavaScript has
`String.prototype.normalize`, so this is the one SDK where adding NFC would look
free — which is exactly why it is not there. NFC needs a new dependency in the
Rust and Go SDKs and either ICU or hand-rolled Unicode tables in the C11 one. A
rule the eight ports cannot implement identically would produce two fingerprints
for one machine depending on which SDK an application was written with, and
quietly consume two seats. If your values can arrive in more than one normal
form, normalise them yourself before calling.

Invalid input **throws** `FingerprintError` rather than being repaired: an empty
component list, an empty or non-ASCII label, a label containing `=`, a duplicate
label, or a value that still holds an ASCII control character after trimming.
Repairing any of these would map two genuinely different inputs onto one
fingerprint — that is, onto one seat — which is the bug this exists to close.
Match on `error.kind`.

Pick your components once and keep them stable for the life of an installation:
changing the set changes the fingerprint, and a changed fingerprint is a new
machine holding a new seat.

## Machine fingerprints

A machine's fingerprint is what a seat is counted against. There are two ways to
get one, and they answer different questions.

```ts
import { TamgaClient } from "@tamga/sdk";

const client = new TamgaClient({ accountId: "123e4567-e89b-42d3-a456-426614174000", baseUrl: "https://api.tamga.sh" });

const fingerprint = await client.detectFingerprint();   // reads the hardware
console.log(fingerprint.source, fingerprint.strength);  // e.g. "boot-disk-serial hardware"

await client.activateMachine(licenseId, fingerprint);
```

`detectFingerprint` is also a function: `detectFingerprint(accountId, { sources, allowOsInstallIds })`,
with a synchronous twin `detectFingerprintSync`. The result is a `HardwareFingerprint`: `value` is
the 64-hex string the server stores, `source` says which identifier it came from and `strength`
says how hard that identifier is to copy.

### Hardware or custom?

- **Detect** for desktop and server software that runs on one physical or virtual machine for
  years. It reads an identifier the machine itself carries, so cloning the disk does not clone the
  seat.
- **Compute** (`computeFingerprint`, above) for everything that has no stable machine under it:
  containers, Kubernetes pods, auto-scaled instances, CI runners and per-user licensing. Use a
  deployment id, a user id or a tenant id as the component. A container that reads the host's
  hardware would put every pod on a host onto one seat, and one that reads nothing has nothing to
  read, which is why detection is never the default there.

`activateMachine` takes either, and always writes `metadata.fingerprint` on the machine (also for a
plain string, which is a **behaviour change** of the existing call): `{ scheme: "custom" }`
for a string, `{ scheme: "tamga-hw-v1", source, strength }` for a detected one. The server derives
its machine columns from that and can flag a fingerprint below a policy minimum. **`metadata.fingerprint`
is reserved**: if your own `metadata` already holds the key, `activateMachine` throws a
`FingerprintUsageError` (`kind: "reserved-metadata-key"`) before sending anything, instead of
overwriting or dropping it. Every other metadata key passes through unchanged. `metadata` must be a plain object (or omitted):
a string, number, array or `Map` throws `FingerprintUsageError` (`kind: "invalid-metadata"`) instead of
being reshaped.

### Sources

One source per fingerprint, never a hash of several, so replacing a part you do not depend on does
not cost a seat. The first usable source in the platform's order wins.

The privilege column comes from the plan's research (an Ubuntu VMware guest and a Windows and macOS
reading of the APIs, 2026-12-02), not from a survey of your fleet: check it on the machines you ship to.

| Source label | Strength | Where | Needs privileges? |
|---|---|---|---|
| `smbios-system-uuid` | `hardware` | Windows (default), Linux (pinned only) | Windows: no. Linux: **root** |
| `smbios-serial` | `hardware` | Windows, macOS, Linux (pinned only) | Windows, macOS: no. Linux: **root** |
| `platform-uuid` | `hardware` | macOS | no |
| `boot-disk-serial` | `hardware` | Linux, Windows | no |
| `permanent-mac` | `hardware-weak` | Linux, Windows | no |
| `os-machine-id` | `os-install` | Linux (`/etc/machine-id`), Windows (`MachineGuid`) | no |

Default order: Windows `smbios-system-uuid`, `smbios-serial`, `boot-disk-serial`, `permanent-mac`;
macOS `platform-uuid`, `smbios-serial`; Linux `boot-disk-serial`, `permanent-mac`. `os-machine-id`
is appended last only with `allowOsInstallIds: true`.

If every source is unusable, `detectFingerprint` throws `NoUsableSourceError`, whose `attempts` lists
each source tried, in order, with one reason: `not-on-this-platform`, `permission-denied`, `missing`,
`placeholder` or `io-error` (with the OS error code). Where there is nothing to try at all (a browser,
Deno, Bun, an unsupported operating system) `attempts` is empty and `error.reason` is
`"not-on-this-platform"`. It never falls back silently.

A pin is validated before anything is read: an empty list, a repeated or unknown label, or
`os-machine-id` without `allowOsInstallIds` throws `FingerprintUsageError`. A valid label that does not
exist on the platform (`platform-uuid` on Linux) is not an error; it is tried and reported as
`not-on-this-platform`.

On Windows, `permanent-mac` is `hardware-weak` by design: virtual Ethernet adapters (Hyper-V, VMware,
TAP) report themselves as Ethernet and **may be selected**. An unprivileged process in a VMware
guest whose disks carry no serial has only a MAC address, so expect `permanent-mac` (`hardware-weak`)
or an error there; setting `disk.EnableUUID=TRUE` on the VM gives its disks serials.

### Linux services running as root

The SMBIOS UUID is readable only by root, and a default that depended on privilege would give a root
run and a user run different fingerprints. So Linux never uses it unless you ask:

```ts
const fingerprint = await detectFingerprint(accountId, { sources: ["smbios-system-uuid"] });
```

Beware that a container running as root reads its **host's** SMBIOS UUID.

### Pin the source you activated with

1. On first activation, store `fingerprint.source` in your application's config.
2. From then on, detect with `{ sources: [savedSource] }`.

That stops a later source switch (a disk that gains a serial, say) from silently becoming a new
machine. It does not weaken clone resistance, because the value is read from the hardware every time.

### OS-install ids are refused by default

`/etc/machine-id` and `MachineGuid` are written when the operating system is installed, and a plain
disk image copies them. A clone would present the same fingerprint as the original and share its
seat. They are therefore refused unless you pass `allowOsInstallIds: true`, and the result then says
`strength: "os-install"`. Pinning `os-machine-id` without the opt-in throws.

### Adopting detection on an installed base

Nothing here changes a fingerprint that is already registered. The one way to break an existing
activation is to start sending a **different value** for a machine that is already activated: the
server then sees a new machine, takes a second seat, and `MACHINE_LIMIT_EXCEEDED` follows on a full
license.

1. **Existing installs keep their stored fingerprint.** Do not replace it with `detectFingerprint`
   output on upgrade. Persist the fingerprint you activated with and reuse it.
2. **Use `detectFingerprint` for new activations only.**
3. **If you must migrate an installed base** (to close the cloning hole for machines already in the
   field), activate the new fingerprint first and delete the old machine after it succeeds, so the
   license never drops to zero seats. This briefly needs one free seat: raise the overage allowance or
   release a seat beforehand.
4. **The SDK never rewrites or silently upgrades a fingerprint, and `detectFingerprint` never reads a
   stored one.** The fingerprint is always your explicit input.

Existing machines read as having no reported strength on the server, so a policy minimum set later
flags them and never blocks them.

### Reading how the server rated a fingerprint

The server records the descriptor above on the machine and rates it **itself**, from the source
label alone, so a patched client cannot talk its way up. Read it back:

```ts
import { TamgaClient, fingerprintStrengthOf } from "@tamga/sdk";

const machine = await client.getMachine(machineId);
const a = machine.attributes;
// "tamga-hw-v1" / "custom" / null, then the source label, then the server's rating.
console.log(a.fingerprint_scheme ?? null, a.fingerprint_source ?? null, fingerprintStrengthOf(a));
if (a.fingerprint_below_minimum) {
  // The policy asked for a stronger fingerprint than this machine has. Warn-only:
  // the machine is still activated and validates.
}

// The weak machines of one license, whatever their policy says.
const weak = await client.listMachines({
  licenseId,
  fingerprintStrength: ["HARDWARE_WEAK", "OS_INSTALL", "CUSTOM", "UNREPORTED"],
});
```

`FingerprintStrength` is `"HARDWARE"`, `"HARDWARE_WEAK"`, `"OS_INSTALL"`, `"CUSTOM"` or `"UNREPORTED"`,
plus any string a newer server adds, so such a level never makes a machine unreadable. It is the
server's rating, not the lower-case `strength` that `detectFingerprint` returns and that this SDK
sends as a claim. A policy's weakest accepted level is `fingerprint_min_strength` (`null` or absent =
no minimum). A list of strengths goes out as one comma-separated `filter[fingerprint_strength]`; an
empty list sends nothing. Machines created before the server tracked this, every response from an
older server, and a `.mach` file issued before it carry none of these attributes:
`fingerprintStrengthOf` reads that as `"UNREPORTED"`, and the other three as `null`/`false`. A signed
`.mach` file carries the same four attributes when the server that issued it knew them.

### Offline caveat

A cached `.mach` file lets a cloned machine keep running offline until the file's `exp`, and the
server never learns of it. Give cached machine files a bounded `ttl` (7 to 30 days is typical) when you
check them out. This protects against casual imaging and cloning and against integration mistakes; a
patched binary can send any string, and only a non-exportable, attestable key (TPM or Secure Enclave)
closes that.

### Windows and macOS need `koffi`

Linux needs nothing. Windows and macOS read the OS through [`koffi`](https://koffi.dev), an **optional
peer dependency** (`^3.4.0`) that ships its own prebuilt binaries, so there is no native build step:

```bash
npm i koffi
```

Without it those platforms have no hardware source at all: `detectFingerprint` throws a
`NoUsableSourceError` with an **empty** `attempts` list, `error.reason === "not-on-this-platform"` and
`error.hint` saying `npm i koffi` (a source you pin is still reported, with the same hint). Nothing here
spawns a process (`wmic`, `ioreg`, `reg` and the like are never run), and nothing is cached on disk.

Hardware detection is **Node.js only**. In a browser it reports `not-on-this-platform`, and the
browser build of this package (the `browser` condition of its `exports`) contains neither `node:fs`
nor `koffi`. Deno and Bun are not supported by this feature in this release.

### It reads synchronously

Detection reads a handful of small files, or makes a few OS calls, and takes a few milliseconds. The
file reads are synchronous even in the `async` variant (which is `async` only in how `koffi` is
loaded), so in a latency-sensitive service run it once at startup, or in a worker thread, and keep
the result.

### Privacy

Only a namespaced SHA-256 leaves the machine. The identifiers themselves (serials, UUIDs, MAC
addresses) never leave the detecting function: they are not logged, not put in an error message, a `cause` chain or
`toString()`, and not written to disk. Byte buffers that held them are zeroed once used; JavaScript
strings are immutable and cannot be wiped, so a text value (and the hash input built from it) stays in
memory until the garbage collector reclaims it. That narrows the exposure, it does not remove it. The hash covers the scheme, **your account UUID**, the source
label and the value, so one machine has the same fingerprint across all of one vendor's products and a
different one for every other vendor. The account id must be the account's UUID in lowercase hyphenated
form; a slug is refused with `InvalidNamespaceError`, because one application using the slug and
another the UUID would split one machine into two seats. If your client was configured with a slug,
pass the UUID: `client.detectFingerprint({ accountId })`.

### What the tests prove, and their limits

The shared cross-SDK vectors prove the parsers and the Linux reader byte for byte. The Windows and macOS
readers are proven by the `hardware` CI job, which runs them against the real OS from a packed install,
with and without `koffi`. On Windows the job also re-implements the boot-disk queries independently and
requires the SDK's answer to agree with them: an `ok` fingerprint must be the hash of the serial the
descriptor holds, a `placeholder` must be on the placeholder list, and `missing` must mean the disk
reports no serial (`SerialNumberOffset` 0). What that cannot show: an implementation that wrongly
answered `missing` on a host whose disk really reports no serial would look correct on that host, and a
runner that answers differently from another runner of the same image shows only in the logged,
non-raw facts, which are printed for exactly that reason.

A runnable example that prints `<fingerprint> <source>` is in
[`docs/examples/fingerprint.mjs`](./docs/examples/fingerprint.mjs).

## Security notes

This SDK reimplements Tamga's offline file cryptography from scratch, on
`node:crypto` (ML-DSA-87 on Node), `@noble/post-quantum` (ML-DSA-87 elsewhere),
`@noble/hashes` and native `crypto.subtle`. Every claim below names the code that
implements it.

- **License-file and machine-file AES keys are both HKDF-SHA256 (RFC 5869).**
  License files bind `salt = "tamga:license-file-key-v1"`, `ikm = <license key>`,
  `info = "license-file"` (`src/crypto/hkdf.ts::deriveLicenseFileKey`). Machine
  files bind `salt = "tamga:machine-file-key-v1"`, `ikm = <license key>`,
  `info = <fingerprint>` (`src/checkout/machineFile.ts::verifyAndDecryptMachineFile`,
  via `src/crypto/hkdf.ts::deriveHkdfKey`), so an **encrypted** machine file
  cannot be decrypted anywhere but on the machine it was issued for. A *plain*
  machine file has no such binding, which is why its signed `fingerprint` is
  compared with yours and why `requireEncrypted: true` is the recommendation. The pre-v2 transform that
  zero-padded the raw license key to 32 bytes was **deleted, not deprecated** —
  no code path can produce that key any more.
- **Both formats' expiry is inside the signature and is enforced for you.**
  `meta.exp` is checked with a 60-second clock-skew tolerance and an expired file
  throws `CheckoutError` of kind `"expired"`
  (`src/checkout/licenseFile.ts::verifyLicenseFileWithClaims`,
  `src/checkout/machineFile.ts::verifyMachineFileWithClaims` — one shared
  `CLOCK_SKEW_TOLERANCE_SECONDS`, so the two cannot drift apart). `exp` is
  absent only when the license has no expiry and checkout was made without a
  `ttl` (otherwise it is `min(now + ttl, license.expiry)`): that is a file that
  genuinely never expires, not an error — set `requireExpiry` to refuse it. The tolerance is
  deliberately small: the client's clock belongs to the attacker, so a generous
  allowance would be a free extension on every expired file. The `ttl` / `expiry`
  fields on the checkout *envelope* remain unsigned metadata and must not be
  trusted.
- **The signature covers `enc`'s base64 *string* bytes, not its decoded bytes.**
  A non-obvious wire-format detail, and the highest-risk interop bug in any
  from-scratch reimplementation — verifying against decoded bytes accepts some
  forgeries and rejects some valid files
  (`src/checkout/licenseFile.ts::verifyLicenseFileWithClaims`, regression test
  `test/license-file-signing-gotcha.spec.ts`).
- **ML-DSA-87 verification is strict.** Pure ML-DSA-87 (FIPS 204, hedged
  signing on the server, so verify-only here). The public key must be the exact
  2614-byte SubjectPublicKeyInfo: the 22-byte `id-ml-dsa-87` header is compared
  whole, so another parameter set, a raw key or extra bytes are refused; the
  signature must be exactly 4627 bytes; the message is the raw signed bytes, not
  a digest (`src/crypto/mlDsa.ts::verifyMlDsa87`). The verifier never throws, it
  answers `false`.
- **Every format has its own FIPS 204 context, chosen by the caller.**
  `tamga/license-file/v1`, `tamga/machine-file/v1`, `tamga/offline-proof/v3` and
  `tamga/validation-response/v1` (`src/crypto/mlDsa.ts::SIGNING_CONTEXTS`). The
  context is fed to ML-DSA as FIPS 204 encodes it — by `node:crypto`'s `context`
  option or `@noble/post-quantum`'s — never emulated by prepending it to the
  message, and an empty or unknown context is refused. The verifier picks the
  context from the entry point that was called, never from the file: the PEM
  `BEGIN` label is outside the signed bytes, so it is only required to match
  that kind. A signature made for one format therefore never verifies as
  another, which the `wrong_context` vectors pin.
- **There is no algorithm negotiation.** `alg` must be exactly one of the two
  ML-DSA-87 strings (`src/checkout/licenseFile.ts::ALG_PLAIN`/`ALG_ENCRYPTED`) and
  is compared before any key or signature work, on every entry point; an older
  `alg`, an unknown one, a `v2.`/`v1x0.` proof or a non-ML-DSA-87 key is an error,
  never a fallback. Because `alg` is outside the signed bytes (the context does
  not cover it either), the gate does not lean on signature validity.
- **Signed validation responses are verified from the body, strictly.** The
  `meta.signed` envelope must be exactly `{"meta":{"signed":{"body",
  "content_digest","signature_input","signature"}}}`: an unknown, missing or
  duplicated member, or anything beside it, is refused rather than ignored. The
  key is the one `keyid` names, with no fallback to other held keys, and a
  failure is an error, never the unsigned body (`src/internal/responseSignature.ts`).
- **Verification is tested against certificates the server produced**, not ones
  this SDK built: the conformance vectors in `test/fixtures/ml-dsa/` (generated
  for the Tamga API with Python `cryptography`, an implementation independent of
  both the server and this SDK; see `PROVENANCE.md`) cover the licence file
  (plain and encrypted), the machine file, the key id, the `v3.` offline proof,
  signed validation responses and every wrong-context case. They are driven by
  `test/ml-dsa-vectors.spec.ts`, `test/offline-proof-v3.spec.ts` and
  `test/response-signature.spec.ts` — through both `node:crypto` and the
  `@noble/post-quantum` fallback — and `scripts/smoke.mjs` re-runs them against
  the built output on Node, Deno and Bun. ML-DSA signing is randomised, so these
  are verify-only vectors: a test never asserts that a re-generated signature
  equals a committed one. A self-generated fixture can only ever encode this
  SDK's belief about the wire format, and when that belief was wrong it hid the
  defects for two years.
- **A `v3.` proof is verified over its payload segment exactly as sent**, never
  over a re-serialisation. The expected `dataset` is then compared with the
  signed one through a canonical form, sorted by UTF-8 byte order and rebuilt on
  a null-prototype accumulator so a `"__proto__"`-keyed dataset cannot silently
  drop a field (`src/proof.ts`, `src/internal/canonicalJson.ts::canonicalJsonStringify`,
  exercised by `test/canonical-json-utf8-sort.spec.ts` and
  `test/offline-proof-v3.spec.ts`).
- **HTTP 429 is retried with backoff.** `Retry-After` is parsed as delta-seconds
  and capped at 60s (`src/transport.ts::parseRetryAfter`,
  `src/transport.ts::retryDelayMs`); without it, exponential backoff with jitter
  so a fleet does not reconverge into the spike it was backing off from. Retries
  are scoped to `GET` plus seven effectively-idempotent `POST` actions —
  `validate`, `validate-key`, `check-in`, `check-out`, `ping`,
  `ping-heartbeat`, `reset-heartbeat` (`src/transport.ts::isRetryable`).
  **Creates are deliberately excluded**: retrying `POST /machines` can burn a
  second seat, and only you know whether that is acceptable. The budget is
  three retries (`src/transport.ts::doFetch`).
- **Requests have a deadline.** Each attempt is capped at
  `DEFAULT_TIMEOUT_MS` (45s), overridable per client via
  `TamgaClientConfig.timeoutMs`, or disabled with `0`. It sits deliberately
  past the API's own 30s gateway timeout so the server wins that race and you
  get its `504` — the response that carries the `X-Request-Id` support needs
  — instead of an opaque local abort. The deadline covers the **whole**
  attempt including the response-body read: `fetch` resolves as soon as
  headers arrive, so a deadline released at that point would leave a peer
  that stalls the body (a wedged proxy, a connection held open) able to hang
  the call indefinitely (`src/transport.ts::doFetch`).

Reporting a vulnerability: see [`SECURITY.md`](./SECURITY.md).

## Known gaps

Things this SDK deliberately does not do, or cannot do yet.

- **The 429 retry budget is not configurable.** It is fixed at three attempts and
  is not plumbed through `TamgaClientConfig`.
- **`checkForUpgrade` answering `undefined` does not mean "you are up to
  date".** `GET /releases/actions/upgrade` returns `204 No Content` in two
  different situations and will not distinguish them: no release newer than
  the version you sent exists, *and* a newer release exists that this license
  is not entitled to (an expired license under a policy that stops delivering
  new builds at expiry). The collapse is deliberate — a distinct refusal would
  leak "there is a newer version and you cannot have it", which is exactly what
  the expiry gate withholds. Word it to users as *no update is available to
  you*, never as *you are on the latest version*: the second is a claim this
  endpoint cannot support, and it is wrong precisely for the customers whose
  licence lapsed. A **suspended** licence is the one case that is not
  collapsed — it answers `403`, which surfaces as `ForbiddenError`.

  Two more traps on this route. Leaving `constraint` unset does not mean "no
  constraint": the server substitutes a pessimistic `~{major}.{minor}.{patch}`
  built from the version you sent, so an updater on `1.2.0` will never be
  offered `1.3.0` and will look indistinguishable from a current client. Pass
  `"^1.2.0"` for minor upgrades. And `channel` is optional server-side but
  **required by this SDK**, because omitting it drops the channel predicate
  entirely and lets alpha and dev builds answer a production updater.

  The artifact bytes behind a release **are** now modelled —
  `listReleaseArtifacts`, `getArtifact` and `getArtifactDownloadUrl`. They were
  excluded while `artifact.download` sat in no role's permission set: the
  license-key role has always held `artifact.read`, so listing and showing an
  artifact were reachable all along, but metadata you cannot act on is not worth
  a surface. The server now grants that role `artifact.download` too, so an
  embedded updater can resolve its own build and the read routes finally have a
  point. Create, update, delete and upload are still out — those verbs are not
  in that role's set, so nothing this SDK could send would be authorized.

  `getArtifactDownloadUrl` hands back a short-lived presigned URL rather than
  the bytes, and that is deliberate. Fetch it yourself with a plain
  `fetch(url)` and **no credentials** — it points at an object store, not at the
  Tamga API. The route's default answer is a `303` at that URL, and `fetch`
  follows redirects; the Fetch standard only strips `Authorization` across an
  *origin* boundary, so a deployment serving object storage from the API's own
  origin would otherwise receive your licence key. This SDK sends
  `?redirect=false` and pins the request to `redirect: "manual"` so neither can
  happen.

  A `403` from the download action is not necessarily a permission problem: the
  handler enforces the owning release's read gate too — distribution strategy,
  suspension, expiry, entitlement — so a `CLOSED` release refuses its binary
  even to a caller that does hold `artifact.download`.
- **A license key is not confined to its own license on the read routes.** The
  server's `require_license_scope` guard — which stops a license-key credential
  naming a different license — is called by `validate`, `validate-key` and
  `check-out`, but **not** by `GET /licenses/{id}` or
  `GET /licenses/{id}/policy`. The license-key role holds `license.read` by
  default, so a key can read any license in the account through `getLicense`,
  and `attributes.key` comes back in plaintext. Reported upstream; there is no
  client-side fix. Do not treat possession of a license key as evidence that
  its holder can only see that license.
- **`getPolicy` is unreachable with a license key.** `GET /policies/{id}`
  requires the `policy.read` permission, which the license-key role's default
  set does not include, so it answers `403` regardless of the policy's
  `authentication_strategy`. `getLicensePolicy` reaches the same resource
  through `GET /licenses/{id}/policy`, which needs only `license.read` — use
  that from an embedded client.
- **Nothing server-side reaps a stale process row.** The reaper exists
  (`find_and_claim_dead_processes` / `process_process_heartbeat`) but the job
  scheduler never dispatches it — its `dispatch` handles `cull_dead_machines`
  and has no process arm. A process that stops pinging is therefore not
  eventually cleaned up: the row persists indefinitely and keeps holding a seat
  against `policy.max_processes`, which only an explicit `deleteProcess`
  decrements. An application that registers a process per launch and never
  deletes one eventually gets `422 TOO_MANY_PROCESSES` on every start, with no
  client-side recovery beyond enumerating `listMachineProcesses` and deleting.
  Call `deleteProcess` on shutdown.
- **`policy.max_memory` and `policy.max_disk` are omitted from the `GET`
  response** even though both are enforced during validation, so `getPolicy` /
  `getLicensePolicy` cannot introspect those two limits — you only observe
  `TOO_MUCH_MEMORY` / `TOO_MUCH_DISK` on a failed validation, or
  `MEMORY_LIMIT_EXCEEDED` / `DISK_LIMIT_EXCEEDED` on a refused machine create.
  `PolicyAttributes` therefore does not declare them; it dropped the two
  never-populated properties in 0.4.0.
- **`policy.check_in_interval` is `daily` / `weekly` / `monthly` / `yearly`,
  and the server does not act on any of them.** The column's own `CHECK`
  constraint admits nothing else, so those four are what a policy read
  carries — `CheckInInterval` was corrected to them in 0.4.0, from the noun
  spellings (`day` / `week` / …) it previously and wrongly declared. Separately
  and not fixable here, the server's overdue calculation matches on those same
  noun spellings, so every configured cadence falls through its 30-day default
  branch and `check_in_interval_count` is discarded with it. Read
  `require_check_in` to decide whether to call `checkIn` at all; treat the
  cadence as configuration rather than as a deadline.
- **`GET /licenses/{id}/entitlements` cannot be paginated.** The listing is a
  union of the license's direct entitlements and the ones inherited from its
  policy, so no single keyset cursor describes it and the server ignores
  `page[after]`. `listEntitlements` sends the server maximum (`limit=100`)
  when you give no explicit limit, and does not send the cursor;
  `ListOptions.after` is accepted on the shared type but has no effect on
  this route. A license with more than 100 effective entitlements cannot be
  fully enumerated, so a `false` from `hasEntitlement` is only authoritative
  below that ceiling. `listComponents` is unaffected — its cursor works.
- **`quickValidate` does not always record the validation.** The server skips
  the `last_validated_at` write whenever the request carries an `Origin`
  header, and the response is byte-identical either way, so there is nothing
  to branch on. In a browser this is unavoidable: the browser adds `Origin`
  to a cross-origin `fetch` itself and script cannot suppress it, so
  quick-validate from a browser **never** records a validation. That leaves a
  license with no machines reading as `INACTIVE` and keeps the
  check-in-overdue worker firing. Use `validateById` when the write matters —
  the `POST` route has no `Origin` branch.
- **`scope.version` and `scope.checksum` are dead.** The server answers
  `422 SCOPE_NOT_SUPPORTED` to a scope carrying either and never runs the
  validation, so `validateById` strips both before sending rather than letting
  them fail the whole call. They are deprecated and will be removed in the
  next minor release. The other six scope fields — including `entitlements`
  (matched on entitlement **codes**, case-insensitively, across direct and
  inherited rows) and `fingerprint` (matched against any machine on the
  license) — are genuinely enforced.
- **Machine `memory` and `disk` are megabytes, not bytes.** They feed the
  license's memory/disk tallies and the activation limit check, so reporting
  16 GB as `17179869184` instead of `16384` inflates the account tally by
  roughly a million and gets the next activation on that license refused with
  `MEMORY_LIMIT_EXCEEDED`.
- **`heartbeat_status: "DEAD"` never comes back from a ping, and does not
  mean the machine was culled where it does.** The rule is about what the
  request did to `last_heartbeat_at`, not about whether it wrote anything: a
  write that *sets* the column cannot report `DEAD`, because the status is then
  derived from the timestamp it just wrote. `pingHeartbeat` writes
  `last_heartbeat_at = NOW()`, so it answers `ALIVE` or `RESURRECTED`;
  `resetHeartbeat` nulls the column (`NOT_STARTED`); `createMachine` never sets
  it (`NOT_STARTED`); and validate never emits `HEARTBEAT_DEAD`.
  **`updateMachine` is the exception** — `PATCH /machines/{id}` leaves
  `last_heartbeat_at` untouched and still derives a status from it, and its
  `UPDATE … RETURNING` joins no policy, so it judges against the 600s fallback
  and can disagree with a read in either direction. Do not read heartbeat state
  off a patch response. Read-backed responses carry a real verdict, and
  this SDK has two: machine **checkout** resolves the machine through a
  lookup that joins the policy, so the `Machine` returned by
  `verifyAndDecryptMachineFile` carries a genuine staleness verdict that may
  be `DEAD`, and `generateOfflineProof`'s `machine` half is built the same
  way. `getMachine` and `listMachines` are a third and fourth: both resolve
  through the same policy-joining lookup, which is what makes `getMachine` the
  direct way to observe a machine's real staleness. So branch on `DEAD` from a
  read if it is useful — just never from a ping, where it cannot appear. Even from a file it does not mean the row
  was culled: the cull job runs exclusively for
  policies with `require_heartbeat = true`, which **defaults to `false`**, so
  under a default policy no row is ever culled and a machine stays `DEAD`
  indefinitely with its row and its seat intact — and a ping revives it
  regardless (bare `last_heartbeat_at = now`, no resurrection check). The
  practical rule: **a heartbeat scheduler must not stop on any status.** The
  one terminal signal is a `404 NOT_FOUND` (`NotFoundError`) from the ping,
  meaning the row is gone; hang re-activation off that. `startHeartbeat`
  swallows every ping failure, that 404 included, so a client that must react
  to deletion should drive `pingHeartbeat` on its own timer and catch
  `NotFoundError`.
- **The heartbeat window is policy-driven, and `startHeartbeat` does not adapt
  to it — but you can read it off a machine file.** The server uses
  `policy.heartbeat_duration` seconds when that column is set, and falls back to
  600s (10 min) only when it is null
  (`Policy::effective_heartbeat_duration_secs`; the cull job's claim query uses
  `COALESCE(p.heartbeat_duration, 600)`). `MACHINE_HEARTBEAT_WINDOW_MS` is that
  **600s fallback**, not a reading of your policy, so dividing it is only safe
  while `heartbeat_duration` is unset — under a policy that sets it lower, an
  interval sized against 600s leaves the machine outside its window between
  pings, which is what makes it cullable under `require_heartbeat`.

  To get the real value, subtract on a **read-backed** machine —
  `verifyAndDecryptMachineFile`'s return value, or `generateOfflineProof`'s
  `machine`, whose queries join the policy:

  ```ts
  const { last_heartbeat_at: last, next_heartbeat_at: next } = machine.attributes;
  const windowMs = last && next ? Date.parse(next) - Date.parse(last) : undefined;
  ```

  `heartbeatWindowMsFromMachine(machine)` does exactly this, so you need not
  re-derive it. ⚠️ It returns `number | undefined`, and `undefined` is the
  common case, not an edge one — it is what any machine that has not been
  pinged yet gives you, which includes every freshly activated one. So do
  **not** write `heartbeatWindowMsFromMachine(m)! / 3`: that is `NaN` exactly
  when a scheduler is starting up, and `NaN` is a delay `setInterval` turns
  into a 1 ms tick rather than refusing. Branch on the `undefined`.

  Three caveats: a `pingHeartbeat` response does **not** work for this (that
  query carries no policy join, so `next_heartbeat_at` comes back as
  `last_heartbeat_at + 600s` whatever the policy says); both fields are `null`
  until the machine has been pinged once; and the value is a snapshot from the
  file's issue time. `getMachine` is read-backed too and has neither the second
  nor the third problem beyond the moment you read it.

  When no machine is at hand, ask the policy:
  `resolveHeartbeatWindowMs(licenseId)` reads
  `GET /licenses/{id}/policy` and applies the same fallback the server does, and
  `startHeartbeatFromPolicy(machineId, licenseId)` does that and starts the
  timer at a third of the result. One extra request at startup, and the
  scheduler stops guessing 600s at a policy that asked for 60.

  Both of those report the window **verbatim**, including a `heartbeat_duration`
  of `0` or a negative one — the column carries no `CHECK` constraint and
  `effective_heartbeat_duration_secs` returns whatever it holds; only `NULL`
  takes the 600s fallback. That is deliberate: rounding a misconfigured policy
  up to something friendlier in the accessor would hide it. The guard lives in
  the scheduler instead. **`startHeartbeat` clamps `intervalMs` to
  `[1000, 2147483647]`** and truncates it to an integer; a non-finite value
  becomes `1000`. Worked through: `20000` stays `20000`, `500` becomes `1000`,
  `1` becomes `1000`, `0`/`-1`/`NaN` become `1000`, `2**31` becomes
  `2147483647`. Nothing throws. `startProcessHeartbeat` applies the same clamp;
  `startHeartbeatFromPolicy` inherits it.

  The floor is flat rather than a guard on just the values `setInterval`
  refuses to honour, and the reason is that the rewrite is not what does the
  damage — the rate is. `setInterval` honours `1` *exactly*, and `1` is the
  same ~740 pings a second as `0` (measured: `0` → 1.4 ms/tick, `1` → 1.35,
  `2` → 2.55, `3` → 3.75, `500` → 501). A rule clamping `0` but passing `1`
  would give two inputs with identical behaviour opposite treatment. The floor
  costs nothing a policy can ask for: `heartbeat_duration` is an
  integer-**seconds** column, so the shortest expressible window is 1s and a
  once-a-second ping is inside every policy that exists.

  ⚠️ **The server judges liveness on truncated whole seconds**, which is easy
  to get wrong in the pessimistic direction. `heartbeat_status_within` compares
  `(now - last_heartbeat_at).num_seconds() <= window_secs`, and chrono's
  `num_seconds()` truncates — so a machine reads `DEAD` only once its age
  reaches `window_secs + 1` seconds. Every window carries one free second on
  top of its nominal value. A 1s window is therefore served comfortably by a 1s
  ping (2s of slack, not zero), which is what makes the flat floor safe on short
  windows. What the floor *does* cost is the `MACHINE_HEARTBEAT_INTERVAL_DIVISOR`
  promise of two tolerable consecutive losses: `heartbeat_duration` of 3 is the
  first window where floor and divisor agree, 2 keeps one spare ping, 1 keeps
  none.

  ⚠️ **A non-positive `heartbeat_duration` is scheduled at the 600s default
  rate — 200s — rather than divided.** `0` and negatives are storable and are
  unsatisfiable at *any* ping rate: the cull job claims rows with
  `last_heartbeat_at < NOW() - make_interval(secs => COALESCE(p.heartbeat_duration, 600))`,
  and `COALESCE` replaces only `NULL`, so a stored `0` reduces that to
  `last_heartbeat_at < NOW()` — true for every machine that has ever pinged, at
  every instant. Note the cull job and `heartbeat_status` disagree here: the
  status comparison truncates, so a sub-second ping keeps a `0` window
  *reporting* `ALIVE` while the SQL comparison still claims the row. Survival
  follows the cull job. Since no rate helps, the only thing left to choose is
  what the futility costs — 18 requests an hour instead of the 3600 that
  dividing the raw `0` produced. This substitutes a **rate, not a window**:
  `resolveHeartbeatWindowMs` still reports `0` verbatim. Hand-composing the
  primitives yields the 1s floor instead, because `startHeartbeat` receives a
  bare number and cannot know where it came from. The interaction table is
  pinned in `test/policy-read.spec.ts`. The 30s **process** window is genuinely hardcoded
  server-side and needs no such care.
- **Five of the 24 `ValidationCode` values are not reachable today** —
  `NOT_FOUND`, `BANNED`, `COMPONENTS_SCOPE_MISMATCH`, `CHECKSUM_SCOPE_MISMATCH`,
  `VERSION_SCOPE_MISMATCH`. They are modelled for forward-compatibility
  (`src/models/validation.ts`); do not write logic that depends on receiving
  one. `TOO_MANY_USERS`, `HEARTBEAT_DEAD` and `HEARTBEAT_NOT_STARTED` joined the
  reachable set with the API patch, and `ENTITLEMENTS_MISSING`/
  `FINGERPRINT_SCOPE_MISMATCH` have been live since the scope fields behind them
  were enforced. `CLONE_DETECTED` is returned only by a fingerprint-scoped
  validation under a policy with `clone_response = RESTRICT`.

## Documentation

- [`docs/examples/`](./docs/examples) — runnable end-to-end examples.
- <https://tamga.sh> — product and API documentation.
- [`CONTRIBUTING.md`](./CONTRIBUTING.md) — dev setup, commands, and the
  security-review requirement for crypto-touching changes.
- [`SECURITY.md`](./SECURITY.md) — vulnerability reporting and what counts as a
  security issue here.

## License

[MIT](./LICENSE) © Tamga
