/**
 * The "Secure integration checklist" from the README, as one runnable-shape
 * example for an application installed on a customer's machine.
 *
 *   1. An embedded public key set — never fetched at runtime.
 *   2. verifyLicenseAndMachine with expectedProductId, requireEncrypted,
 *      requireExpiry and a trusted clock.
 *   3. A product-pinned client.
 *   4. responseSigning with require: true.
 *   5. Entitlement gating only through the signed `entitlements` list.
 *   6. Offline proofs (v3) with a verifier nonce in `dataset` and a maxAge.
 */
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
