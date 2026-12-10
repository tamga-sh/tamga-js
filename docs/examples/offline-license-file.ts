/**
 * Node example: check out a `.lic` offline license file, then verify and
 * decrypt it fully offline.
 *
 * Checkout requires network access (it's an API call); verification does
 * not — once you have the PEM string and the account's ML-DSA-87 public
 * key, `verifyAndDecryptLicenseFile` never touches the network. This is
 * the pattern for air-gapped/offline license enforcement.
 *
 * Only ML-DSA-87 files (FIPS 204, signed under the `tamga/license-file/v1`
 * context) are accepted. A `.lic` issued under an earlier algorithm is rejected
 * with no fallback path — check out a fresh file, and ship the account's
 * ML-DSA-87 public key with your application. Native verification needs
 * Node.js 24.8 or later.
 */
import { TamgaClient, verifyAndDecryptLicenseFile } from "@tamga/sdk";

const client = new TamgaClient({
  accountId: process.env.TAMGA_ACCOUNT_ID ?? "your-account-id",
  baseUrl: process.env.TAMGA_BASE_URL ?? "https://api.tamga.sh",
  auth: { kind: "license", key: process.env.TAMGA_LICENSE_KEY ?? "YOUR-LICENSE-KEY" },
});

const licenseId = process.env.TAMGA_LICENSE_ID ?? "00000000-0000-0000-0000-000000000000";

// `encrypt: true` requests the AES-256-GCM-encrypted variant — omit or set
// `false` for a plain (still ML-DSA-87-signed) file. `ttl` becomes the signed
// `meta.exp` claim inside the certificate, so verification below enforces it
// on its own; the `ttl`/`expiry` fields on the response envelope are still
// unsigned metadata and must not be trusted.
const pem = await client.checkOutLicense(licenseId, { encrypt: true, ttl: 30 * 24 * 3600 });

// Embed your account's ML-DSA-87 public key in the shipped application —
// never fetch it at verify time, that would defeat the point of offline
// verification. It is the 2614-byte SubjectPublicKeyInfo DER, base64-encoded as
// `GET /signing-keys` publishes it.
const publicKey = new Uint8Array(
  Buffer.from(process.env.TAMGA_ML_DSA_PUBLIC_KEY_BASE64 ?? "", "base64"),
);

// Throws a CheckoutError of kind "expired" if the signed meta.exp has passed
// (60s clock-skew tolerance). Pass a 4th argument — Unix seconds — to check
// against a trusted timestamp instead of the local clock, which the end user
// controls.
const license = await verifyAndDecryptLicenseFile(
  pem,
  publicKey,
  // Only required for the encrypted variant — omit for a plain file.
  process.env.TAMGA_LICENSE_KEY,
);

console.log(`Verified offline: license ${license.id}, status ${license.attributes.status}`);
