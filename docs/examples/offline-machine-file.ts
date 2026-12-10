/**
 * Node example: check out a `.mach` offline machine file, then verify and
 * decrypt it fully offline — the HKDF-keyed variant of
 * `offline-license-file.ts`.
 *
 * There is one signing scheme, ML-DSA-87 (FIPS 204) under the
 * `tamga/machine-file/v1` context, so nothing about the algorithm is chosen by
 * the caller: a file that names any other algorithm is refused with an
 * "unsupported-algorithm" CheckoutError, never verified under a fallback.
 */
import { TamgaClient, verifyAndDecryptMachineFile } from "@tamga/sdk";

const client = new TamgaClient({
  accountId: process.env.TAMGA_ACCOUNT_ID ?? "your-account-id",
  baseUrl: process.env.TAMGA_BASE_URL ?? "https://api.tamga.sh",
  auth: { kind: "license", key: process.env.TAMGA_LICENSE_KEY ?? "YOUR-LICENSE-KEY" },
});

const machineId = process.env.TAMGA_MACHINE_ID ?? "00000000-0000-0000-0000-000000000000";
const fingerprint = process.env.TAMGA_MACHINE_FINGERPRINT ?? "fp-abc123";

// ttl is validated client-side too (checkTtl, called internally) before
// the round trip — must be in (0, 31536000] seconds (365 days).
const pem = await client.checkOutMachine(machineId, { encrypt: true, ttl: 7 * 24 * 3600 });

// The account's ML-DSA-87 public key: the 2614-byte SubjectPublicKeyInfo DER,
// base64-encoded as `GET /signing-keys` publishes it. Embed it in the shipped
// application.
const publicKey = new Uint8Array(Buffer.from(process.env.TAMGA_ML_DSA_PUBLIC_KEY_BASE64 ?? "", "base64"));

// A machine file's expiry lives inside the signature (`meta.exp`) and is
// enforced here, so an expired-but-authentic file throws a CheckoutError
// of kind "expired" — distinct from a forgery, which is kind "crypto".
// Pass a trusted timestamp as the fourth argument when the local clock
// cannot be trusted; it belongs to whoever holds the file.
const machine = await verifyAndDecryptMachineFile(pem, publicKey, {
  // Both are required for the encrypted variant — decrypting a machine
  // file needs the license key AND the target machine's fingerprint
  // (unlike license-file decryption, which needs only the license key).
  licenseKey: process.env.TAMGA_LICENSE_KEY ?? "",
  fingerprint,
});

console.log(`Verified offline: machine ${machine.id}, fingerprint ${machine.attributes.fingerprint}`);
