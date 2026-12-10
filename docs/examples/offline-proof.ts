/**
 * Node example: generate and verify a machine offline proof token.
 *
 * A lighter-weight alternative to a full `.mach` checkout for periodic
 * "prove this machine is still valid" pings in air-gapped environments.
 * The proof is `v3.<payload>.<signature>`, signed with the account's
 * ML-DSA-87 key under the `tamga/offline-proof/v3` context. Earlier proof
 * formats no longer exist.
 *
 * ⚠️ `generateOfflineProof` is role-gated server-side and always answers
 * `403` for a license-key credential, so the minting half of this example
 * needs an account-level token (bearer/product/environment). Verification is
 * the half a shipped client runs: `verifyOfflineProofV3` needs no credential at
 * all. In production, mint the proof in your backend and hand it to the
 * client.
 */
import { SigningKeySet, TamgaClient, verifyOfflineProofV3 } from "@tamga/sdk";

const client = new TamgaClient({
  accountId: process.env.TAMGA_ACCOUNT_ID ?? "your-account-id",
  baseUrl: process.env.TAMGA_BASE_URL ?? "https://api.tamga.sh",
  auth: { kind: "license", key: process.env.TAMGA_LICENSE_KEY ?? "YOUR-LICENSE-KEY" },
});

const machineId = process.env.TAMGA_MACHINE_ID ?? "00000000-0000-0000-0000-000000000000";
const fingerprint = process.env.TAMGA_MACHINE_FINGERPRINT ?? "fp-abc123";

// dataset defaults to {} if omitted — must be a JSON object (a
// non-object value fails server-side with 422 DATASET_INVALID).
// Put a fresh random verifier nonce in it: that is what makes a captured proof
// unreplayable.
const dataset = { nonce: crypto.randomUUID() };

const { machine, proof } = await client.generateOfflineProof(machineId, dataset);
console.log(`Got proof token for machine ${machine.id}: ${proof}`);

// Verification is fully offline — embed your account's ML-DSA-87 public key
// (the 2614-byte SubjectPublicKeyInfo DER as base64, exactly as
// `GET /signing-keys` publishes it) in the shipped application. A key set may
// hold more than one key, so a rotation never locks an old proof out.
const keySet = SigningKeySet.fromPublicKeys([process.env.TAMGA_ML_DSA_PUBLIC_KEY_BASE64 ?? ""]);

// Throws a ProofError naming the failed check (signature, account, machine,
// fingerprint, age, dataset, ...) instead of returning false.
const verified = verifyOfflineProofV3(proof, keySet, {
  accountId: process.env.TAMGA_ACCOUNT_ID ?? "your-account-id",
  machineId: machine.id,
  fingerprint,
  dataset,
  maxAge: 15 * 60,
});

console.log(`Proof verified offline, issued at ${verified.payload.iat}.`);
