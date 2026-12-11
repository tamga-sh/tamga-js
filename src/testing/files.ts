/**
 * Builders for signed `.lic` and `.mach` files, in the exact format the server
 * writes and this SDK's verifiers read.
 *
 * TEST-ONLY.
 */

import { deriveHkdfKey, deriveLicenseFileKey, encryptAesGcm, SIGNING_CONTEXTS, type SigningContext } from "@tamga/sdk";

import { base64Encode } from "../internal/base64.js";
import type { TestSigningKey } from "./key.js";
import {
  licensePayload,
  machinePayload,
  TEST_DEFAULTS,
  type TestLicensePayloadOptions,
  type TestMachinePayloadOptions,
} from "./payloads.js";

/** The `alg` of a plain file. */
export const TEST_ALG_PLAIN = "base64+ml-dsa-87";
/** The `alg` of an encrypted file. */
export const TEST_ALG_ENCRYPTED = "aes-256-gcm+ml-dsa-87";

const ENCODER = new TextEncoder();
const MACHINE_FILE_KEY_SALT = "tamga:machine-file-key-v1";

/** Options shared by the two file builders. */
interface BuildFileOptions {
  /** Signs the file. Put its public half in the `SigningKeySet` (or pass its SPKI) you verify with. */
  signingKey: TestSigningKey;
  /**
   * A payload to sign as is, replacing everything the payload options would
   * build: a string is used verbatim, anything else is `JSON.stringify`-ed. For
   * payloads the server would never mint (a missing claim, a wrong type).
   */
  payload?: string | object;
  /**
   * Seal the payload (`aes-256-gcm+ml-dsa-87`) with a key derived from the
   * licence key (and, for a machine file, the fingerprint). Default `false`
   * (`base64+ml-dsa-87`).
   */
  encrypt?: boolean;
  /**
   * The FIPS 204 context to sign under. Default: the format's own. **For
   * negative tests only**, e.g. a licence file signed as a machine file.
   */
  context?: SigningContext;
}

/** Options for {@link buildLicenseFile}. */
export interface BuildLicenseFileOptions extends BuildFileOptions, Omit<TestLicensePayloadOptions, "signingKey"> {}

/** Options for {@link buildMachineFile}. */
export interface BuildMachineFileOptions extends BuildFileOptions, Omit<TestMachinePayloadOptions, "signingKey"> {
  /**
   * The licence key an encrypted file's key derives from. Default
   * `TEST_DEFAULTS.licenseKey`.
   */
  licenseKey?: string;
}

function payloadText(payload: string | object): string {
  return typeof payload === "string" ? payload : JSON.stringify(payload);
}

/**
 * `-----BEGIN <label>-----` PEM around `base64({"enc","sig","alg"})`, where
 * `sig` signs the **string** `enc` (its ASCII bytes, never the decoded ones).
 */
function pemOf(label: string, enc: string, alg: string, options: BuildFileOptions, ownContext: SigningContext): string {
  const signature = options.signingKey.sign(ENCODER.encode(enc), options.context ?? ownContext);
  const envelope = JSON.stringify({ enc, sig: base64Encode(signature), alg });
  return `-----BEGIN ${label}-----\n${base64Encode(ENCODER.encode(envelope))}\n-----END ${label}-----`;
}

/**
 * A signed licence file (`-----BEGIN LICENSE FILE-----`), as
 * `POST …/licenses/{id}/actions/check-out` returns it in `certificate`.
 *
 * Plain files are `base64+ml-dsa-87`; with `encrypt: true`, `enc` is
 * `base64(nonce ‖ ciphertext ‖ tag)` under the key derived from `licenseKey`,
 * and verifying it needs the same licence key. Resolves to the PEM string.
 *
 * **Test-only**: the file is signed with a throwaway key.
 */
export async function buildLicenseFile(options: BuildLicenseFileOptions): Promise<string> {
  const json = payloadText(options.payload ?? licensePayload({ ...options, signingKey: options.signingKey }));
  const bytes = ENCODER.encode(json);
  if (options.encrypt !== true) {
    return pemOf("LICENSE FILE", base64Encode(bytes), TEST_ALG_PLAIN, options, SIGNING_CONTEXTS.licenseFile);
  }
  const key = deriveLicenseFileKey(options.licenseKey ?? TEST_DEFAULTS.licenseKey);
  const { nonce, ciphertextAndTag } = await encryptAesGcm(bytes, key);
  const sealed = new Uint8Array(nonce.length + ciphertextAndTag.length);
  sealed.set(nonce, 0);
  sealed.set(ciphertextAndTag, nonce.length);
  return pemOf("LICENSE FILE", base64Encode(sealed), TEST_ALG_ENCRYPTED, options, SIGNING_CONTEXTS.licenseFile);
}

/**
 * A signed machine file (`-----BEGIN MACHINE FILE-----`), as
 * `POST …/machines/{id}/actions/check-out` returns it in `certificate`.
 *
 * Plain files are `base64+ml-dsa-87`; with `encrypt: true`, `enc` is
 * `"{nonce_b64}.{ciphertext_b64}"` (two independently encoded halves) under the
 * key derived from `licenseKey` **and** `fingerprint`. Resolves to the PEM
 * string.
 *
 * **Test-only**: the file is signed with a throwaway key.
 */
export async function buildMachineFile(options: BuildMachineFileOptions): Promise<string> {
  const json = payloadText(options.payload ?? machinePayload({ ...options, signingKey: options.signingKey }));
  const bytes = ENCODER.encode(json);
  if (options.encrypt !== true) {
    return pemOf("MACHINE FILE", base64Encode(bytes), TEST_ALG_PLAIN, options, SIGNING_CONTEXTS.machineFile);
  }
  const key = deriveHkdfKey(
    ENCODER.encode(options.licenseKey ?? TEST_DEFAULTS.licenseKey),
    ENCODER.encode(MACHINE_FILE_KEY_SALT),
    ENCODER.encode(options.fingerprint ?? TEST_DEFAULTS.fingerprint),
  );
  const { nonce, ciphertextAndTag } = await encryptAesGcm(bytes, key);
  const enc = `${base64Encode(nonce)}.${base64Encode(ciphertextAndTag)}`;
  return pemOf("MACHINE FILE", enc, TEST_ALG_ENCRYPTED, options, SIGNING_CONTEXTS.machineFile);
}
