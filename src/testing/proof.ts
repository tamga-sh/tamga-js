/**
 * Builder for offline proofs (`v3.<payload>.<signature>`).
 *
 * TEST-ONLY.
 */

import { SIGNING_CONTEXTS, type SigningContext } from "@tamga/sdk";

import { base64Encode } from "../internal/base64.js";
import type { TestSigningKey } from "./key.js";
import { TEST_DEFAULTS } from "./payloads.js";

const ENCODER = new TextEncoder();

/** Options for {@link buildOfflineProofV3}. */
export interface BuildOfflineProofOptions {
  /** Signs the proof. */
  signingKey: TestSigningKey;
  /**
   * A payload to sign as is (a string verbatim, anything else `JSON.stringify`-ed),
   * replacing everything below. For payloads the server would never mint.
   */
  payload?: string | object;
  /** Issued-at, Unix seconds. Default: now. */
  issuedAt?: number;
  /** `kid` claim. Default: the signing key's. */
  kid?: string;
  accountId?: string;
  license?: {
    id?: string;
    policyId?: string;
    productId?: string;
    /** Default `"ACTIVE"`. */
    status?: string;
    /** RFC 3339 or `null` (default). */
    expiry?: string | null;
    /** Default `false`. */
    suspended?: boolean;
  };
  machine?: { id?: string; fingerprint?: string };
  /** The dataset the proof carries (the verifier's nonce goes here). Default `{}`. */
  dataset?: Readonly<Record<string, unknown>>;
  /**
   * The FIPS 204 context to sign under. Default `tamga/offline-proof/v3`.
   * **For negative tests only.**
   */
  context?: SigningContext;
}

/** `base64url`, no padding. */
function base64Url(bytes: Uint8Array): string {
  return base64Encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * An offline proof `v3.<b64url(payload)>.<b64url(signature)>`, as
 * `generate-offline-proof` returns it in `meta.proof`.
 *
 * The signature is ML-DSA-87 over the ASCII bytes of the payload *segment* (the
 * base64url text), under the `tamga/offline-proof/v3` context.
 *
 * **Test-only**: the proof is signed with a throwaway key.
 */
export function buildOfflineProofV3(options: BuildOfflineProofOptions): string {
  const license = options.license ?? {};
  const machine = options.machine ?? {};
  const payload =
    options.payload ??
    ({
      v: 3,
      iat: options.issuedAt ?? Math.floor(Date.now() / 1000),
      kid: options.kid ?? options.signingKey.kid,
      account: { id: options.accountId ?? TEST_DEFAULTS.accountId },
      license: {
        id: license.id ?? TEST_DEFAULTS.licenseId,
        policy_id: license.policyId ?? TEST_DEFAULTS.policyId,
        product_id: license.productId ?? TEST_DEFAULTS.productId,
        status: license.status ?? "ACTIVE",
        expiry: license.expiry ?? null,
        suspended: license.suspended ?? false,
      },
      machine: {
        id: machine.id ?? TEST_DEFAULTS.machineId,
        fingerprint: machine.fingerprint ?? TEST_DEFAULTS.fingerprint,
      },
      dataset: options.dataset ?? {},
    } satisfies Record<string, unknown>);
  const text = typeof payload === "string" ? payload : JSON.stringify(payload);
  const segment = base64Url(ENCODER.encode(text));
  const signature = options.signingKey.sign(
    ENCODER.encode(segment),
    options.context ?? SIGNING_CONTEXTS.offlineProof,
  );
  return `v3.${segment}.${base64Url(signature)}`;
}
