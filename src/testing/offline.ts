/**
 * Builders for offline-activation bundles (`.tamga`), in the exact format the
 * server writes and this SDK's importer reads.
 *
 * TEST-ONLY.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import { SIGNING_CONTEXTS, type SigningContext } from "@tamga/sdk";

import { base64Decode, base64Encode } from "../internal/base64.js";
import { buildLicenseFile, buildMachineFile, type BuildLicenseFileOptions, type BuildMachineFileOptions } from "./files.js";
import type { TestSigningKey } from "./key.js";
import { TEST_DEFAULTS, type TestFileClaims } from "./payloads.js";

const ENCODER = new TextEncoder();
const BEGIN = "-----BEGIN TAMGA OFFLINE BUNDLE-----";
const END = "-----END TAMGA OFFLINE BUNDLE-----";

/** The `alg` of a bundle. */
export const TEST_ALG_OFFLINE_BUNDLE = "base64+ml-dsa-87";

/** Options for {@link buildOfflineBundle}. */
export interface BuildOfflineBundleOptions {
  /** Signs the bundle (and the two files it carries). Put its public half in the key set you import with. */
  signingKey: TestSigningKey;
  /**
   * The `tor1.…` request text the bundle answers. Its nonce and kind are read
   * from it and its digest is `SHA-256(text)`, exactly what the importer
   * compares with its pending request.
   */
  request?: string;
  /** Overrides for what {@link BuildOfflineBundleOptions.request} would give (or stands in when there is none). */
  kind?: "activate" | "renew";
  requestNonce?: string;
  requestDigest?: string;
  accountId?: string;
  productId?: string;
  licenseId?: string;
  machineId?: string;
  policyId?: string;
  /** The machine's fingerprint; also the `info` the machine file's key derives from. */
  fingerprint?: string;
  /** The licence key the two files are sealed with. */
  licenseKey?: string;
  /**
   * The signed claims. `iat` defaults to now. `exp` is also the `exp` of both
   * inner files (the server's rule: the bundle's `exp` is its machine file's).
   * `jti` is also `data.id`.
   */
  claims?: TestFileClaims;
  /** Sets `exp` to `iat + ttlSeconds` when `claims.exp` is not given. */
  ttlSeconds?: number;
  /** Merged over the signed `attributes` last, to add or replace any of them. */
  attributes?: Readonly<Record<string, unknown>>;
  /** Replaces the licence file the bundle carries. Default: a valid encrypted one. */
  licenseFile?: string;
  /** Replaces the machine file the bundle carries. Default: a valid encrypted one. */
  machineFile?: string;
  /** Extra options for the default licence file (e.g. `status`, `suspended`, `entitlements`). */
  licenseOptions?: Omit<BuildLicenseFileOptions, "signingKey" | "encrypt" | "licenseKey" | "claims" | "id">;
  /** Extra options for the default machine file. */
  machineOptions?: Omit<BuildMachineFileOptions, "signingKey" | "encrypt" | "licenseKey" | "fingerprint" | "claims" | "id" | "licenseId">;
  /**
   * A payload to sign as is, replacing everything above: a string is used
   * verbatim, anything else is `JSON.stringify`-ed. For payloads the server
   * would never mint.
   */
  payload?: string | object;
  /** The FIPS 204 context to sign under. Default `tamga/offline-bundle/v1`. **For negative tests only.** */
  context?: SigningContext;
  /** The envelope `alg`. Default `base64+ml-dsa-87`. For negative tests. */
  alg?: string;
  /** Extra members of the envelope (a newer server's additions). */
  envelope?: Readonly<Record<string, unknown>>;
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

function uuidV7ish(): string {
  const hex = Array.from(globalThis.crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-7${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

/** The request members this builder needs, read from a `tor1.…` text. */
function readRequest(text: string): { nonce: string; kind: string; digest: string } {
  if (!text.startsWith("tor1.")) throw new TypeError("request must be a tor1.… text");
  const padded = text.slice(5).replaceAll("-", "+").replaceAll("_", "/");
  const payload = JSON.parse(new TextDecoder().decode(base64Decode(padded + "=".repeat((4 - (padded.length % 4)) % 4)))) as {
    nonce: string;
    kind: string;
  };
  const digest = Array.from(sha256(ENCODER.encode(text)), (b) => b.toString(16).padStart(2, "0")).join("");
  return { nonce: payload.nonce, kind: payload.kind, digest };
}

/** Wraps `enc` and `sig` (already base64) into the `.tamga` armour, body wrapped at 64 columns like the server's. */
export function wrapOfflineBundle(enc: string, sig: string, alg: string = TEST_ALG_OFFLINE_BUNDLE, extra: Readonly<Record<string, unknown>> = {}): string {
  const envelope = base64Encode(ENCODER.encode(JSON.stringify({ enc, sig, alg, ...extra })));
  const lines: string[] = [];
  for (let i = 0; i < envelope.length; i += 64) lines.push(envelope.slice(i, i + 64));
  return `${BEGIN}\n${lines.join("\n")}\n${END}\n`;
}

/**
 * A signed offline bundle (`-----BEGIN TAMGA OFFLINE BUNDLE-----`) as
 * `POST …/offline-activations` returns it in `bundle`: a signed envelope around
 * an ordinary **encrypted** licence file and machine file.
 *
 * Resolves to the `.tamga` text. Everything can be overridden, and
 * {@link BuildOfflineBundleOptions.payload} signs any payload as is.
 *
 * **Test-only**: the bundle is signed with a throwaway key.
 */
export async function buildOfflineBundle(options: BuildOfflineBundleOptions): Promise<string> {
  const { signingKey } = options;
  const iat = options.claims?.iat ?? nowSeconds();
  const exp = options.claims?.exp ?? (options.ttlSeconds === undefined ? undefined : iat + options.ttlSeconds);
  const jti = options.claims?.jti ?? uuidV7ish();
  const kid = options.claims?.kid ?? signingKey.kid;
  const licenseKey = options.licenseKey ?? TEST_DEFAULTS.licenseKey;
  const fingerprint = options.fingerprint ?? TEST_DEFAULTS.fingerprint;
  const licenseId = options.licenseId ?? TEST_DEFAULTS.licenseId;
  const machineId = options.machineId ?? TEST_DEFAULTS.machineId;
  const fromRequest = options.request === undefined ? undefined : readRequest(options.request);

  let json: string;
  if (options.payload !== undefined) {
    json = typeof options.payload === "string" ? options.payload : JSON.stringify(options.payload);
  } else {
    const fileClaims: TestFileClaims = { iat, ...(exp === undefined ? {} : { exp }), kid };
    const licenseFile =
      options.licenseFile ??
      (await buildLicenseFile({
        ...options.licenseOptions,
        signingKey,
        encrypt: true,
        licenseKey,
        id: licenseId,
        ...(options.policyId === undefined ? {} : { policyId: options.policyId }),
        ...(options.productId === undefined ? {} : { productId: options.productId }),
        claims: { ...fileClaims, jti: uuidV7ish() },
      }));
    const machineFile =
      options.machineFile ??
      (await buildMachineFile({
        ...options.machineOptions,
        signingKey,
        encrypt: true,
        licenseKey,
        fingerprint,
        id: machineId,
        licenseId,
        ...(options.policyId === undefined ? {} : { policyId: options.policyId }),
        claims: { ...fileClaims, jti: uuidV7ish() },
      }));
    json = JSON.stringify({
      data: {
        type: "offline-bundles",
        id: jti,
        attributes: {
          kind: options.kind ?? fromRequest?.kind ?? "activate",
          account_id: options.accountId ?? TEST_DEFAULTS.accountId,
          product_id: options.productId ?? TEST_DEFAULTS.productId,
          license_id: licenseId,
          machine_id: machineId,
          fingerprint,
          request_nonce: options.requestNonce ?? fromRequest?.nonce ?? "",
          request_digest: options.requestDigest ?? fromRequest?.digest ?? "",
          license_file: licenseFile,
          machine_file: machineFile,
          ...options.attributes,
        },
      },
      meta: { iat, ...(exp === undefined ? {} : { exp }), jti, kid },
    });
  }
  const enc = base64Encode(ENCODER.encode(json));
  const signature = signingKey.sign(ENCODER.encode(enc), options.context ?? SIGNING_CONTEXTS.offlineBundle);
  return wrapOfflineBundle(enc, base64Encode(signature), options.alg ?? TEST_ALG_OFFLINE_BUNDLE, options.envelope);
}
