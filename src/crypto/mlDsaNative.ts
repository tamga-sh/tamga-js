/**
 * Node.js's own ML-DSA-87 verifier (OpenSSL 3.5, through `node:crypto`), or
 * `undefined` on a runtime that does not have one.
 *
 * `node:crypto` is reached through `process.getBuiltinModule` rather than
 * imported, so loading the SDK in Deno, Bun or a browser never resolves a Node
 * specifier, and the lookup stays synchronous (every verifier in this SDK is).
 * The browser build replaces this whole file with `mlDsaNative.browser.ts`.
 *
 * Node verifies ML-DSA since 24.6.0 and accepts the FIPS 204 `context` option
 * since 24.8.0 (nodejs/node#59570), which is why `engines.node` is `>=24.8`.
 * Bun and Deno present a Node-shaped `process` and a `node:crypto`, but neither
 * imports an ML-DSA key: Bun's `createPublicKey` returns a key with no
 * `asymmetricKeyType` and its `verify` answers `false` for every signature. So
 * they are excluded up front, and on Node the key type is checked after import
 * as well, which also catches a Node built against a shared OpenSSL older than
 * 3.5.
 */

/** A pure ML-DSA-87 verification with a FIPS 204 context string. */
export type MlDsa87Verify = (
  message: Uint8Array,
  signature: Uint8Array,
  publicKeySpki: Uint8Array,
  context: Uint8Array,
) => boolean;

interface NodeKeyObject {
  readonly asymmetricKeyType?: string;
}

interface NodeCrypto {
  createPublicKey(input: { key: Uint8Array; format: "der"; type: "spki" }): NodeKeyObject;
  verify(
    algorithm: null,
    data: Uint8Array,
    key: { key: NodeKeyObject; context: Uint8Array },
    signature: Uint8Array,
  ): boolean;
}

interface NodeProcess {
  readonly versions: Readonly<Record<string, string | undefined>>;
  getBuiltinModule?: (id: string) => unknown;
}

function nodeCrypto(): NodeCrypto | undefined {
  const proc = (globalThis as { process?: NodeProcess }).process;
  if (proc === undefined || typeof proc.versions?.node !== "string") return undefined;
  if (proc.versions.bun !== undefined || proc.versions.deno !== undefined || "Deno" in globalThis) {
    return undefined;
  }
  if (typeof proc.getBuiltinModule !== "function") return undefined;
  const candidate = proc.getBuiltinModule("node:crypto") as Partial<NodeCrypto> | undefined;
  if (typeof candidate?.createPublicKey !== "function" || typeof candidate.verify !== "function") {
    return undefined;
  }
  return candidate as NodeCrypto;
}

const ML_DSA_87_KEY_TYPE = "ml-dsa-87";

/**
 * Probes whether this runtime's `node:crypto` imports ML-DSA-87 keys, using
 * `probeKeySpki` (any well-formed ML-DSA-87 SPKI). Returns the native verifier,
 * or `undefined` when there is none.
 */
export function loadNativeMlDsa87(probeKeySpki: Uint8Array): MlDsa87Verify | undefined {
  const crypto = nodeCrypto();
  if (crypto === undefined) return undefined;
  try {
    const probe = crypto.createPublicKey({ key: probeKeySpki, format: "der", type: "spki" });
    if (probe.asymmetricKeyType !== ML_DSA_87_KEY_TYPE) return undefined;
  } catch {
    return undefined;
  }
  return (message, signature, publicKeySpki, context) => {
    const key = crypto.createPublicKey({ key: publicKeySpki, format: "der", type: "spki" });
    if (key.asymmetricKeyType !== ML_DSA_87_KEY_TYPE) return false;
    return crypto.verify(null, message, { key, context }, signature);
  };
}
