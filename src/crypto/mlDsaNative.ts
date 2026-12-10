/**
 * Node.js's own ML-DSA-87 verifier (OpenSSL 3.5, through `node:crypto`), or
 * `undefined` on a runtime that does not have one.
 *
 * `node:crypto` is reached through `process.getBuiltinModule` rather than
 * imported, so loading the SDK in Deno, Bun or a browser never resolves a Node
 * specifier, and the lookup stays synchronous (every verifier in this SDK is).
 * The browser build replaces this whole file with `mlDsaNative.browser.ts`.
 *
 * Node verifies ML-DSA since 24.6.0 but honours the FIPS 204 `context` option
 * only since 24.8.0 (nodejs/node#59570): 24.6 and 24.7 accept the option and
 * silently verify under the empty context. So a native verifier is used only
 * when both hold:
 *
 * - `process.versions.node` is at least 24.8, and
 * - a known signature (`mlDsaSelfTest.ts`) verifies under its own context and
 *   fails under a different one.
 *
 * The self-test is what actually decides; the version check only skips it
 * where the answer is known. Anything else, including a Node built against a
 * shared OpenSSL older than 3.5, falls back to `@noble/post-quantum`.
 *
 * Bun and Deno present a Node-shaped `process` and a `node:crypto`, but neither
 * imports an ML-DSA key: Bun's `createPublicKey` returns a key with no
 * `asymmetricKeyType` and its `verify` answers `false` for every signature. So
 * they are excluded up front.
 */

import { base64Decode } from "../internal/base64.js";
import {
  SELF_TEST_CONTEXT,
  SELF_TEST_MESSAGE,
  SELF_TEST_OTHER_CONTEXT,
  SELF_TEST_PUBLIC_KEY,
  SELF_TEST_SIGNATURE,
} from "./mlDsaSelfTest.js";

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
  if (!nodeHonoursMlDsaContext(proc.versions.node)) return undefined;
  if (typeof proc.getBuiltinModule !== "function") return undefined;
  const candidate = proc.getBuiltinModule("node:crypto") as Partial<NodeCrypto> | undefined;
  if (typeof candidate?.createPublicKey !== "function" || typeof candidate.verify !== "function") {
    return undefined;
  }
  return candidate as NodeCrypto;
}

const ML_DSA_87_KEY_TYPE = "ml-dsa-87";

/** The first Node release whose `crypto.verify` honours the ML-DSA `context` option. */
const MIN_NODE_MAJOR = 24;
const MIN_NODE_MINOR = 8;

/** Whether a `process.versions.node` string ("24.8.0") is at least 24.8. */
export function nodeHonoursMlDsaContext(version: string): boolean {
  const match = /^v?(\d+)\.(\d+)\./.exec(version);
  if (match === null) return false;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  return major > MIN_NODE_MAJOR || (major === MIN_NODE_MAJOR && minor >= MIN_NODE_MINOR);
}

function verifierFor(crypto: NodeCrypto): MlDsa87Verify {
  return (message, signature, publicKeySpki, context) => {
    const key = crypto.createPublicKey({ key: publicKeySpki, format: "der", type: "spki" });
    if (key.asymmetricKeyType !== ML_DSA_87_KEY_TYPE) return false;
    return crypto.verify(null, message, { key, context }, signature);
  };
}

/** Runs the known vector through `verify`: own context must pass, another must fail. */
function passesSelfTest(verify: MlDsa87Verify): boolean {
  const encoder = new TextEncoder();
  const key = base64Decode(SELF_TEST_PUBLIC_KEY);
  const signature = base64Decode(SELF_TEST_SIGNATURE);
  const message = encoder.encode(SELF_TEST_MESSAGE);
  try {
    return (
      verify(message, signature, key, encoder.encode(SELF_TEST_CONTEXT)) === true &&
      verify(message, signature, key, encoder.encode(SELF_TEST_OTHER_CONTEXT)) === false
    );
  } catch {
    return false;
  }
}

/**
 * This runtime's native ML-DSA-87 verifier, or `undefined` when there is none
 * this SDK can trust: not Node, a Node older than 24.8, a `node:crypto` that
 * cannot import the key, or one that fails the context self-test.
 */
export function loadNativeMlDsa87(): MlDsa87Verify | undefined {
  const crypto = nodeCrypto();
  if (crypto === undefined) return undefined;
  const verify = verifierFor(crypto);
  return passesSelfTest(verify) ? verify : undefined;
}
