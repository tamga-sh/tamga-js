/**
 * The ML-DSA-87 verifier itself: the key and signature shape checks, the
 * context allowlist, both implementations (Node's own and the
 * `@noble/post-quantum` fallback that Deno, Bun and browsers use) and how the
 * native one is detected.
 */

import * as nodeCrypto from "node:crypto";

import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  isMlDsa87Spki,
  ML_DSA_87_PUBLIC_KEY_LENGTH,
  ML_DSA_87_SIGNATURE_LENGTH,
  ML_DSA_87_SPKI_LENGTH,
  ML_DSA_87_SPKI_PREFIX,
  mlDsa87Implementation,
  SIGNING_CONTEXTS,
  verifyMlDsa87,
  verifyMlDsa87WithNoble,
  type SigningContext,
} from "../src/crypto/mlDsa.js";
import { loadNativeMlDsa87, nodeHonoursMlDsaContext } from "../src/crypto/mlDsaNative.js";
import {
  SELF_TEST_CONTEXT,
  SELF_TEST_MESSAGE,
  SELF_TEST_OTHER_CONTEXT,
  SELF_TEST_PUBLIC_KEY,
  SELF_TEST_SIGNATURE,
} from "../src/crypto/mlDsaSelfTest.js";
import { loadNativeMlDsa87 as loadBrowserNative } from "../src/crypto/mlDsaNative.browser.js";
import * as sdk from "../src/index.js";
import { b64, CONTEXT, fixedKey, sign, vectorKey } from "./helpers/mlDsa.js";

const KEY = fixedKey("ml-dsa unit");
const OTHER = fixedKey("ml-dsa unit: other");
const MESSAGE = new TextEncoder().encode("eyJkYXRhIjp7fX0=");
const SIGNATURE = sign(MESSAGE, KEY.secretKey, CONTEXT.licenseFile);
const verifiers = [
  ["the default verifier", verifyMlDsa87],
  ["the noble fallback", verifyMlDsa87WithNoble],
] as const;

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("constants", () => {
  it("are the FIPS 204 ML-DSA-87 sizes and the id-ml-dsa-87 SPKI prefix", () => {
    expect(ML_DSA_87_PUBLIC_KEY_LENGTH).toBe(2592);
    expect(ML_DSA_87_SPKI_LENGTH).toBe(2614);
    expect(ML_DSA_87_SIGNATURE_LENGTH).toBe(4627);
    expect(Buffer.from(ML_DSA_87_SPKI_PREFIX).toString("hex")).toBe("30820a32300b060960864801650304031303820a2100");
  });

  it("names the five context strings, frozen", () => {
    expect(SIGNING_CONTEXTS).toEqual({
      licenseFile: "tamga/license-file/v1",
      machineFile: "tamga/machine-file/v1",
      offlineProof: "tamga/offline-proof/v3",
      validationResponse: "tamga/validation-response/v1",
      offlineBundle: "tamga/offline-bundle/v1",
    });
    expect(Object.isFrozen(SIGNING_CONTEXTS)).toBe(true);
  });

  it("are exported from the package entry point", () => {
    expect(sdk.SIGNING_CONTEXTS).toBe(SIGNING_CONTEXTS);
    expect(sdk.verifyMlDsa87).toBe(verifyMlDsa87);
    expect(sdk.isMlDsa87Spki).toBe(isMlDsa87Spki);
    expect(sdk.ML_DSA_87_SIGNATURE_LENGTH).toBe(4627);
    expect(sdk.ML_DSA_87_SPKI_LENGTH).toBe(2614);
    expect(sdk.mlDsa87Implementation()).toBe("native");
  });
});

describe("isMlDsa87Spki", () => {
  it("accepts a generated key and the vector key", () => {
    expect(isMlDsa87Spki(KEY.spki)).toBe(true);
    expect(isMlDsa87Spki(b64(vectorKey().spkiBase64))).toBe(true);
  });

  it.each([
    ["the raw 2592-byte key", () => KEY.spki.subarray(22)],
    ["one byte short", () => KEY.spki.subarray(0, 2613)],
    ["one byte long", () => Uint8Array.from([...KEY.spki, 0])],
    [
      "the ML-DSA-65 OID",
      () => {
        const copy = Uint8Array.from(KEY.spki);
        copy[16] = 0x12;
        return copy;
      },
    ],
    [
      "a wrong outer length",
      () => {
        const copy = Uint8Array.from(KEY.spki);
        copy[3] = 0x33;
        return copy;
      },
    ],
    ["an empty array", () => new Uint8Array()],
  ])("refuses %s", (_label, make) => {
    expect(isMlDsa87Spki(make())).toBe(false);
  });

  it("refuses something that is not a Uint8Array", () => {
    expect(isMlDsa87Spki(Array.from(KEY.spki) as unknown as Uint8Array)).toBe(false);
  });
});

describe.each(verifiers)("%s", (_name, verify) => {
  it("accepts a signature under its own context", () => {
    expect(verify(MESSAGE, SIGNATURE, KEY.spki, SIGNING_CONTEXTS.licenseFile)).toBe(true);
  });

  it("refuses the same signature under every other context", () => {
    for (const context of [
      SIGNING_CONTEXTS.machineFile,
      SIGNING_CONTEXTS.offlineProof,
      SIGNING_CONTEXTS.validationResponse,
      SIGNING_CONTEXTS.offlineBundle,
    ]) {
      expect(verify(MESSAGE, SIGNATURE, KEY.spki, context)).toBe(false);
    }
  });

  it("refuses a signature made with an empty context", () => {
    const empty = sign(MESSAGE, KEY.secretKey, new Uint8Array());
    expect(verify(MESSAGE, empty, KEY.spki, SIGNING_CONTEXTS.licenseFile)).toBe(false);
  });

  it("refuses a context outside the five, even with the matching signature", () => {
    const foreign = sign(MESSAGE, KEY.secretKey, new TextEncoder().encode("tamga/other/v1"));
    expect(verify(MESSAGE, foreign, KEY.spki, "tamga/other/v1" as SigningContext)).toBe(false);
    expect(verify(MESSAGE, SIGNATURE, KEY.spki, "" as SigningContext)).toBe(false);
    expect(verify(MESSAGE, SIGNATURE, KEY.spki, undefined as unknown as SigningContext)).toBe(false);
  });

  it("refuses another key, a changed message and a changed signature", () => {
    expect(verify(MESSAGE, SIGNATURE, OTHER.spki, SIGNING_CONTEXTS.licenseFile)).toBe(false);
    const message = Uint8Array.from(MESSAGE);
    message[0] = (message[0] ?? 0) ^ 1;
    expect(verify(message, SIGNATURE, KEY.spki, SIGNING_CONTEXTS.licenseFile)).toBe(false);
    const signature = Uint8Array.from(SIGNATURE);
    signature[100] = (signature[100] ?? 0) ^ 1;
    expect(verify(MESSAGE, signature, KEY.spki, SIGNING_CONTEXTS.licenseFile)).toBe(false);
  });

  it("refuses malformed inputs without throwing", () => {
    expect(verify(MESSAGE, SIGNATURE.subarray(0, 4626), KEY.spki, SIGNING_CONTEXTS.licenseFile)).toBe(false);
    expect(verify(MESSAGE, new Uint8Array(4627), KEY.spki, SIGNING_CONTEXTS.licenseFile)).toBe(false);
    expect(verify(MESSAGE, SIGNATURE, KEY.spki.subarray(22), SIGNING_CONTEXTS.licenseFile)).toBe(false);
    expect(verify("text" as unknown as Uint8Array, SIGNATURE, KEY.spki, SIGNING_CONTEXTS.licenseFile)).toBe(false);
    expect(verify(MESSAGE, Array.from(SIGNATURE) as unknown as Uint8Array, KEY.spki, SIGNING_CONTEXTS.licenseFile)).toBe(
      false,
    );
  });

  it("does not accept the context string prepended to the message", () => {
    const prepended = new Uint8Array([...new TextEncoder().encode(SIGNING_CONTEXTS.licenseFile), ...MESSAGE]);
    const signedEmpty = sign(prepended, KEY.secretKey, new Uint8Array());
    expect(verify(prepended, signedEmpty, KEY.spki, SIGNING_CONTEXTS.licenseFile)).toBe(false);
    expect(verify(MESSAGE, signedEmpty, KEY.spki, SIGNING_CONTEXTS.licenseFile)).toBe(false);
  });
});

describe("implementation choice", () => {
  it("is Node's own verifier on this Node", () => {
    expect(mlDsa87Implementation()).toBe("native");
  });

  it("the browser build has no native verifier", () => {
    expect(loadBrowserNative()).toBeUndefined();
  });

  /** Runs `body` with `globalThis.process` replaced, restoring it afterwards. */
  function withProcess<T>(process: unknown, body: () => T): T {
    const real = globalThis.process;
    vi.stubGlobal("process", process);
    try {
      return body();
    } finally {
      vi.stubGlobal("process", real);
    }
  }

  /** A Node-shaped process whose `node:crypto` is `crypto`. */
  function nodeProcess(version: string, crypto: unknown): unknown {
    return { versions: { node: version }, getBuiltinModule: () => crypto };
  }

  /** Node's real `createPublicKey`, with `verify` replaced. */
  function cryptoWithVerify(verify: (...args: Parameters<typeof nodeCrypto.verify>) => boolean): unknown {
    return { createPublicKey: nodeCrypto.createPublicKey, verify };
  }

  it.each([
    ["no process", undefined],
    ["a process with no Node version", { versions: {} }],
    ["Bun", { versions: { node: "24.3.0", bun: "1.3.13" }, getBuiltinModule: () => nodeCrypto }],
    ["Deno", { versions: { node: "24.2.0", deno: "2.5.0" }, getBuiltinModule: () => nodeCrypto }],
    ["a Node without getBuiltinModule", { versions: { node: "24.8.0" } }],
    ["a node:crypto without verify", nodeProcess("24.8.0", { createPublicKey() {} })],
    ["Node 24.7, even with a node:crypto that works", nodeProcess("24.7.0", nodeCrypto)],
    ["Node 24.6, even with a node:crypto that works", nodeProcess("24.6.0", nodeCrypto)],
    ["an unparseable Node version", nodeProcess("next", nodeCrypto)],
  ])("finds none with %s", (_label, process) => {
    expect(withProcess(process, () => loadNativeMlDsa87())).toBeUndefined();
  });

  it("finds one on Node 24.8 with a node:crypto that honours the context", () => {
    const native = withProcess(nodeProcess("24.8.0", nodeCrypto), () => loadNativeMlDsa87());
    expect(native).toBeDefined();
    const context = new TextEncoder().encode(CONTEXT.licenseFile);
    expect(native?.(MESSAGE, SIGNATURE, KEY.spki, context)).toBe(true);
    expect(native?.(MESSAGE, SIGNATURE, KEY.spki, new TextEncoder().encode(CONTEXT.machineFile))).toBe(false);
  });

  it("finds none when node:crypto verifies but ignores the context (Node 24.6 and 24.7)", () => {
    const ignoresContext = cryptoWithVerify((algorithm, data, key, signature) =>
      nodeCrypto.verify(algorithm, data, (key as { key: nodeCrypto.KeyObject }).key, signature),
    );
    expect(withProcess(nodeProcess("24.8.0", ignoresContext), () => loadNativeMlDsa87())).toBeUndefined();
  });

  it("finds none when node:crypto accepts every signature", () => {
    const process = nodeProcess("24.8.0", cryptoWithVerify(() => true));
    expect(withProcess(process, () => loadNativeMlDsa87())).toBeUndefined();
  });

  it("finds none when node:crypto throws while verifying", () => {
    const throws = cryptoWithVerify(() => {
      throw new Error("unsupported");
    });
    expect(withProcess(nodeProcess("24.8.0", throws), () => loadNativeMlDsa87())).toBeUndefined();
  });

  it("finds none when node:crypto imports the key as something other than ML-DSA-87", () => {
    const crypto = { createPublicKey: () => ({ asymmetricKeyType: undefined }), verify: () => true };
    expect(withProcess(nodeProcess("24.8.0", crypto), () => loadNativeMlDsa87())).toBeUndefined();
  });

  it("finds none when node:crypto cannot import the key at all (an OpenSSL before 3.5)", () => {
    const crypto = {
      createPublicKey: () => {
        throw new Error("unsupported key type");
      },
      verify: () => true,
    };
    expect(withProcess(nodeProcess("24.8.0", crypto), () => loadNativeMlDsa87())).toBeUndefined();
  });

  it("selects noble when the native verifier ignores the context", async () => {
    const ignoresContext = cryptoWithVerify((algorithm, data, key, signature) =>
      nodeCrypto.verify(algorithm, data, (key as { key: nodeCrypto.KeyObject }).key, signature),
    );
    vi.resetModules();
    const fresh = await import("../src/crypto/mlDsa.js");
    const choice = withProcess(nodeProcess("24.8.0", ignoresContext), () => fresh.mlDsa87Implementation());
    expect(choice).toBe("noble");
    expect(fresh.verifyMlDsa87(MESSAGE, SIGNATURE, KEY.spki, SIGNING_CONTEXTS.licenseFile)).toBe(true);
    expect(fresh.verifyMlDsa87(MESSAGE, SIGNATURE, KEY.spki, SIGNING_CONTEXTS.machineFile)).toBe(false);
  });

  it("selects noble on Node 24.7", async () => {
    vi.resetModules();
    const fresh = await import("../src/crypto/mlDsa.js");
    expect(withProcess(nodeProcess("24.7.0", nodeCrypto), () => fresh.mlDsa87Implementation())).toBe("noble");
  });

  it("passes the context to node:crypto and checks the key type of every key it imports", () => {
    const seen: string[] = [];
    const imported: { keyType?: string } = {};
    const crypto = {
      createPublicKey: (input: Parameters<typeof nodeCrypto.createPublicKey>[0]) => {
        const key = nodeCrypto.createPublicKey(input);
        return imported.keyType === undefined ? key : { asymmetricKeyType: imported.keyType };
      },
      verify: (...args: Parameters<typeof nodeCrypto.verify>) => {
        seen.push(new TextDecoder().decode((args[2] as { context: Uint8Array }).context));
        return nodeCrypto.verify(...args);
      },
    };
    const native = withProcess(nodeProcess("24.8.0", crypto), () => loadNativeMlDsa87());
    expect(native).toBeDefined();
    seen.length = 0;
    const context = new TextEncoder().encode(CONTEXT.licenseFile);
    expect(native?.(MESSAGE, SIGNATURE, KEY.spki, context)).toBe(true);
    expect(seen).toEqual([CONTEXT.licenseFile]);
    imported.keyType = "ml-dsa-65";
    expect(native?.(MESSAGE, SIGNATURE, KEY.spki, context)).toBe(false);
  });
});

describe("nodeHonoursMlDsaContext", () => {
  it.each([
    ["24.8.0", true],
    ["24.15.0", true],
    ["25.0.0", true],
    ["v26.1.2", true],
    ["24.7.9", false],
    ["24.6.0", false],
    ["23.99.0", false],
    ["22.20.0", false],
    ["24", false],
    ["", false],
  ])("%s → %s", (version, expected) => {
    expect(nodeHonoursMlDsaContext(version)).toBe(expected);
  });
});

describe("the native self-test vector", () => {
  const key = b64(SELF_TEST_PUBLIC_KEY);
  const signature = b64(SELF_TEST_SIGNATURE);
  const message = new TextEncoder().encode(SELF_TEST_MESSAGE);
  const own = new TextEncoder().encode(SELF_TEST_CONTEXT);
  const other = new TextEncoder().encode(SELF_TEST_OTHER_CONTEXT);

  it("has the ML-DSA-87 shapes", () => {
    expect(isMlDsa87Spki(key)).toBe(true);
    expect(signature).toHaveLength(ML_DSA_87_SIGNATURE_LENGTH);
  });

  it("verifies under its own context and not the other with OpenSSL", () => {
    const publicKey = nodeCrypto.createPublicKey({ key: Buffer.from(key), format: "der", type: "spki" });
    expect(nodeCrypto.verify(null, message, { key: publicKey, context: own }, signature)).toBe(true);
    expect(nodeCrypto.verify(null, message, { key: publicKey, context: other }, signature)).toBe(false);
  });

  it("verifies under its own context and not the other with noble", () => {
    const raw = key.subarray(ML_DSA_87_SPKI_PREFIX.length);
    expect(ml_dsa87.verify(signature, message, raw, { context: own })).toBe(true);
    expect(ml_dsa87.verify(signature, message, raw, { context: other })).toBe(false);
  });
});
