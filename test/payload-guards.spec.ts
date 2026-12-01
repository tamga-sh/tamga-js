/**
 * The refusal paths of the signed-payload parsers: every one of these is a
 * *correctly signed* file or proof whose contents are unusable, so they can
 * only be reached after the signature has verified.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { describe, expect, it } from "vitest";

import { verifyAndDecryptLicenseFile } from "../src/checkout/licenseFile.js";
import { SigningKeySet } from "../src/checkout/keySet.js";
import { verifyAndDecryptMachineFile } from "../src/checkout/machineFile.js";
import { TamgaClient } from "../src/client.js";
import { CheckoutError, ProofError } from "../src/errors.js";
import { base64Encode } from "../src/internal/base64.js";
import { verifyOfflineProofV2 } from "../src/proof.js";
import {
  buildLicensePem,
  buildMachinePem,
  licensePayloadJsonWithAttributes,
  payloadJsonWithMeta,
  representativeLicensePayloadJson,
  representativeMachinePayloadJson,
} from "./helpers/checkoutFixtures.js";

const NOW = 1_767_225_600 + 3600;

async function licenseError(payloadJson: string): Promise<CheckoutError> {
  const { secretKey, publicKey } = ed25519.keygen();
  const pem = await buildLicensePem(payloadJson, secretKey);
  const error = await verifyAndDecryptLicenseFile(pem, publicKey, undefined, NOW).then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(CheckoutError);
  return error as CheckoutError;
}

describe("a correctly signed .lic with an unusable payload", () => {
  const withoutMeta = JSON.stringify({ data: JSON.parse(representativeLicensePayloadJson()).data });

  it.each([
    ["is not JSON", "this is not json", /invalid JSON/],
    ["has no data member", JSON.stringify({ meta: { iat: 1 } }), /expected \{"data"/],
    ["has no meta claims (a pre-v2 file)", withoutMeta, /pre-v2/],
    ["has a data member that is not an object", JSON.stringify({ data: [1], meta: { iat: 1 } }), /not a License object/],
    ["has data without attributes", JSON.stringify({ data: { id: "x" }, meta: { iat: 1 } }), /no 'attributes'/],
  ])("%s", async (_label, payload, message) => {
    const error = await licenseError(payload);
    expect(error.kind).toBe("invalid-json");
    expect(error.message).toMatch(message);
    expect(error.result).toBeUndefined();
  });

  it("refuses a non-numeric iat", async () => {
    const error = await licenseError(payloadJsonWithMeta(representativeLicensePayloadJson(), { iat: "yesterday" }));
    expect(error.kind).toBe("invalid-json");
    expect(error.message).toContain("iat");
  });

  it("refuses a license expiry that is not a timestamp", async () => {
    const error = await licenseError(licensePayloadJsonWithAttributes({ expiry: "someday" }));
    expect(error.kind).toBe("invalid-json");
    expect(error.message).toContain("expiry");
  });

  it("ignores a null expiry (a perpetual license)", async () => {
    const { secretKey, publicKey } = ed25519.keygen();
    const pem = await buildLicensePem(licensePayloadJsonWithAttributes({ expiry: null }), secretKey);
    await expect(verifyAndDecryptLicenseFile(pem, publicKey, undefined, NOW)).resolves.toBeDefined();
  });
});

describe("a correctly signed .mach with an unusable payload", () => {
  it("refuses a payload with no data member", async () => {
    const { pem, publicKey } = await buildMachinePem("ED25519_SIGN", JSON.stringify({ meta: { iat: 1 } }));
    await expect(verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, undefined, NOW)).rejects.toMatchObject({
      kind: "invalid-json",
    });
  });

  it("verifies the representative machine payload", async () => {
    const { pem, publicKey } = await buildMachinePem("ED25519_SIGN", representativeMachinePayloadJson());
    await expect(verifyAndDecryptMachineFile(pem, "ED25519_SIGN", publicKey, undefined, NOW)).resolves.toBeDefined();
  });
});

describe("a correctly signed offline proof v2 with an unusable payload", () => {
  const seed = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
  const keySet = SigningKeySet.fromPublicKeys([base64Encode(ed25519.getPublicKey(seed))]);
  const b64url = (bytes: Uint8Array) =>
    Buffer.from(bytes).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const sign = (segment: string) => b64url(ed25519.sign(new TextEncoder().encode(segment), seed));
  const proofOf = (payload: unknown) => {
    const segment = b64url(new TextEncoder().encode(typeof payload === "string" ? payload : JSON.stringify(payload)));
    return `v2.${segment}.${sign(segment)}`;
  };
  const good = {
    v: 2,
    iat: NOW,
    kid: "k",
    account: { id: "a" },
    license: { id: "l", policy_id: "p", product_id: "pr", status: "ACTIVE", expiry: null, suspended: false },
    machine: { id: "m", fingerprint: "f" },
    dataset: {},
  };
  const expected = { accountId: "a", machineId: "m", fingerprint: "f", maxAge: "unlimited" as const, now: NOW };

  function failure(proof: string): ProofError {
    try {
      verifyOfflineProofV2(proof, keySet, expected);
    } catch (error) {
      expect(error).toBeInstanceOf(ProofError);
      return error as ProofError;
    }
    throw new Error("expected the proof to be refused");
  }

  it("accepts the well-formed payload (the helper is faithful)", () => {
    expect(verifyOfflineProofV2(proofOf(good), keySet, expected).payload.license.expiry).toBeNull();
  });

  it.each([
    ["is not JSON", "not json", /not valid JSON/],
    ["is not an object", [1], /not an object/],
    ["has another version", { ...good, v: 3 }, /unsupported proof version/],
    ["has a non-numeric iat", { ...good, iat: "x" }, /'iat'/],
    ["lacks a section", { ...good, machine: undefined }, /section is missing/],
    ["has a non-boolean suspended", { ...good, license: { ...good.license, suspended: "no" } }, /suspended/],
    ["has a malformed expiry", { ...good, license: { ...good.license, expiry: 5 } }, /expiry/],
    ["lacks a string id", { ...good, account: { id: 1 } }, /'id' is not a string/],
  ])("refuses a payload that %s", (_label, payload, message) => {
    const error = failure(proofOf(payload));
    expect(error.kind).toBe("invalid-payload");
    expect(error.message).toMatch(message);
  });

  it("refuses a signature segment that is not base64url", () => {
    expect(failure("v2.abc.%%%").kind).toBe("invalid-base64");
  });

  it("refuses a correctly signed payload segment that is not base64url", () => {
    // Signed over the literal segment, so it is the decode — after the
    // signature — that refuses it.
    expect(failure(`v2.%%%.${sign("%%%")}`).kind).toBe("invalid-base64");
  });

  it("refuses a signature segment that cannot decode", () => {
    // A single character is not a whole number of bits: `base64Decode` rejects it.
    const segment = b64url(new TextEncoder().encode(JSON.stringify(good)));
    expect(failure(`v2.${segment}.A`).kind).toBe("invalid-base64");
  });
});

describe("how a client renders itself", () => {
  it("renders the same redacted summary under the Node and Deno inspect hooks", () => {
    const client = new TamgaClient({
      accountId: "acct_1",
      baseUrl: "https://api.tamga.sh",
      auth: { kind: "license", key: "SECRET-KEY" },
    });
    const node = (client as unknown as Record<symbol, () => unknown>)[Symbol.for("nodejs.util.inspect.custom")]?.();
    const deno = (client as unknown as Record<symbol, () => unknown>)[Symbol.for("Deno.customInspect")]?.();
    expect(deno).toEqual(node);
    expect(JSON.stringify(deno)).not.toContain("SECRET-KEY");
    expect(JSON.stringify(deno)).toContain("acct_1");
  });

  it("renders a client with no auth", () => {
    const client = new TamgaClient({ accountId: "acct_1", baseUrl: "https://api.tamga.sh" });
    expect(client.toJSON()).toEqual({ accountId: "acct_1", baseUrl: "https://api.tamga.sh" });
  });
});

describe("small guards", () => {
  it("compares strings of different lengths as unequal, in either direction", async () => {
    const { constantTimeEqual } = await import("../src/checkout/claims.js");
    expect(constantTimeEqual("abc", "abcd")).toBe(false);
    expect(constantTimeEqual("abcd", "abc")).toBe(false);
    expect(constantTimeEqual("abc", "abc")).toBe(true);
    expect(constantTimeEqual("", "")).toBe(true);
    expect(constantTimeEqual("abc", "abd")).toBe(false);
  });

  it("describes a rollback failure whatever was thrown", async () => {
    const { ActivationRollbackError } = await import("../src/errors.js");
    const fromError = new ActivationRollbackError("m-1", { code: "SUSPENDED", detail: "d" }, new Error("boom"));
    const fromString = new ActivationRollbackError("m-1", { code: "SUSPENDED", detail: "d" }, "plain string");
    expect(fromError.message).toContain("boom");
    expect(fromString.message).toContain("plain string");
    expect(fromString.rollbackError).toBe("plain string");
  });
});
