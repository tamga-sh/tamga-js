/** Offline proof v3, against the shared conformance vectors. */

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { SigningKeySet } from "../src/checkout/keySet.js";
import { ProofError } from "../src/errors.js";
import { verifyOfflineProofV3, type OfflineProofV3Expectations } from "../src/proof.js";
import { CONTEXT, newKey, sign, vectorKey } from "./helpers/mlDsa.js";

interface ProofVectors {
  public_key_b64: string;
  kid: string;
  expected: {
    account_id: string;
    machine_id: string;
    fingerprint: string;
    license_id: string;
    product_id: string;
    dataset: Record<string, unknown>;
  };
  cases: Array<{ name: string; payload_json: string | null; proof: string; expect: string }>;
}

const VECTORS = JSON.parse(
  readFileSync(new URL("./fixtures/ml-dsa/offline-proof-v3.json", import.meta.url), "utf8"),
) as ProofVectors;
const KEY_SET = SigningKeySet.fromPublicKeys([VECTORS.public_key_b64]);
const IAT = 1_764_460_800;

function proofOf(name: string): string {
  const found = VECTORS.cases.find((c) => c.name === name);
  if (found === undefined) throw new Error(`no vector ${name}`);
  return found.proof;
}

function expectations(overrides: Partial<OfflineProofV3Expectations> = {}): OfflineProofV3Expectations {
  const e = VECTORS.expected;
  return {
    accountId: e.account_id,
    machineId: e.machine_id,
    fingerprint: e.fingerprint,
    maxAge: 86_400,
    licenseId: e.license_id,
    productId: e.product_id,
    dataset: e.dataset,
    now: IAT + 3600,
    ...overrides,
  };
}

function failure(run: () => unknown): ProofError {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(ProofError);
    return error as ProofError;
  }
  throw new Error("expected the proof to be refused");
}

describe("offline-proof-v3 vectors", () => {
  it("has all seven cases", () => {
    expect(VECTORS.cases).toHaveLength(7);
  });

  it("valid: OK at iat+3600 with max_age 86400, and exposes the payload", () => {
    const verified = verifyOfflineProofV3(proofOf("valid"), KEY_SET, expectations());
    expect(verified.payload.v).toBe(3);
    expect(verified.payload.kid).toBe(VECTORS.kid);
    expect(verified.payload.license.product_id).toBe(VECTORS.expected.product_id);
    expect(verified.raw).toBe(VECTORS.cases[0]?.payload_json);
  });

  it("too_old: PROOF_TOO_OLD at now=1764460800 with max_age=86400", () => {
    expect(failure(() => verifyOfflineProofV3(proofOf("too_old"), KEY_SET, expectations({ now: IAT }))).code).toBe(
      "PROOF_TOO_OLD",
    );
  });

  it("issued_in_future: PROOF_NOT_YET_VALID at now=1764460800 (60 s tolerance)", () => {
    expect(
      failure(() => verifyOfflineProofV3(proofOf("issued_in_future"), KEY_SET, expectations({ now: IAT }))).code,
    ).toBe("PROOF_NOT_YET_VALID");
  });

  it("other_product: PRODUCT_MISMATCH with the expected product", () => {
    expect(failure(() => verifyOfflineProofV3(proofOf("other_product"), KEY_SET, expectations())).code).toBe(
      "PRODUCT_MISMATCH",
    );
  });

  it("suspended_licence: LICENSE_SUSPENDED", () => {
    expect(failure(() => verifyOfflineProofV3(proofOf("suspended_licence"), KEY_SET, expectations())).code).toBe(
      "LICENSE_SUSPENDED",
    );
  });

  it("signed_by_unknown_key: SIGNATURE_INVALID", () => {
    expect(failure(() => verifyOfflineProofV3(proofOf("signed_by_unknown_key"), KEY_SET, expectations())).code).toBe(
      "SIGNATURE_INVALID",
    );
  });

  it("payload_swapped_signature_kept: SIGNATURE_INVALID, before anything is decoded", () => {
    expect(
      failure(() => verifyOfflineProofV3(proofOf("payload_swapped_signature_kept"), KEY_SET, expectations())).code,
    ).toBe("SIGNATURE_INVALID");
  });
});

describe("checks beyond the vectors", () => {
  it("verifies with a key the published set marks retired", () => {
    // Only signed validation responses skip retired keys; a proof can predate
    // the rotation.
    const keySet = SigningKeySet.fromResources([
      {
        id: VECTORS.kid,
        type: "signing-keys",
        attributes: {
          algorithm: "ml_dsa_87",
          publicKey: VECTORS.public_key_b64,
          status: "retired",
          created: "2026-01-01T00:00:00Z",
        },
      },
    ]);
    expect(keySet.isRetired(VECTORS.kid)).toBe(true);
    expect(verifyOfflineProofV3(proofOf("valid"), keySet, expectations()).payload.v).toBe(3);
  });

  it("lists the set's kids when no key verifies", () => {
    const other = SigningKeySet.fromPublicKeys([newKey().spkiBase64]);
    const error = failure(() => verifyOfflineProofV3(proofOf("valid"), other, expectations()));
    expect(error.kind).toBe("signature-invalid");
    expect(error.message).toContain(other.keyIds[0]);
  });

  it("refuses another account, machine or fingerprint", () => {
    const proof = proofOf("valid");
    // Account, machine, fingerprint and dataset all report PROOF_MISMATCH.
    for (const wrong of [{ accountId: "other" }, { machineId: "other" }, { fingerprint: "other" }]) {
      expect(failure(() => verifyOfflineProofV3(proof, KEY_SET, expectations(wrong))).code).toBe("PROOF_MISMATCH");
    }
  });

  it("refuses another license, and a replayed dataset (the verifier nonce)", () => {
    const proof = proofOf("valid");
    expect(failure(() => verifyOfflineProofV3(proof, KEY_SET, expectations({ licenseId: "other" }))).code).toBe(
      "LICENSE_MISMATCH",
    );
    expect(
      failure(() => verifyOfflineProofV3(proof, KEY_SET, expectations({ dataset: { nonce: "fresh" } }))).code,
    ).toBe("PROOF_MISMATCH");
  });

  it("accepts maxAge 'unlimited' for an old proof, and treats license/product/dataset as optional", () => {
    const { licenseId: _l, productId: _p, dataset: _d, ...bare } = expectations({
      maxAge: "unlimited",
      now: IAT + 10 * 86_400,
    });
    expect(verifyOfflineProofV3(proofOf("valid"), KEY_SET, bare).payload.iat).toBe(IAT);
  });

  it("reads the system clock when no now is given (an unlimited maxAge keeps the 2025 vector valid)", () => {
    const { now: _now, ...noClock } = expectations({ maxAge: "unlimited" });
    expect(verifyOfflineProofV3(proofOf("valid"), KEY_SET, noClock).payload.iat).toBe(IAT);
  });

  it("refuses a malformed proof string", () => {
    expect(failure(() => verifyOfflineProofV3("v1x0.abc", KEY_SET, expectations())).kind).toBe("malformed-proof");
    expect(failure(() => verifyOfflineProofV3("v2.onlyonesegment", KEY_SET, expectations())).kind).toBe(
      "malformed-proof",
    );
    expect(failure(() => verifyOfflineProofV3("v3.a.b.c", KEY_SET, expectations())).kind).toBe("malformed-proof");
  });

  it("refuses a v2. proof (Ed25519 era) and a v1x0. proof (RSA era) by prefix", () => {
    const [, payload, signature] = proofOf("valid").split(".") as [string, string, string];
    expect(failure(() => verifyOfflineProofV3(`v2.${payload}.${signature}`, KEY_SET, expectations())).kind).toBe(
      "malformed-proof",
    );
    expect(failure(() => verifyOfflineProofV3("v1x0.AAAA", KEY_SET, expectations())).kind).toBe("malformed-proof");
  });
});

describe("signature shape and context", () => {
  const key = vectorKey();
  const payload = Buffer.from(VECTORS.cases[0]?.payload_json ?? "", "utf8").toString("base64url");
  const mint = (signature: Uint8Array): string => `v3.${payload}.${Buffer.from(signature).toString("base64url")}`;
  const message = new TextEncoder().encode(payload);

  it("accepts a proof freshly signed with the vector key (the minting helper is sound)", () => {
    expect(verifyOfflineProofV3(mint(sign(message, key.secretKey, CONTEXT.offlineProof)), KEY_SET, expectations()).payload.v).toBe(3);
  });

  it("refuses 4626 and 4628 byte signatures", () => {
    const raw = sign(message, key.secretKey, CONTEXT.offlineProof);
    for (const signature of [raw.slice(0, 4626), Uint8Array.from([...raw, 0])]) {
      expect(failure(() => verifyOfflineProofV3(mint(signature), KEY_SET, expectations())).kind).toBe(
        "malformed-proof",
      );
    }
  });

  it("refuses a signature by a key the set does not hold", () => {
    expect(
      failure(() => verifyOfflineProofV3(mint(sign(message, newKey().secretKey, CONTEXT.offlineProof)), KEY_SET, expectations())).code,
    ).toBe("SIGNATURE_INVALID");
  });

  it.each([CONTEXT.licenseFile, CONTEXT.machineFile, CONTEXT.validationResponse])(
    "refuses the vector key's signature under the %s context",
    (context) => {
      expect(failure(() => verifyOfflineProofV3(mint(sign(message, key.secretKey, context)), KEY_SET, expectations())).code).toBe(
        "SIGNATURE_INVALID",
      );
    },
  );

  it("refuses the vector key's signature with an empty context", () => {
    expect(
      failure(() => verifyOfflineProofV3(mint(sign(message, key.secretKey, new Uint8Array())), KEY_SET, expectations())).code,
    ).toBe("SIGNATURE_INVALID");
  });
});
