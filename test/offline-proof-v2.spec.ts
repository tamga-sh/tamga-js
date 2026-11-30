/** A6: offline proof v2, against the shared golden vectors. */

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { SigningKeySet } from "../src/checkout/keySet.js";
import { ProofError } from "../src/errors.js";
import { verifyOfflineProofV2, type OfflineProofV2Expectations } from "../src/proof.js";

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
  readFileSync(new URL("./fixtures/security-hardening/offline-proof-v2.json", import.meta.url), "utf8"),
) as ProofVectors;
const KEY_SET = SigningKeySet.fromPublicKeys([VECTORS.public_key_b64]);
const IAT = 1_764_460_800;

function proofOf(name: string): string {
  const found = VECTORS.cases.find((c) => c.name === name);
  if (found === undefined) throw new Error(`no vector ${name}`);
  return found.proof;
}

function expectations(overrides: Partial<OfflineProofV2Expectations> = {}): OfflineProofV2Expectations {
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

describe("offline-proof-v2 vectors", () => {
  it("has all seven cases", () => {
    expect(VECTORS.cases).toHaveLength(7);
  });

  it("valid: OK at iat+3600 with max_age 86400, and exposes the payload", () => {
    const verified = verifyOfflineProofV2(proofOf("valid"), KEY_SET, expectations());
    expect(verified.payload.v).toBe(2);
    expect(verified.payload.kid).toBe(VECTORS.kid);
    expect(verified.payload.license.product_id).toBe(VECTORS.expected.product_id);
    expect(verified.raw).toBe(VECTORS.cases[0]?.payload_json);
  });

  it("too_old: PROOF_TOO_OLD at now=1764460800 with max_age=86400", () => {
    expect(failure(() => verifyOfflineProofV2(proofOf("too_old"), KEY_SET, expectations({ now: IAT }))).code).toBe(
      "PROOF_TOO_OLD",
    );
  });

  it("issued_in_future: PROOF_NOT_YET_VALID at now=1764460800 (60 s tolerance)", () => {
    expect(
      failure(() => verifyOfflineProofV2(proofOf("issued_in_future"), KEY_SET, expectations({ now: IAT }))).code,
    ).toBe("PROOF_NOT_YET_VALID");
  });

  it("other_product: PRODUCT_MISMATCH with the expected product", () => {
    expect(failure(() => verifyOfflineProofV2(proofOf("other_product"), KEY_SET, expectations())).code).toBe(
      "PRODUCT_MISMATCH",
    );
  });

  it("suspended_licence: LICENSE_SUSPENDED", () => {
    expect(failure(() => verifyOfflineProofV2(proofOf("suspended_licence"), KEY_SET, expectations())).code).toBe(
      "LICENSE_SUSPENDED",
    );
  });

  it("signed_by_unknown_key: SIGNATURE_INVALID", () => {
    expect(failure(() => verifyOfflineProofV2(proofOf("signed_by_unknown_key"), KEY_SET, expectations())).code).toBe(
      "SIGNATURE_INVALID",
    );
  });

  it("payload_swapped_signature_kept: SIGNATURE_INVALID, before anything is decoded", () => {
    expect(
      failure(() => verifyOfflineProofV2(proofOf("payload_swapped_signature_kept"), KEY_SET, expectations())).code,
    ).toBe("SIGNATURE_INVALID");
  });
});

describe("checks beyond the vectors", () => {
  it("refuses another account, machine or fingerprint", () => {
    const proof = proofOf("valid");
    // Account, machine, fingerprint and dataset all report PROOF_MISMATCH.
    for (const wrong of [{ accountId: "other" }, { machineId: "other" }, { fingerprint: "other" }]) {
      expect(failure(() => verifyOfflineProofV2(proof, KEY_SET, expectations(wrong))).code).toBe("PROOF_MISMATCH");
    }
  });

  it("refuses another license, and a replayed dataset (the verifier nonce)", () => {
    const proof = proofOf("valid");
    expect(failure(() => verifyOfflineProofV2(proof, KEY_SET, expectations({ licenseId: "other" }))).code).toBe(
      "LICENSE_MISMATCH",
    );
    expect(
      failure(() => verifyOfflineProofV2(proof, KEY_SET, expectations({ dataset: { nonce: "fresh" } }))).code,
    ).toBe("PROOF_MISMATCH");
  });

  it("accepts maxAge 'unlimited' for an old proof, and treats license/product/dataset as optional", () => {
    const { licenseId: _l, productId: _p, dataset: _d, ...bare } = expectations({
      maxAge: "unlimited",
      now: IAT + 10 * 86_400,
    });
    expect(verifyOfflineProofV2(proofOf("valid"), KEY_SET, bare).payload.iat).toBe(IAT);
  });

  it("reads the system clock when no now is given (an unlimited maxAge keeps the 2025 vector valid)", () => {
    const { now: _now, ...noClock } = expectations({ maxAge: "unlimited" });
    expect(verifyOfflineProofV2(proofOf("valid"), KEY_SET, noClock).payload.iat).toBe(IAT);
  });

  it("refuses a malformed proof string", () => {
    expect(failure(() => verifyOfflineProofV2("v1x0.abc", KEY_SET, expectations())).kind).toBe("malformed-proof");
    expect(failure(() => verifyOfflineProofV2("v2.onlyonesegment", KEY_SET, expectations())).kind).toBe(
      "malformed-proof",
    );
    expect(failure(() => verifyOfflineProofV2("v2.a.b.c", KEY_SET, expectations())).kind).toBe("malformed-proof");
  });
});
