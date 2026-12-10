/**
 * The licence file, machine file, key id and FIPS 204 context strings against
 * the API's own conformance vectors (`test/fixtures/ml-dsa/ml_dsa_vectors.json`).
 *
 * These certificates were signed by an implementation independent of this SDK
 * (Python `cryptography`), so they are the evidence that it reads what the
 * server writes. ML-DSA signing is randomised: everything here verifies, and
 * nothing compares a fresh signature with a committed one.
 *
 * Both file vectors carry every attribute the server's resource serializes, so
 * each one verifies end to end, not only past the signature.
 */

import { describe, expect, it } from "vitest";

import { SigningKeySet } from "../src/checkout/keySet.js";
import {
  parseLicenseFile,
  verifyAndDecryptLicenseFile,
  verifyLicenseFileWithClaims,
  verifyLicenseFileWithKeySet,
} from "../src/checkout/licenseFile.js";
import {
  parseMachineFile,
  verifyAndDecryptMachineFile,
  verifyMachineFileWithClaims,
  verifyMachineFileWithKeySet,
} from "../src/checkout/machineFile.js";
import { signingKeyId } from "../src/crypto/keyId.js";
import {
  mlDsa87Implementation,
  SIGNING_CONTEXTS,
  verifyMlDsa87,
  verifyMlDsa87WithNoble,
  type SigningContext,
} from "../src/crypto/mlDsa.js";
import { CheckoutError, ProofError } from "../src/errors.js";
import { base64Decode, base64Encode } from "../src/internal/base64.js";
import { verifyOfflineProofV3 } from "../src/proof.js";
import { b64, CONTEXT, kidOfSpki, readVectors } from "./helpers/mlDsa.js";

interface Vectors {
  algorithm: string;
  contexts: Record<string, string>;
  key: { public_key_spki_b64: string; kid: string };
  other_public_key_spki_b64: string;
  licence_file: {
    plain: { payload_json: string; certificate: string };
    encrypted: { license_key: string; payload_json: string; certificate: string };
  };
  machine_file: { payload_json: string; certificate: string };
  wrong_context: {
    machine_file_signed_as_licence_file: string;
    licence_file_signed_as_machine_file: string;
    machine_file_signed_with_empty_context: string;
    offline_proofs: { signed_as_licence_file: string; signed_with_empty_context: string };
  };
  offline_proof: { payload_json: string; proof: string };
}

const V = readVectors<Vectors>("ml_dsa_vectors.json");
const PUBLIC_KEY = b64(V.key.public_key_spki_b64);
const OTHER_PUBLIC_KEY = b64(V.other_public_key_spki_b64);
const IAT = 1_764_460_800;
const NOW = IAT + 3600;
const LICENCE_ID = "01936f3e-0000-7000-8000-00000000b001";
const PRODUCT_ID = "01936f3e-0000-7000-8000-00000000d001";
const POLICY_ID = "01936f3e-0000-7000-8000-00000000c001";
const MACHINE_ID = "01936f3e-0000-7000-8000-00000000e001";
const FINGERPRINT = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

const decoder = new TextDecoder();
const encoder = new TextEncoder();

function pemParts(pem: string): { header: string; footer: string; cert: Record<string, string> } {
  const lines = pem.trim().split("\n");
  return {
    header: lines[0] as string,
    footer: lines[lines.length - 1] as string,
    cert: JSON.parse(decoder.decode(base64Decode(lines.slice(1, -1).join("")))) as Record<string, string>,
  };
}

/** Rewrites the inner `{ enc, sig, alg }` of a vector PEM with `edit`, keeping the rest. */
function rewrite(pem: string, edit: (cert: Record<string, string>) => void): string {
  const { header, footer, cert } = pemParts(pem);
  edit(cert);
  return `${header}\n${base64Encode(encoder.encode(JSON.stringify(cert)))}\n${footer}`;
}

/** The same body under the other kind's `BEGIN`/`END` label. */
function relabel(pem: string, kind: "LICENSE FILE" | "MACHINE FILE"): string {
  const { cert } = pemParts(pem);
  return `-----BEGIN ${kind}-----\n${base64Encode(encoder.encode(JSON.stringify(cert)))}\n-----END ${kind}-----`;
}

async function failureOf(run: () => Promise<unknown>): Promise<CheckoutError> {
  try {
    await run();
  } catch (error) {
    expect(error).toBeInstanceOf(CheckoutError);
    return error as CheckoutError;
  }
  throw new Error("expected the verifier to refuse the file");
}

function expectSignatureFailure(error: CheckoutError): void {
  expect(error.kind).toBe("crypto");
  expect(error.reason).toBe("signature");
}

/** `enc`'s string bytes and the decoded signature of a vector certificate. */
function signedPartsOf(pem: string): { message: Uint8Array; signature: Uint8Array } {
  const { cert } = pemParts(pem);
  return { message: encoder.encode(cert.enc as string), signature: base64Decode(cert.sig as string) };
}

describe("the vector file itself", () => {
  it("is ML-DSA-87 and names the four context strings this SDK uses", () => {
    expect(V.algorithm).toBe("ml-dsa-87");
    expect(V.contexts).toEqual({
      license_file: SIGNING_CONTEXTS.licenseFile,
      machine_file: SIGNING_CONTEXTS.machineFile,
      offline_proof: SIGNING_CONTEXTS.offlineProof,
      validation_response: SIGNING_CONTEXTS.validationResponse,
    });
  });

  it("derives the published kid from the SPKI", () => {
    expect(signingKeyId(V.key.public_key_spki_b64)).toBe(V.key.kid);
    expect(kidOfSpki(PUBLIC_KEY)).toBe(V.key.kid);
  });
});

const licenceCases = [
  ["plain licence file", V.licence_file.plain.certificate, undefined, "base64+ml-dsa-87"],
  [
    "encrypted licence file",
    V.licence_file.encrypted.certificate,
    V.licence_file.encrypted.license_key,
    "aes-256-gcm+ml-dsa-87",
  ],
] as const;

describe.each(licenceCases)("%s from the server", (_name, pem, licenseKey, alg) => {
  it("declares the exact ML-DSA-87 alg and a 4627-byte signature", () => {
    const parsed = parseLicenseFile(pem);
    expect(parsed.alg).toBe(alg);
    expect(base64Decode(parsed.sig)).toHaveLength(4627);
  });

  it("verifies (and decrypts) with the vector key", async () => {
    const verified = await verifyLicenseFileWithClaims(pem, PUBLIC_KEY, licenseKey, NOW, {
      expectedProductId: PRODUCT_ID,
    });
    expect(verified.license.id).toBe(LICENCE_ID);
    expect(verified.claims.kid).toBe(V.key.kid);
    expect(JSON.parse(verified.raw)).toEqual(JSON.parse(V.licence_file.plain.payload_json));
  });

  it("verifies through both ML-DSA implementations", () => {
    const { message, signature } = signedPartsOf(pem);
    expect(verifyMlDsa87(message, signature, PUBLIC_KEY, SIGNING_CONTEXTS.licenseFile)).toBe(true);
    expect(verifyMlDsa87WithNoble(message, signature, PUBLIC_KEY, SIGNING_CONTEXTS.licenseFile)).toBe(true);
  });

  it("is refused under the other vector key, on the signature", async () => {
    expectSignatureFailure(await failureOf(() => verifyAndDecryptLicenseFile(pem, OTHER_PUBLIC_KEY, licenseKey, NOW)));
  });

  it("is refused when a single character of enc is changed, before decoding it", async () => {
    const tampered = rewrite(pem, (cert) => {
      const enc = cert.enc as string;
      cert.enc = `${enc.slice(0, 10)}${enc[10] === "A" ? "B" : "A"}${enc.slice(11)}`;
    });
    expectSignatureFailure(await failureOf(() => verifyAndDecryptLicenseFile(tampered, PUBLIC_KEY, licenseKey, NOW)));
  });

  it("is refused when the signature is flipped in its last byte", async () => {
    const tampered = rewrite(pem, (cert) => {
      const sig = Buffer.from(base64Decode(cert.sig as string));
      sig[4626] = (sig[4626] ?? 0) ^ 0x01;
      cert.sig = sig.toString("base64");
    });
    expectSignatureFailure(await failureOf(() => verifyAndDecryptLicenseFile(tampered, PUBLIC_KEY, licenseKey, NOW)));
  });

  it.each([4626, 4628])("is refused with a %i-byte signature", async (length) => {
    const tampered = rewrite(pem, (cert) => {
      const sig = base64Decode(cert.sig as string);
      cert.sig = base64Encode(length < 4627 ? sig.slice(0, length) : Uint8Array.from([...sig, 0]));
    });
    expectSignatureFailure(await failureOf(() => verifyAndDecryptLicenseFile(tampered, PUBLIC_KEY, licenseKey, NOW)));
  });

  it("is selected by its kid through a key set", async () => {
    const keySet = SigningKeySet.fromPublicKeys([V.other_public_key_spki_b64, V.key.public_key_spki_b64]);
    const verified = await verifyLicenseFileWithKeySet(pem, keySet, licenseKey, NOW);
    expect(verified.license.id).toBe(LICENCE_ID);
  });

  it("is a signature failure listing the set's kids when the set lacks the signing key", async () => {
    const keySet = SigningKeySet.fromPublicKeys([V.other_public_key_spki_b64]);
    const error = await verifyLicenseFileWithKeySet(pem, keySet, licenseKey, NOW).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(CheckoutError);
    expect(error).toMatchObject({ kind: "crypto", reason: "signature" });
    expect((error as CheckoutError).message).toContain(keySet.keyIds[0]);
    expect((error as CheckoutError).message).not.toContain(V.key.kid);
  });

  it.each([
    "base64+ed25519+v2",
    "base64+ecdsa-p256+v2",
    "base64+rsa-pss-sha256+v2",
    "base64+ecdsa-p384-sha384",
    "base64+ml-dsa-87+v2",
    "base64+ml-dsa-65",
    "BASE64+ML-DSA-87",
    "ml-dsa-87",
    "",
  ])("refuses alg %j before any key or signature work", async (badAlg) => {
    const rewritten = rewrite(pem, (cert) => {
      cert.alg = badAlg;
    });
    const error = await failureOf(() => verifyAndDecryptLicenseFile(rewritten, PUBLIC_KEY, licenseKey, NOW));
    expect(error.kind).toBe("unsupported-algorithm");
  });

  it("refuses the other variant's alg on the same bytes (a plain file relabelled encrypted, and back)", async () => {
    const swapped = alg === "base64+ml-dsa-87" ? "aes-256-gcm+ml-dsa-87" : "base64+ml-dsa-87";
    const rewritten = rewrite(pem, (cert) => {
      cert.alg = swapped;
    });
    // `alg` is outside the signed bytes, so the signature still verifies; what
    // must not happen is a successful read under the wrong interpretation.
    const error = await failureOf(() =>
      verifyAndDecryptLicenseFile(rewritten, PUBLIC_KEY, licenseKey ?? V.licence_file.encrypted.license_key, NOW),
    );
    if (swapped === "aes-256-gcm+ml-dsa-87") {
      // Plain bytes opened as AES-GCM: the tag cannot match.
      expect(error.kind).toBe("crypto");
      expect(error.reason).toBe("decryption");
    } else {
      // Ciphertext read as the plain JSON payload.
      expect(error.kind).toBe("invalid-json");
      expect(error.reason).toBeUndefined();
    }
  });
});

describe("the encrypted licence file's key", () => {
  const pem = V.licence_file.encrypted.certificate;

  it("needs the licence key", async () => {
    const error = await failureOf(() => verifyAndDecryptLicenseFile(pem, PUBLIC_KEY, undefined, NOW));
    expect(error.kind).toBe("license-key-missing");
  });

  it("fails on decryption with a wrong licence key, after the signature has passed", async () => {
    const error = await failureOf(() => verifyAndDecryptLicenseFile(pem, PUBLIC_KEY, "NOT-THE-KEY", NOW));
    expect(error.kind).toBe("crypto");
    expect(error.reason).toBe("decryption");
  });
});

describe("machine file from the server", () => {
  const pem = V.machine_file.certificate;

  it("declares the plain ML-DSA-87 alg and a 4627-byte signature", () => {
    const parsed = parseMachineFile(pem);
    expect(parsed.alg).toBe("base64+ml-dsa-87");
    expect(base64Decode(parsed.sig)).toHaveLength(4627);
  });

  it("verifies end to end with the vector key: signature, signed ids, fingerprint and expiry", async () => {
    const verified = await verifyMachineFileWithClaims(pem, PUBLIC_KEY, { licenseKey: "unused", fingerprint: FINGERPRINT }, NOW, {
      expectedLicenseId: LICENCE_ID,
      expectedPolicyIds: [POLICY_ID],
      requireExpiry: true,
    });
    expect(verified.machine.id).toBe(MACHINE_ID);
    expect(verified.machine.attributes.license_id).toBe(LICENCE_ID);
    expect(verified.machine.attributes.policy_id).toBe(POLICY_ID);
    expect(verified.machine.attributes.fingerprint).toBe(FINGERPRINT);
    expect(verified.claims.kid).toBe(V.key.kid);
    expect(JSON.parse(verified.raw)).toEqual(JSON.parse(V.machine_file.payload_json));
  });

  it("then applies the caller's expectations: another machine, license or policy is refused", async () => {
    const run = (keyMaterial: { licenseKey: string; fingerprint: string } | undefined, options = {}) =>
      verifyMachineFileWithClaims(pem, PUBLIC_KEY, keyMaterial, NOW, options);
    await expect(run({ licenseKey: "unused", fingerprint: "another-machine" })).rejects.toMatchObject({
      code: "FINGERPRINT_MISMATCH",
    });
    await expect(run(undefined, { expectedLicenseId: "other" })).rejects.toMatchObject({ code: "LICENSE_MISMATCH" });
    await expect(run(undefined, { expectedPolicyIds: ["other"] })).rejects.toMatchObject({ code: "POLICY_MISMATCH" });
    await expect(run(undefined)).resolves.toBeDefined();
  });

  it("is refused once its signed meta.exp has passed", async () => {
    const exp = (JSON.parse(V.machine_file.payload_json) as { meta: { exp: number } }).meta.exp;
    await expect(verifyAndDecryptMachineFile(pem, PUBLIC_KEY, undefined, exp + 600)).rejects.toMatchObject({
      kind: "expired",
    });
  });

  it("verifies through both ML-DSA implementations", () => {
    const { message, signature } = signedPartsOf(pem);
    expect(verifyMlDsa87(message, signature, PUBLIC_KEY, SIGNING_CONTEXTS.machineFile)).toBe(true);
    expect(verifyMlDsa87WithNoble(message, signature, PUBLIC_KEY, SIGNING_CONTEXTS.machineFile)).toBe(true);
  });

  it("is refused under the other vector key", async () => {
    expectSignatureFailure(await failureOf(() => verifyAndDecryptMachineFile(pem, OTHER_PUBLIC_KEY, undefined, NOW)));
  });

  it("is refused when a single character of enc is changed", async () => {
    const tampered = rewrite(pem, (cert) => {
      const enc = cert.enc as string;
      cert.enc = `${enc.slice(0, 10)}${enc[10] === "A" ? "B" : "A"}${enc.slice(11)}`;
    });
    expectSignatureFailure(await failureOf(() => verifyAndDecryptMachineFile(tampered, PUBLIC_KEY, undefined, NOW)));
  });

  it("is selected by its kid through a key set", async () => {
    const keySet = SigningKeySet.fromPublicKeys([V.other_public_key_spki_b64, V.key.public_key_spki_b64]);
    const { machine } = await verifyMachineFileWithKeySet(pem, keySet, undefined, NOW);
    expect(machine.id).toBe(MACHINE_ID);
  });

  it.each(["base64+ed25519+v2", "base64+ecdsa-p256+v2", "base64+ecdsa-p384-sha384", "base64+ml-dsa-87+v2", ""])(
    "refuses alg %j",
    async (badAlg) => {
      const rewritten = rewrite(pem, (cert) => {
        cert.alg = badAlg;
      });
      const error = await failureOf(() => verifyAndDecryptMachineFile(rewritten, PUBLIC_KEY, undefined, NOW));
      expect(error.kind).toBe("unsupported-algorithm");
    },
  );

  it("the vector's signed claims carry the published kid", () => {
    const payload = JSON.parse(V.machine_file.payload_json) as { meta: { kid: string } };
    expect(payload.meta.kid).toBe(V.key.kid);
  });
});

describe("wrong_context: a genuine signature under another format's context is refused", () => {
  const W = V.wrong_context;

  it("a machine file signed under the licence-file context, in a verify-machine-file call", async () => {
    expectSignatureFailure(
      await failureOf(() => verifyAndDecryptMachineFile(W.machine_file_signed_as_licence_file, PUBLIC_KEY, undefined, NOW)),
    );
    const keySet = SigningKeySet.fromPublicKeys([V.key.public_key_spki_b64]);
    expectSignatureFailure(
      await failureOf(() => verifyMachineFileWithKeySet(W.machine_file_signed_as_licence_file, keySet, undefined, NOW)),
    );
  });

  it("a machine file signed with an empty context, in a verify-machine-file call", async () => {
    expectSignatureFailure(
      await failureOf(() =>
        verifyAndDecryptMachineFile(W.machine_file_signed_with_empty_context, PUBLIC_KEY, undefined, NOW),
      ),
    );
  });

  it("a licence file signed under the machine-file context, in a verify-licence-file call", async () => {
    expectSignatureFailure(
      await failureOf(() => verifyAndDecryptLicenseFile(W.licence_file_signed_as_machine_file, PUBLIC_KEY, undefined, NOW)),
    );
    const keySet = SigningKeySet.fromPublicKeys([V.key.public_key_spki_b64]);
    expectSignatureFailure(
      await failureOf(() => verifyLicenseFileWithKeySet(W.licence_file_signed_as_machine_file, keySet, undefined, NOW)),
    );
  });

  it.each([
    ["machine_file_signed_as_licence_file", W.machine_file_signed_as_licence_file, SIGNING_CONTEXTS.machineFile],
    ["machine_file_signed_with_empty_context", W.machine_file_signed_with_empty_context, SIGNING_CONTEXTS.machineFile],
    ["licence_file_signed_as_machine_file", W.licence_file_signed_as_machine_file, SIGNING_CONTEXTS.licenseFile],
  ] as const)("%s fails in both ML-DSA implementations", (_name, pem, context: SigningContext) => {
    const { message, signature } = signedPartsOf(pem);
    expect(verifyMlDsa87(message, signature, PUBLIC_KEY, context)).toBe(false);
    expect(verifyMlDsa87WithNoble(message, signature, PUBLIC_KEY, context)).toBe(false);
  });

  it.each(Object.entries(W.offline_proofs))("offline proof %s → SIGNATURE_INVALID", (_name, proof) => {
    const keySet = SigningKeySet.fromPublicKeys([V.key.public_key_spki_b64]);
    let caught: unknown;
    try {
      verifyOfflineProofV3(proof, keySet, {
        accountId: "01936f3e-0000-7000-8000-00000000a001",
        machineId: MACHINE_ID,
        fingerprint: FINGERPRINT,
        maxAge: "unlimited",
        now: NOW,
      });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(ProofError);
    expect((caught as ProofError).code).toBe("SIGNATURE_INVALID");
  });
});

describe("the caller's expected kind picks the context, never the file's label", () => {
  const machinePem = V.machine_file.certificate;
  const licencePem = V.licence_file.plain.certificate;

  it("a genuine machine file passed to the licence-file verifier is refused on its label", async () => {
    const error = await failureOf(() => verifyAndDecryptLicenseFile(machinePem, PUBLIC_KEY, undefined, NOW));
    expect(error.kind).toBe("malformed-pem");
    const keySet = SigningKeySet.fromPublicKeys([V.key.public_key_spki_b64]);
    expect((await failureOf(() => verifyLicenseFileWithKeySet(machinePem, keySet, undefined, NOW))).kind).toBe(
      "malformed-pem",
    );
  });

  it("a genuine licence file passed to the machine-file verifier is refused on its label", async () => {
    const error = await failureOf(() => verifyAndDecryptMachineFile(licencePem, PUBLIC_KEY, undefined, NOW));
    expect(error.kind).toBe("malformed-pem");
  });

  it("a genuine machine file relabelled LICENSE FILE is refused on its signature", async () => {
    const relabelled = relabel(machinePem, "LICENSE FILE");
    expectSignatureFailure(await failureOf(() => verifyAndDecryptLicenseFile(relabelled, PUBLIC_KEY, undefined, NOW)));
  });

  it("a genuine licence file relabelled MACHINE FILE is refused on its signature", async () => {
    const relabelled = relabel(licencePem, "MACHINE FILE");
    expectSignatureFailure(await failureOf(() => verifyAndDecryptMachineFile(relabelled, PUBLIC_KEY, undefined, NOW)));
  });
});

describe("the context string is checked as FIPS 204 encodes it", () => {
  const { message, signature } = signedPartsOf(V.licence_file.plain.certificate);

  it.each([
    ["the offline-proof context", CONTEXT.offlineProof],
    ["the validation-response context", CONTEXT.validationResponse],
    ["the machine-file context", CONTEXT.machineFile],
  ] as const)("a licence-file signature does not verify under %s", (_name, context) => {
    expect(verifyMlDsa87(message, signature, PUBLIC_KEY, context)).toBe(false);
  });

  it("refuses a context outside the four, including the empty one", () => {
    for (const context of ["", "tamga/license-file/v2", "tamga/license-file/v1\0"]) {
      expect(verifyMlDsa87(message, signature, PUBLIC_KEY, context as SigningContext)).toBe(false);
    }
  });

  it("does not accept the context prepended to the message instead", () => {
    const prepended = new Uint8Array([...encoder.encode(CONTEXT.licenseFile), ...message]);
    expect(verifyMlDsa87(prepended, signature, PUBLIC_KEY, SIGNING_CONTEXTS.licenseFile)).toBe(false);
  });

  it("uses Node's own verifier on Node", () => {
    expect(mlDsa87Implementation()).toBe("native");
  });
});
