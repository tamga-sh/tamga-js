/**
 * The test signer's output against the server's own conformance vectors.
 *
 * `testing-signer.spec.ts` round-trips builders through the SDK's verifiers,
 * which cannot show that builder and verifier do not share a mistake. The
 * vectors under `test/fixtures/ml-dsa/` and `machine-file-ml-dsa/` were produced
 * by the server, so here the builders are held to them: whatever is
 * deterministic (a plain `enc`, a proof's payload segment, a response's
 * `content_digest` and `signature_input`) must be byte-identical, and an
 * encrypted `enc` must open with an independent `node:crypto` implementation of
 * the server's key derivation and layout. Signatures are randomised, so those
 * are checked by verifying them, never by comparing them.
 */

import { hkdfSync, webcrypto } from "node:crypto";
import { describe, expect, it } from "vitest";

import {
  SIGNING_CONTEXTS,
  SigningKeySet,
  verifyAndDecryptLicenseFile,
  verifyLicenseFileWithClaims,
  verifyMachineFileWithClaims,
  verifyMlDsa87,
  verifyOfflineProofV3,
} from "../src/index.js";
import { verifyResponseSignature } from "../src/internal/responseSignature.js";
import {
  TestSigningKey,
  buildLicenseFile,
  buildMachineFile,
  buildOfflineProofV3,
  buildSignedValidationResponse,
  licensePayload,
  machinePayload,
} from "../src/testing/index.js";
import { readVectors, vectorKey } from "./helpers/mlDsa.js";
import { keyMaterialFor, loadMachineFixtureManifest, readMachineCert, signedClaimsOf } from "./helpers/machineFileFixtures.js";

interface Cert {
  enc: string;
  sig: string;
  alg: string;
}

interface Vectors {
  licence_file: {
    plain: { payload_json: string; certificate: string };
    encrypted: { license_key: string; payload_json: string; certificate: string };
  };
  machine_file: { payload_json: string; certificate: string };
}

const VECTORS = readVectors<Vectors>("ml_dsa_vectors.json");
const SERVER_KEY = vectorKey();
const KEY = TestSigningKey.fromSeed(SERVER_KEY.secretKey);
const ENCODER = new TextEncoder();

function certOf(pem: string): Cert {
  const lines = pem.split("\n");
  return JSON.parse(Buffer.from(lines[1] as string, "base64").toString("utf8")) as Cert;
}

/** Opens the server's `nonce ‖ ciphertext ‖ tag` licence-file layout with `node:crypto`, independently of the SDK. */
async function openLicenseEnc(enc: string, licenseKey: string): Promise<string> {
  const key = new Uint8Array(
    hkdfSync("sha256", Buffer.from(licenseKey), Buffer.from("tamga:license-file-key-v1"), Buffer.from("license-file"), 32),
  );
  const raw = Buffer.from(enc, "base64");
  const cryptoKey = await webcrypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, ["decrypt"]);
  const plain = await webcrypto.subtle.decrypt(
    { name: "AES-GCM", iv: raw.subarray(0, 12), tagLength: 128 },
    cryptoKey,
    raw.subarray(12),
  );
  return Buffer.from(plain).toString("utf8");
}

/** Opens the server's `"{nonce_b64}.{cipher_b64}"` machine-file layout with `node:crypto`. */
async function openMachineEnc(enc: string, licenseKey: string, fingerprint: string): Promise<string> {
  const key = new Uint8Array(
    hkdfSync("sha256", Buffer.from(licenseKey), Buffer.from("tamga:machine-file-key-v1"), Buffer.from(fingerprint), 32),
  );
  const dot = enc.indexOf(".");
  const cryptoKey = await webcrypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, ["decrypt"]);
  const plain = await webcrypto.subtle.decrypt(
    { name: "AES-GCM", iv: Buffer.from(enc.slice(0, dot), "base64"), tagLength: 128 },
    cryptoKey,
    Buffer.from(enc.slice(dot + 1), "base64"),
  );
  return Buffer.from(plain).toString("utf8");
}

describe("the vector key", () => {
  it("is the same key when built from its seed", () => {
    expect(KEY.publicKeyBase64).toBe(SERVER_KEY.spkiBase64);
    expect(KEY.kid).toBe(SERVER_KEY.kid);
  });
});

describe("licence files against the server's", () => {
  it("builds a plain file whose envelope matches the server's byte for byte, signature aside", async () => {
    const { payload_json, certificate } = VECTORS.licence_file.plain;
    const mine = await buildLicenseFile({ signingKey: KEY, payload: payload_json });
    const server = certOf(certificate);
    const built = certOf(mine);

    expect(Object.keys(built)).toEqual(Object.keys(server));
    expect(built.enc).toBe(server.enc);
    expect(built.alg).toBe(server.alg);
    expect(built.sig).toHaveLength(server.sig.length);
    expect(mine.split("\n").map((line, i) => (i === 1 ? "<body>" : line))).toEqual(
      certificate.split("\n").map((line, i) => (i === 1 ? "<body>" : line)),
    );

    const verified = await verifyLicenseFileWithClaims(mine, KEY.publicKeySpki, undefined, 1_764_460_800);
    expect(verified.raw).toBe(payload_json);
    // The server's own signature, which this key's SPKI verifies, covers the same string.
    expect(verifyMlDsa87(ENCODER.encode(built.enc), Buffer.from(server.sig, "base64"), KEY.publicKeySpki, SIGNING_CONTEXTS.licenseFile)).toBe(true);
  });

  it("builds an encrypted file in the server's layout, which an independent implementation opens", async () => {
    const { payload_json, certificate, license_key } = VECTORS.licence_file.encrypted;
    const mine = await buildLicenseFile({ signingKey: KEY, payload: payload_json, encrypt: true, licenseKey: license_key });
    const server = certOf(certificate);
    const built = certOf(mine);

    expect(built.alg).toBe(server.alg);
    expect(built.enc).toHaveLength(server.enc.length);
    expect(await openLicenseEnc(built.enc, license_key)).toBe(payload_json);
    expect(await openLicenseEnc(server.enc, license_key)).toBe(payload_json);

    const license = await verifyAndDecryptLicenseFile(mine, KEY.publicKeySpki, license_key, 1_764_460_800);
    expect(license.attributes.key).toBe(license_key);
  });

  it("makes default payloads with the server's field names in the server's order (plus the signed entitlements)", () => {
    const server = JSON.parse(VECTORS.licence_file.plain.payload_json) as {
      data: { attributes: Record<string, unknown> };
      meta: Record<string, unknown>;
    };
    const mine = licensePayload({ ttlSeconds: 60 });
    expect(Object.keys(mine.data)).toEqual(["type", "id", "attributes"]);
    expect(Object.keys(mine.data.attributes).filter((k) => k !== "entitlements")).toEqual(
      Object.keys(server.data.attributes),
    );
    expect(Object.keys(mine.meta)).toEqual(Object.keys(server.meta));
    expect(mine.data.type).toBe("licenses");
  });
});

describe("machine files against the server's", () => {
  it("builds a plain file whose enc and envelope match the server's", async () => {
    const { payload_json, certificate } = VECTORS.machine_file;
    const mine = await buildMachineFile({ signingKey: KEY, payload: payload_json });
    const server = certOf(certificate);
    const built = certOf(mine);
    expect(Object.keys(built)).toEqual(Object.keys(server));
    expect(built.enc).toBe(server.enc);
    expect(built.alg).toBe(server.alg);
    expect(mine.startsWith("-----BEGIN MACHINE FILE-----\n")).toBe(true);
    expect(certificate.startsWith("-----BEGIN MACHINE FILE-----\n")).toBe(true);
    const verified = await verifyMachineFileWithClaims(mine, KEY.publicKeySpki, undefined, 1_764_460_800);
    expect(verified.raw).toBe(payload_json);
    expect(verifyMlDsa87(ENCODER.encode(built.enc), Buffer.from(server.sig, "base64"), KEY.publicKeySpki, SIGNING_CONTEXTS.machineFile)).toBe(true);
  });

  it("builds an encrypted file in the server's dot-separated layout, opened independently", async () => {
    const entry = loadMachineFixtureManifest().find(([name]) => name === "ml_dsa_87_encrypted_valid")?.[1];
    if (entry === undefined) throw new Error("fixture missing");
    const material = keyMaterialFor(entry);
    if (material === undefined) throw new Error("fixture is not encrypted");
    const server = readMachineCert(entry);
    const payload = await openMachineEnc(server.enc, material.licenseKey, material.fingerprint);

    const mine = await buildMachineFile({
      signingKey: KEY,
      payload,
      encrypt: true,
      licenseKey: material.licenseKey,
      fingerprint: material.fingerprint,
    });
    const built = certOf(mine);
    expect(built.alg).toBe(server.alg);
    expect(built.enc.split(".").map((half) => half.length)).toEqual(server.enc.split(".").map((half) => half.length));
    expect(await openMachineEnc(built.enc, material.licenseKey, material.fingerprint)).toBe(payload);

    const claims = await signedClaimsOf(entry);
    const verified = await verifyMachineFileWithClaims(mine, KEY.publicKeySpki, material, claims.iat);
    expect(verified.machine.id).toBe(entry.machine_id);
  });

  it("makes default payloads with the server's field names in the server's order", () => {
    const server = JSON.parse(VECTORS.machine_file.payload_json) as {
      data: { attributes: Record<string, unknown> };
      meta: Record<string, unknown>;
    };
    const mine = machinePayload({ ttlSeconds: 60 });
    expect(Object.keys(mine.data.attributes)).toEqual(Object.keys(server.data.attributes));
    expect(Object.keys(mine.meta)).toEqual(Object.keys(server.meta));
    expect(mine.data.type).toBe("machines");
  });
});

describe("offline proofs against the server's", () => {
  const vector = readVectors<{
    cases: Array<{ name: string; payload_json: string; proof: string }>;
    expected: { account_id: string; machine_id: string; fingerprint: string; license_id: string; product_id: string; dataset: Record<string, unknown> };
  }>("offline-proof-v3.json");
  const valid = vector.cases.find((c) => c.name === "valid");

  it("builds the server's payload segment exactly, and a signature the SDK verifies", () => {
    if (valid === undefined) throw new Error("vector missing");
    const mine = buildOfflineProofV3({ signingKey: KEY, payload: valid.payload_json });
    const [prefix, segment, signature] = mine.split(".") as [string, string, string];
    const [serverPrefix, serverSegment, serverSignature] = valid.proof.split(".") as [string, string, string];
    expect(prefix).toBe(serverPrefix);
    expect(segment).toBe(serverSegment);
    expect(signature).toHaveLength(serverSignature.length);

    const e = vector.expected;
    expect(
      verifyOfflineProofV3(mine, SigningKeySet.fromPublicKeys([SERVER_KEY.spkiBase64]), {
        accountId: e.account_id,
        machineId: e.machine_id,
        fingerprint: e.fingerprint,
        licenseId: e.license_id,
        productId: e.product_id,
        dataset: e.dataset,
        maxAge: 86_400,
        now: 1_764_460_800 + 3600,
      }).raw,
    ).toBe(valid.payload_json);
  });

  it("makes a default payload with the server's keys in the server's order", () => {
    if (valid === undefined) throw new Error("vector missing");
    const server = JSON.parse(valid.payload_json) as Record<string, Record<string, unknown>>;
    const mine = JSON.parse(
      Buffer.from(buildOfflineProofV3({ signingKey: KEY }).split(".")[1] as string, "base64url").toString("utf8"),
    ) as Record<string, Record<string, unknown>>;
    expect(Object.keys(mine)).toEqual(Object.keys(server));
    for (const section of ["account", "license", "machine", "dataset"] as const) {
      if (section === "dataset") continue;
      expect(Object.keys(mine[section] as object)).toEqual(Object.keys(server[section] as object));
    }
  });
});

describe("signed validation responses against the server's", () => {
  const vector = readVectors<{
    cases: Array<{
      name: string;
      request: { method: string; path: string; body: string | null; headers: Record<string, string> };
      response: { status: number; body: string; envelope: string };
      signature_base: string;
    }>;
  }>("response-signature.json");

  it.each(["valid_validate_key_with_body", "valid_validate_by_id_with_body", "valid_quick_validate_no_body_flat_reply"])(
    "reproduces %s: the same signed members, and a signature over the server's own signature base",
    (name) => {
      const c = vector.cases.find((x) => x.name === name);
      if (c === undefined) throw new Error(`no vector ${name}`);
      const nonce = /nonce="([^"]+)"/.exec(c.request.headers["Tamga-Accept-Signature"] as string)?.[1] as string;
      const server = (JSON.parse(c.response.envelope) as { meta: { signed: Record<string, string> } }).meta.signed;
      const createdAt = Number(/created=(\d+)/.exec(server.signature_input as string)?.[1]);

      const mineText = buildSignedValidationResponse({
        signingKey: KEY,
        nonce,
        method: c.request.method,
        path: c.request.path,
        ...(c.request.body === null ? {} : { requestBody: c.request.body }),
        status: c.response.status,
        body: c.response.body,
        createdAt,
      });
      const mine = (JSON.parse(mineText) as { meta: { signed: Record<string, string> } }).meta.signed;

      expect(Object.keys(mine)).toEqual(Object.keys(server));
      expect(mine.body).toBe(server.body);
      expect(mine.content_digest).toBe(server.content_digest);
      expect(mine.signature_input).toBe(server.signature_input);
      expect(mine.signature).toHaveLength((server.signature as string).length);

      // The signature covers exactly the base the server published for this case.
      const signature = Buffer.from(/^sig1=:(.+):$/.exec(mine.signature as string)?.[1] as string, "base64");
      expect(verifyMlDsa87(ENCODER.encode(c.signature_base), signature, KEY.publicKeySpki, SIGNING_CONTEXTS.validationResponse)).toBe(true);

      expect(
        verifyResponseSignature(
          {
            status: c.response.status,
            text: mineText,
            method: c.request.method,
            pathname: c.request.path,
            nonce,
            ...(c.request.body === null ? {} : { requestBody: ENCODER.encode(c.request.body) }),
          },
          { keySet: SigningKeySet.fromPublicKeys([SERVER_KEY.spkiBase64]) },
        ),
      ).toBe(c.response.body);
    },
  );
});
