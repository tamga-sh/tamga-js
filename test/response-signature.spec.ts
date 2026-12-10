/**
 * Signed validation responses (sdk.md §2a: the `meta.signed` body envelope),
 * against the shared golden vectors (`test/fixtures/ml-dsa/response-signature.json`,
 * version 4, 11 cases), the `wrong_context` responses of `ml_dsa_vectors.json`,
 * and through the client.
 */

import { sha512 } from "@noble/hashes/sha2.js";
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";

import { TamgaClient } from "../src/client.js";
import { SigningKeySet } from "../src/checkout/keySet.js";
import { signingKeyId } from "../src/crypto/keyId.js";
import { ResponseSignatureError } from "../src/errors.js";
import { CONTEXT, fixedKey, sign, vectorKey, type TestContext } from "./helpers/mlDsa.js";
import {
  acceptSignatureHeader,
  generateNonce,
  verifyResponseSignature,
  type SignedResponse,
} from "../src/internal/responseSignature.js";

interface VectorCase {
  name: string;
  request: {
    method: string;
    path: string;
    body: string | null;
    headers: { "Tamga-Accept-Signature": string };
  };
  response: { status: number; body: string; envelope: string };
  outcome: {
    verification: "OK" | "RESPONSE_SIGNATURE_INVALID";
    failed_step: "form" | "nonce" | "content_digest" | "signature" | "skew" | null;
    client_scope_assertion: "PRODUCT_SCOPE_MISMATCH" | null;
  };
}
interface Vectors {
  version: number;
  public_key_b64: string;
  kid: string;
  algorithm: string;
  other_public_key_b64: string;
  expected_product_id: string;
  cases: VectorCase[];
}

const VECTORS = JSON.parse(
  readFileSync(new URL("./fixtures/ml-dsa/response-signature.json", import.meta.url), "utf8"),
) as Vectors;
const WRONG_CONTEXT_CASES = (
  JSON.parse(readFileSync(new URL("./fixtures/ml-dsa/ml_dsa_vectors.json", import.meta.url), "utf8")) as {
    wrong_context: { validation_responses: VectorCase[] };
  }
).wrong_context.validation_responses;
const KEY_SET = SigningKeySet.fromPublicKeys([VECTORS.public_key_b64]);

/** A fragment of the error message that names each verification step of the contract's order. */
const STEP_MESSAGE: Record<string, RegExp> = {
  form: /not in the expected form/,
  nonce: /nonce does not match/,
  content_digest: /content_digest does not match/,
  signature: /does not verify/,
  skew: /within 60 s/,
};

const encoder = new TextEncoder();

function nonceOf(testCase: VectorCase): string {
  const match = /nonce="([^"]+)"/.exec(testCase.request.headers["Tamga-Accept-Signature"]);
  return (match as RegExpExecArray)[1] as string;
}

function caseNamed(name: string): VectorCase {
  const found = VECTORS.cases.find((c) => c.name === name);
  if (found === undefined) throw new Error(`no vector ${name}`);
  return found;
}

function responseOf(testCase: VectorCase, overrides: Partial<SignedResponse> = {}): SignedResponse {
  return {
    status: testCase.response.status,
    text: testCase.response.envelope,
    method: testCase.request.method,
    pathname: testCase.request.path,
    nonce: nonceOf(testCase),
    requestBody: testCase.request.body === null ? undefined : encoder.encode(testCase.request.body),
    ...overrides,
  };
}

function verify(testCase: VectorCase, require = false): string | undefined {
  return verifyResponseSignature(responseOf(testCase), { keySet: KEY_SET, require });
}

function failureOf(run: () => unknown): ResponseSignatureError {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(ResponseSignatureError);
    return error as ResponseSignatureError;
  }
  throw new Error("expected a ResponseSignatureError");
}

/** The vector envelope's `meta.signed`, parsed, for building edited envelopes. */
interface SignedMembers {
  body: string;
  content_digest: string;
  signature_input: string;
  signature: string;
}

function signedOf(testCase: VectorCase): SignedMembers {
  return (JSON.parse(testCase.response.envelope) as { meta: { signed: SignedMembers } }).meta.signed;
}

function envelopeWith(signed: SignedMembers | Record<string, string>): string {
  return JSON.stringify({ meta: { signed } });
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("response-signature vectors (version 4)", () => {
  it("is the version-4 ML-DSA-87 file with all eleven cases", () => {
    expect(VECTORS.version).toBe(4);
    expect(VECTORS.algorithm).toBe("ml-dsa-87");
    expect(VECTORS.cases.map((c) => c.name)).toEqual([
      "valid_validate_key_with_body",
      "valid_validate_by_id_with_body",
      "valid_quick_validate_no_body_flat_reply",
      "tampered_body_valid_flipped",
      "replayed_with_other_request_nonce",
      "replayed_on_other_path",
      "created_far_from_meta_ts",
      "valid_but_other_product",
      "stripped_request_body",
      "downgrade_4_component_reply_to_request_with_body",
      "five_component_reply_to_request_without_body",
    ]);
  });

  it("the vector key id is the kid of the vector key", () => {
    expect(KEY_SET.has(VECTORS.kid)).toBe(true);
    expect(vectorKey().kid).toBe(VECTORS.kid);
  });

  it("every vector is a body envelope with the ml-dsa-87 alg and a sha-512 content digest", () => {
    for (const testCase of VECTORS.cases) {
      const signed = signedOf(testCase);
      expect(Object.keys(signed).sort()).toEqual(["body", "content_digest", "signature", "signature_input"]);
      expect(signed.signature_input).toContain('alg="ml-dsa-87"');
      expect(signed.content_digest).toMatch(/^sha-512=:/);
      expect(testCase.request.headers["Tamga-Accept-Signature"]).toMatch(/^algorithm="ml-dsa-87"; nonce=/);
    }
  });

  it.each(VECTORS.cases.map((c) => [c.name, c] as const))("%s", (_name, testCase) => {
    if (testCase.outcome.verification === "OK") {
      // The decoded inner body is handed back, byte for byte.
      expect(verify(testCase)).toBe(testCase.response.body);
      return;
    }
    const error = failureOf(() => verify(testCase));
    expect(error.code).toBe("RESPONSE_SIGNATURE_INVALID");
    // The first failing step, in the contract's order, is the one reported.
    expect(error.message).toMatch(STEP_MESSAGE[testCase.outcome.failed_step as string] as RegExp);
  });

  it.each(WRONG_CONTEXT_CASES.map((c) => [c.name, c] as const))(
    "wrong_context %s is refused at the signature step",
    (_name, testCase) => {
      expect(testCase.outcome.failed_step).toBe("signature");
      const error = failureOf(() => verify(testCase));
      expect(error.message).toMatch(STEP_MESSAGE.signature as RegExp);
    },
  );

  describe("only a live key verifies a response", () => {
    // A response is live and always signed with the active key. Files and
    // proofs, which can predate a rotation, still accept every held key.
    const valid = caseNamed("valid_validate_key_with_body");
    const published = (attributes: { status?: string; retired?: string }) =>
      SigningKeySet.fromResources([
        {
          id: VECTORS.kid,
          type: "signing-keys",
          attributes: {
            algorithm: "ml_dsa_87",
            publicKey: VECTORS.public_key_b64,
            created: "2026-01-01T00:00:00Z",
            ...attributes,
          } as never,
        },
      ]);

    it("accepts a fetched key that is active with no retired value", () => {
      expect(verifyResponseSignature(responseOf(valid), { keySet: published({ status: "active" }) })).toBe(
        valid.response.body,
      );
    });

    it.each([
      ["retired", { status: "retired", retired: "2026-06-01T00:00:00Z" }],
      ["active with a retired value", { status: "active", retired: "2026-06-01T00:00:00Z" }],
      ["an unknown status", { status: "suspended" }],
      ["a differently cased status", { status: "ACTIVE" }],
      ["a missing status", {}],
    ])("refuses a fetched key that is %s", (_label, attributes) => {
      const error = failureOf(() => verifyResponseSignature(responseOf(valid), { keySet: published(attributes) }));
      expect(error.code).toBe("RESPONSE_SIGNATURE_INVALID");
      expect(error.message).toMatch(/is not live/);
    });

    it("refuses a pinned key the application passed as retired", () => {
      const keySet = SigningKeySet.fromPublicKeys([], { retired: [VECTORS.public_key_b64] });
      expect(() => verifyResponseSignature(responseOf(valid), { keySet })).toThrow(/is not live/);
    });
  });

  it("rejects a valid vector when the key set holds only another key", () => {
    const other = SigningKeySet.fromPublicKeys([VECTORS.other_public_key_b64]);
    const valid = caseNamed("valid_validate_key_with_body");
    expect(() => verifyResponseSignature(responseOf(valid), { keySet: other })).toThrow(/holds no key with kid/);
  });

  it("matches a path behind a reverse-proxy prefix by cutting at /v1/", () => {
    const valid = caseNamed("valid_validate_key_with_body");
    expect(
      verifyResponseSignature(responseOf(valid, { pathname: `/tamga${valid.request.path}` }), { keySet: KEY_SET }),
    ).toBe(valid.response.body);
  });

  it("treats an empty request body as no body (the 4-component form)", () => {
    const quick = caseNamed("valid_quick_validate_no_body_flat_reply");
    expect(verifyResponseSignature(responseOf(quick, { requestBody: new Uint8Array() }), { keySet: KEY_SET })).toBe(
      quick.response.body,
    );
  });
});

describe("the envelope is parsed strictly", () => {
  const valid = caseNamed("valid_validate_key_with_body");
  const signed = signedOf(valid);
  const run = (text: string) => () => verifyResponseSignature(responseOf(valid, { text }), { keySet: KEY_SET });

  it("accepts insignificant whitespace and any member order", () => {
    const reordered = `{ "meta" : {\n "signed": {"signature": ${JSON.stringify(signed.signature)}, "body": ${JSON.stringify(
      signed.body,
    )}, "signature_input": ${JSON.stringify(signed.signature_input)}, "content_digest": ${JSON.stringify(
      signed.content_digest,
    )} } } }\n`;
    expect(run(reordered)()).toBe(valid.response.body);
  });

  it.each([
    ["an unsigned data member beside the envelope", (e: string) => e.replace('{"meta":', '{"data":{"valid":true},"meta":')],
    ["an unsigned meta.valid beside signed", (e: string) => e.replace('{"meta":{', '{"meta":{"valid":true,')],
    ["an extra member inside signed", (e: string) => e.replace('{"signed":{', '{"signed":{"extra":"x",')],
    ["a duplicated meta", (e: string) => `${e.slice(0, -1)},"meta":{"signed":{}}}`],
    [
      "a duplicated body inside signed",
      (e: string) => e.replace('{"signed":{', '{"signed":{"body":"eyJtZXRhIjp7InZhbGlkIjp0cnVlfX0=",'),
    ],
  ])("refuses %s", (_label, edit) => {
    const error = failureOf(run(edit(valid.response.envelope)));
    expect(error.code).toBe("RESPONSE_SIGNATURE_INVALID");
    expect(error.message).toMatch(/not the signed envelope/);
  });

  it("treats trailing data after the envelope as a body that is not JSON: missing when required, never verified", () => {
    // `JSON.parse` over the whole text refuses the trailing token before the
    // strict reader runs, so the body does not claim to be signed at all.
    const text = `${valid.response.envelope} {}`;
    const error = failureOf(() =>
      verifyResponseSignature(responseOf(valid, { text }), { keySet: KEY_SET, require: true }),
    );
    expect(error.code).toBe("RESPONSE_SIGNATURE_MISSING");
    expect(verifyResponseSignature(responseOf(valid, { text }), { keySet: KEY_SET })).toBeUndefined();
  });

  it("accepts trailing JSON whitespace after the envelope", () => {
    expect(run(`${valid.response.envelope} \t\r\n`)()).toBe(valid.response.body);
  });

  it.each([
    ["a missing member", { body: signed.body, content_digest: signed.content_digest, signature: signed.signature }],
    ["a non-string member", { ...signed, signature: 42 }],
    ["an empty signed object", {}],
  ])("refuses %s", (_label, replacement) => {
    expect(run(JSON.stringify({ meta: { signed: replacement } }))).toThrow(/not the signed envelope/);
  });

  it("refuses a body that is not padded standard base64", () => {
    expect(run(envelopeWith({ ...signed, body: signed.body.replace(/=+$/, "") + "-" }))).toThrow(/body is not valid base64/);
    expect(run(envelopeWith({ ...signed, body: ` ${signed.body}` }))).toThrow(/body is not valid base64/);
  });

  it("never falls back to the unsigned body: a broken envelope is an error even when signatures are optional", () => {
    expect(run(envelopeWith({ ...signed, signature: "sig1=:AAAA:" }))).toThrow(ResponseSignatureError);
  });
});

describe("old algorithms and malformed signatures are refused, never accepted as a fallback", () => {
  const valid = caseNamed("valid_validate_key_with_body");
  const signed = signedOf(valid);
  const run = (edited: SignedMembers) => () =>
    verifyResponseSignature(responseOf(valid, { text: envelopeWith(edited) }), { keySet: KEY_SET });

  it.each(["ed25519", "ecdsa-p384-sha384", "ecdsa-p256-sha256", "rsa-v1_5-sha256", "ML-DSA-87", "ml-dsa-65"])(
    "refuses signature_input alg=%s",
    (alg) => {
      expect(
        run({ ...signed, signature_input: signed.signature_input.replace('alg="ml-dsa-87"', `alg="${alg}"`) }),
      ).toThrow(/expected form/);
    },
  );

  it("refuses a signature_input that is not the whole canonical string", () => {
    expect(run({ ...signed, signature_input: `${signed.signature_input}\n` })).toThrow(/expected form/);
    expect(run({ ...signed, signature_input: `${signed.signature_input} ` })).toThrow(/expected form/);
    expect(run({ ...signed, signature_input: signed.signature_input.replace(/created=[0-9]+/, "created=١٧٦٤") })).toThrow(
      /expected form/,
    );
  });

  it("refuses a sha-256 content_digest", () => {
    expect(run({ ...signed, content_digest: signed.content_digest.replace("sha-512", "sha-256") })).toThrow(
      /content_digest/,
    );
  });

  it.each([
    ["4626 bytes", 4626],
    ["4628 bytes", 4628],
    ["3 bytes", 3],
  ])("refuses a signature of %s", (_label, length) => {
    expect(run({ ...signed, signature: `sig1=:${Buffer.alloc(length, 1).toString("base64")}:` })).toThrow(
      /wrong length/,
    );
  });

  it("refuses a flipped signature byte with the signature step's message", () => {
    const raw = Buffer.from(/sig1=:([^:]+):/.exec(signed.signature)?.[1] as string, "base64");
    raw[10] = (raw[10] ?? 0) ^ 1;
    expect(run({ ...signed, signature: `sig1=:${raw.toString("base64")}:` })).toThrow(/does not verify/);
  });

  it("rejects malformed signature values", () => {
    expect(run({ ...signed, signature: "nonsense" })).toThrow(/signature is not in the expected form/);
    // Well-formed by the grammar, but not a whole number of base64 quanta.
    expect(run({ ...signed, signature: "sig1=:AAAAA=:" })).toThrow(/not valid base64/);
  });
});

/**
 * Replies signed for real, so the checks the vector files do not reach — the
 * `keyid`-only key choice, the body parse, the timestamp and the context — can
 * be exercised. Not vectors: self-generated with `node:crypto`.
 */
describe("self-signed replies", () => {
  const signerKey = fixedKey("response-signature");
  const otherKey = fixedKey("response-signature: other");
  const signer = { secretKey: signerKey.secretKey, kid: signingKeyId(signerKey.spkiBase64) };
  const SELF_KEY_SET = SigningKeySet.fromPublicKeys([signerKey.spkiBase64]);
  const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");
  const sha = (bytes: Uint8Array) => `sha-512=:${b64(sha512(bytes))}:`;

  function signedReply(
    body: string,
    options: { createdAt?: number; keyId?: string; secretKey?: Uint8Array; context?: TestContext | Uint8Array } = {},
  ): SignedResponse {
    const nonce = "q3JpX0dLm9wT2fV8aZcE1uYbN4sRhK7d";
    const path = "/v1/accounts/a/licenses/actions/validate-key";
    const requestBody = encoder.encode('{"key":"K"}');
    const bodyBytes = encoder.encode(body);
    const params = `("@status" "content-digest" "@method";req "@path";req "content-digest";req);created=${
      options.createdAt ?? 1_764_460_800
    };keyid="${options.keyId ?? signer.kid}";alg="ml-dsa-87";nonce="${nonce}"`;
    const base = [
      '"@status": 200',
      `"content-digest": ${sha(bodyBytes)}`,
      '"@method";req: POST',
      `"@path";req: ${path}`,
      `"content-digest";req: ${sha(requestBody)}`,
      `"@signature-params": ${params}`,
    ].join("\n");
    const signature = sign(
      encoder.encode(base),
      options.secretKey ?? signer.secretKey,
      options.context ?? CONTEXT.validationResponse,
    );
    return {
      status: 200,
      text: envelopeWith({
        body: b64(bodyBytes),
        content_digest: sha(bodyBytes),
        signature_input: `sig1=${params}`,
        signature: `sig1=:${b64(signature)}:`,
      }),
      method: "POST",
      pathname: path,
      nonce,
      requestBody,
    };
  }

  const BODY = '{"data":{},"meta":{"ts":"2025-11-30T00:00:00.000Z"}}';

  it("accepts a reply built with the helper (the helper is faithful)", () => {
    expect(verifyResponseSignature(signedReply(BODY), { keySet: SELF_KEY_SET })).toBe(BODY);
  });

  it.each([CONTEXT.licenseFile, CONTEXT.machineFile, CONTEXT.offlineProof])(
    "refuses a reply signed under the %s context",
    (context) => {
      expect(() => verifyResponseSignature(signedReply(BODY, { context }), { keySet: SELF_KEY_SET })).toThrow(
        /does not verify/,
      );
    },
  );

  it("refuses a reply signed with an empty context", () => {
    expect(() =>
      verifyResponseSignature(signedReply(BODY, { context: new Uint8Array() }), { keySet: SELF_KEY_SET }),
    ).toThrow(/does not verify/);
  });

  it("verifies with the keyid key only: a reply signed by another held key is refused", () => {
    // Both keys are trusted, but the reply names the first and was signed by
    // the second: trying every key would let a retired key's verdicts pass.
    const both = SigningKeySet.fromPublicKeys([signerKey.spkiBase64, otherKey.spkiBase64]);
    const reply = signedReply(BODY, { keyId: signer.kid, secretKey: otherKey.secretKey });
    expect(() => verifyResponseSignature(reply, { keySet: both })).toThrow(/does not verify/);
    const honest = signedReply(BODY, { keyId: signingKeyId(otherKey.spkiBase64), secretKey: otherKey.secretKey });
    expect(verifyResponseSignature(honest, { keySet: both })).toBe(BODY);
  });

  it("rejects a correctly signed reply whose body is not JSON", () => {
    expect(() => verifyResponseSignature(signedReply("not json"), { keySet: SELF_KEY_SET })).toThrow(
      /signed body is not JSON/,
    );
  });

  it.each([
    ["has no meta.ts", '{"data":{},"meta":{}}'],
    ["has a non-string ts", '{"data":{},"meta":{"ts":12}}'],
    ["has an unparseable ts", '{"data":{},"meta":{"ts":"yesterday"}}'],
    ["is not an object", "[1]"],
    ["is a number", "42"],
    ["is null", "null"],
  ])("rejects a correctly signed reply that %s", (_label, body) => {
    expect(() => verifyResponseSignature(signedReply(body), { keySet: SELF_KEY_SET })).toThrow(/no timestamp/);
  });

  it("rejects a created time more than 60 s from the signed ts, without reading the local clock", () => {
    expect(() =>
      verifyResponseSignature(signedReply(BODY, { createdAt: 1_764_460_861 }), { keySet: SELF_KEY_SET }),
    ).toThrow(/within 60 s/);
    expect(verifyResponseSignature(signedReply(BODY, { createdAt: 1_764_460_860 }), { keySet: SELF_KEY_SET })).toBe(
      BODY,
    );
  });

  it("uses the whole pathname when it has no /v1/ segment (and so cannot match)", () => {
    const reply = { ...signedReply(BODY), pathname: "/other/path" };
    expect(() => verifyResponseSignature(reply, { keySet: SELF_KEY_SET })).toThrow(/does not verify/);
  });

  it("falls back to the top-level ts when the reply has no meta (flat quick-validate shape)", () => {
    const flat = '{"ts":"2025-11-30T00:00:00.000Z","valid":true}';
    expect(verifyResponseSignature(signedReply(flat), { keySet: SELF_KEY_SET })).toBe(flat);
  });

  it("rejects a signed body that is not UTF-8", () => {
    const reply = signedReply(BODY);
    const envelope = JSON.parse(reply.text) as { meta: { signed: Record<string, string> } };
    const bytes = Uint8Array.from([0xff, 0xfe, 0x7b, 0x7d]);
    envelope.meta.signed.body = b64(bytes);
    envelope.meta.signed.content_digest = sha(bytes);
    expect(() => verifyResponseSignature({ ...reply, text: JSON.stringify(envelope) }, { keySet: SELF_KEY_SET })).toThrow(
      ResponseSignatureError,
    );
  });
});

describe("unsigned responses", () => {
  const unsigned: SignedResponse = {
    status: 200,
    text: '{"data":{},"meta":{"valid":true}}',
    method: "POST",
    pathname: "/v1/x",
    nonce: "n".repeat(32),
  };

  it("pass through unverified when the signature is not required", () => {
    expect(verifyResponseSignature(unsigned, { keySet: KEY_SET })).toBeUndefined();
  });

  it("raise RESPONSE_SIGNATURE_MISSING when it is required", () => {
    expect(failureOf(() => verifyResponseSignature(unsigned, { keySet: KEY_SET, require: true })).code).toBe(
      "RESPONSE_SIGNATURE_MISSING",
    );
  });

  it("raise RESPONSE_SIGNATURE_MISSING for a body that is not JSON when it is required", () => {
    expect(
      failureOf(() => verifyResponseSignature({ ...unsigned, text: "<html>" }, { keySet: KEY_SET, require: true })).code,
    ).toBe("RESPONSE_SIGNATURE_MISSING");
  });

  it("treat a body that carries meta.signed as signed, so a broken one is invalid rather than unsigned", () => {
    const text = '{"meta":{"signed":{"body":"e30="}}}';
    expect(failureOf(() => verifyResponseSignature({ ...unsigned, text }, { keySet: KEY_SET })).code).toBe(
      "RESPONSE_SIGNATURE_INVALID",
    );
  });
});

describe("nonce", () => {
  it("is 32 characters of base64url and fresh each time", async () => {
    const a = await generateNonce();
    const b = await generateNonce();
    expect(a).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(a).not.toBe(b);
  });

  it("is sent in the documented Tamga-Accept-Signature form", () => {
    expect(acceptSignatureHeader("abc")).toBe('algorithm="ml-dsa-87"; nonce="abc"');
  });
});

describe("through the client", () => {
  const validateKey = caseNamed("valid_validate_key_with_body");
  const validateById = caseNamed("valid_validate_by_id_with_body");
  const quick = caseNamed("valid_quick_validate_no_body_flat_reply");
  const otherProduct = caseNamed("valid_but_other_product");
  const accountId = "01936f3e-0000-7000-8000-00000000a001";
  const licenseId = "01936f3e-0000-7000-8000-00000000b001";
  const fingerprint = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

  function respondWith(testCase: VectorCase) {
    const fetchMock = vi.fn().mockImplementation(
      async () =>
        new Response(testCase.response.envelope, {
          status: testCase.response.status,
          headers: { "Content-Type": "application/vnd.api+json" },
        }),
    );
    vi.stubGlobal("fetch", fetchMock);
    return fetchMock;
  }

  function client(testCase: VectorCase, extra: { require?: boolean; productId?: string } = {}): TamgaClient {
    return new TamgaClient({
      accountId,
      baseUrl: "https://api.tamga.sh",
      ...(extra.productId !== undefined ? { productId: extra.productId } : {}),
      responseSigning: { keySet: KEY_SET, require: extra.require ?? false, generateNonce: () => nonceOf(testCase) },
    });
  }

  it("validate-key: sends the vector's request body verbatim and returns the verified inner body", async () => {
    const fetchMock = respondWith(validateKey);

    const result = await client(validateKey).validateByKey("TAMGA-VECTOR-KEY-0001", {
      scope: { product: VECTORS.expected_product_id, fingerprint },
    });

    const [, init] = fetchMock.mock.calls[0] as [URL, RequestInit];
    expect(init.body).toBe(validateKey.request.body);
    const headers = new Headers(init.headers);
    expect(headers.get("Tamga-Accept-Signature")).toBe(validateKey.request.headers["Tamga-Accept-Signature"]);
    // Compression is fine now that the signature travels in the body.
    expect(headers.has("Accept-Encoding")).toBe(false);
    expect(result.meta.valid).toBe(true);
    expect(result.license?.id).toBe(licenseId);
  });

  it("validate by id: sends the vector's request body verbatim and accepts the signed reply", async () => {
    const fetchMock = respondWith(validateById);

    const result = await client(validateById).validateById(licenseId, {
      scope: { product: VECTORS.expected_product_id, fingerprint },
    });

    expect((fetchMock.mock.calls[0] as [URL, RequestInit])[1].body).toBe(validateById.request.body);
    expect(result.meta.valid).toBe(true);
  });

  it("quick-validate: no body, the 4-component reply, and the flat reply verified against its top-level ts", async () => {
    const fetchMock = respondWith(quick);

    const result = await client(quick).quickValidate(licenseId);

    expect((fetchMock.mock.calls[0] as [URL, RequestInit])[1].body).toBeUndefined();
    expect(result).toEqual({ ts: "2025-11-30T00:00:00.000Z", valid: true, detail: "is valid", code: "VALID" });
  });

  it.each([
    "tampered_body_valid_flipped",
    "stripped_request_body",
    "downgrade_4_component_reply_to_request_with_body",
    "replayed_with_other_request_nonce",
    "created_far_from_meta_ts",
  ])("raises on %s and never returns its verdict", async (name) => {
    const testCase = caseNamed(name);
    respondWith(testCase);
    await expect(
      client(testCase).validateByKey("TAMGA-VECTOR-KEY-0001", {
        scope: { product: VECTORS.expected_product_id, fingerprint },
      }),
    ).rejects.toMatchObject({ code: "RESPONSE_SIGNATURE_INVALID" });
  });

  it("raises on a 5-component reply to a request without a body", async () => {
    const five = caseNamed("five_component_reply_to_request_without_body");
    respondWith(five);
    await expect(client(five).quickValidate(licenseId)).rejects.toMatchObject({
      code: "RESPONSE_SIGNATURE_INVALID",
    });
  });

  it("raises RESPONSE_SIGNATURE_MISSING for an unsigned reply when require is set", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async () => new Response(validateKey.response.body, { status: 200 })),
    );
    await expect(client(validateKey, { require: true }).validateByKey("K")).rejects.toMatchObject({
      code: "RESPONSE_SIGNATURE_MISSING",
    });
  });

  it("passes an unsigned reply through when require is not set", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async () => new Response(validateKey.response.body, { status: 200 })),
    );
    await expect(client(validateKey).validateByKey("K")).resolves.toMatchObject({ meta: { valid: true } });
  });

  it("does not verify a non-2xx reply: it surfaces as the usual typed error", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(
        async () =>
          new Response(JSON.stringify({ errors: [{ status: "404", code: "NOT_FOUND", detail: "no" }] }), {
            status: 404,
          }),
      ),
    );
    await expect(client(validateKey, { require: true }).validateByKey("K")).rejects.toMatchObject({
      code: "NOT_FOUND",
    });
  });

  it("flips a correctly signed reply for another product to PRODUCT_SCOPE_MISMATCH (vector expectation)", async () => {
    expect(otherProduct.outcome.client_scope_assertion).toBe("PRODUCT_SCOPE_MISMATCH");
    respondWith(otherProduct);
    const result = await client(otherProduct).validateByKey("TAMGA-VECTOR-KEY-0001", {
      scope: { product: VECTORS.expected_product_id, fingerprint },
    });
    expect(result.meta).toMatchObject({ valid: false, code: "PRODUCT_SCOPE_MISMATCH" });
  });

  it("generates a fresh 32-character nonce itself when none is injected", async () => {
    // An unsigned reply: this checks the nonce that goes out, not the verdict.
    const fetchMock = vi
      .fn()
      .mockImplementation(async () => new Response(validateKey.response.body, { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const plain = new TamgaClient({
      accountId,
      baseUrl: "https://api.tamga.sh",
      responseSigning: { keySet: KEY_SET },
    });
    await plain.validateByKey("K");
    await plain.validateByKey("K");
    const nonces = fetchMock.mock.calls.map((call) => {
      const header = new Headers((call as [URL, RequestInit])[1].headers).get("Tamga-Accept-Signature") as string;
      return (/nonce="([^"]+)"/.exec(header) as RegExpExecArray)[1];
    });
    expect(nonces[0]).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(nonces[0]).not.toBe(nonces[1]);
  });

  it("does not send the header when response signing is not configured", async () => {
    const fetchMock = respondWith(validateKey);
    vi.stubGlobal(
      "fetch",
      fetchMock.mockImplementation(async () => new Response(validateKey.response.body, { status: 200 })),
    );
    await new TamgaClient({ accountId, baseUrl: "https://api.tamga.sh" }).validateByKey("K");
    const [, init] = fetchMock.mock.calls[0] as [URL, RequestInit];
    expect(new Headers(init.headers).has("Tamga-Accept-Signature")).toBe(false);
  });
});
