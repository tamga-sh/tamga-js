/**
 * A5: signed validation responses, against the shared golden vectors
 * (`test/fixtures/security-hardening/response-signature.json`, version 2,
 * 11 cases) and through the client.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";

import { TamgaClient } from "../src/client.js";
import { SigningKeySet } from "../src/checkout/keySet.js";
import { ResponseSignatureError } from "../src/errors.js";
import {
  acceptSignatureHeader,
  generateNonce,
  verifyResponseSignature,
} from "../src/internal/responseSignature.js";

interface VectorCase {
  name: string;
  request: {
    method: string;
    path: string;
    body: string | null;
    headers: { "Tamga-Accept-Signature": string };
  };
  response: { status: number; body: string; headers: Record<string, string> };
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
  other_public_key_b64: string;
  expected_product_id: string;
  cases: VectorCase[];
}

const VECTORS = JSON.parse(
  readFileSync(new URL("./fixtures/security-hardening/response-signature.json", import.meta.url), "utf8"),
) as Vectors;
const KEY_SET = SigningKeySet.fromPublicKeys([VECTORS.public_key_b64]);

/** A fragment of the error message that names each verification step of the contract's order. */
const STEP_MESSAGE: Record<string, RegExp> = {
  form: /not in the expected form/,
  nonce: /nonce does not match/,
  content_digest: /Content-Digest does not match/,
  signature: /does not verify/,
  skew: /within 60 s/,
};

function nonceOf(testCase: VectorCase): string {
  const match = /nonce="([^"]+)"/.exec(testCase.request.headers["Tamga-Accept-Signature"]);
  return (match as RegExpExecArray)[1] as string;
}

function caseNamed(name: string): VectorCase {
  const found = VECTORS.cases.find((c) => c.name === name);
  if (found === undefined) throw new Error(`no vector ${name}`);
  return found;
}

function verify(testCase: VectorCase, require = false): boolean {
  return verifyResponseSignature(
    {
      status: testCase.response.status,
      headers: new Headers(testCase.response.headers),
      bytes: new TextEncoder().encode(testCase.response.body),
      method: testCase.request.method,
      pathname: testCase.request.path,
      nonce: nonceOf(testCase),
      requestBody: testCase.request.body === null ? undefined : new TextEncoder().encode(testCase.request.body),
    },
    { keySet: KEY_SET, require },
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("response-signature vectors (version 2)", () => {
  it("is the version-2 file with all eleven cases", () => {
    expect(VECTORS.version).toBe(2);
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
  });

  it.each(VECTORS.cases.map((c) => [c.name, c] as const))("%s", (_name, testCase) => {
    if (testCase.outcome.verification === "OK") {
      expect(verify(testCase)).toBe(true);
      return;
    }
    let error: unknown;
    try {
      verify(testCase);
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(ResponseSignatureError);
    expect((error as ResponseSignatureError).code).toBe("RESPONSE_SIGNATURE_INVALID");
    // The first failing step, in the contract's order, is the one reported.
    expect((error as Error).message).toMatch(STEP_MESSAGE[testCase.outcome.failed_step as string] as RegExp);
  });

  it("rejects a valid vector when the key set holds only another key", () => {
    const other = SigningKeySet.fromPublicKeys([VECTORS.other_public_key_b64]);
    const valid = VECTORS.cases[0] as VectorCase;
    expect(() =>
      verifyResponseSignature(
        {
          status: 200,
          headers: new Headers(valid.response.headers),
          bytes: new TextEncoder().encode(valid.response.body),
          method: "POST",
          pathname: valid.request.path,
          nonce: nonceOf(valid),
          requestBody: new TextEncoder().encode(valid.request.body as string),
        },
        { keySet: other },
      ),
    ).toThrow(/does not verify/);
  });

  it("matches a path behind a reverse-proxy prefix by cutting at /v1/", () => {
    const valid = VECTORS.cases[0] as VectorCase;
    expect(
      verifyResponseSignature(
        {
          status: 200,
          headers: new Headers(valid.response.headers),
          bytes: new TextEncoder().encode(valid.response.body),
          method: "POST",
          pathname: `/tamga${valid.request.path}`,
          nonce: nonceOf(valid),
          requestBody: new TextEncoder().encode(valid.request.body as string),
        },
        { keySet: KEY_SET },
      ),
    ).toBe(true);
  });

  it("treats an empty request body as no body (the 4-component form)", () => {
    const quick = caseNamed("valid_quick_validate_no_body_flat_reply");
    expect(
      verifyResponseSignature(
        {
          status: 200,
          headers: new Headers(quick.response.headers),
          bytes: new TextEncoder().encode(quick.response.body),
          method: "GET",
          pathname: quick.request.path,
          nonce: nonceOf(quick),
          requestBody: new Uint8Array(),
        },
        { keySet: KEY_SET },
      ),
    ).toBe(true);
  });

  it("refuses a Signature-Input that is not in the strict canonical form", () => {
    const valid = VECTORS.cases[0] as VectorCase;
    const headers = new Headers(valid.response.headers);
    headers.set("Signature-Input", (headers.get("Signature-Input") as string).replace('alg="ed25519"', 'alg="ed25519" '));
    expect(() =>
      verifyResponseSignature(
        {
          status: 200,
          headers,
          bytes: new TextEncoder().encode(valid.response.body),
          method: "POST",
          pathname: valid.request.path,
          nonce: nonceOf(valid),
          requestBody: new TextEncoder().encode(valid.request.body as string),
        },
        { keySet: KEY_SET },
      ),
    ).toThrow(/expected form/);
  });

  it("reads the request digest from nowhere but the bytes it sent: a request Content-Digest header is not consulted", () => {
    const valid = VECTORS.cases[0] as VectorCase;
    const headers = new Headers(valid.response.headers);
    // A hostile relay planting a request digest in the reply changes nothing.
    headers.set("Content-Digest-Req", "sha-256=:AAAA:");
    expect(
      verifyResponseSignature(
        {
          status: 200,
          headers,
          bytes: new TextEncoder().encode(valid.response.body),
          method: "POST",
          pathname: valid.request.path,
          nonce: nonceOf(valid),
          requestBody: new TextEncoder().encode(valid.request.body as string),
        },
        { keySet: KEY_SET },
      ),
    ).toBe(true);
  });

  it("rejects malformed Signature, bad base64 and a short signature", () => {
    const valid = VECTORS.cases[0] as VectorCase;
    const run = (signature: string) => {
      const headers = new Headers(valid.response.headers);
      headers.set("Signature", signature);
      return () =>
        verifyResponseSignature(
          {
            status: 200,
            headers,
            bytes: new TextEncoder().encode(valid.response.body),
            method: "POST",
            pathname: valid.request.path,
            nonce: nonceOf(valid),
            requestBody: new TextEncoder().encode(valid.request.body as string),
          },
          { keySet: KEY_SET },
        );
    };
    expect(run("nonsense")).toThrow(/Signature is not in the expected form/);
    expect(run("sig1=:AAAA:")).toThrow(/wrong length/);
    // Well-formed by the header grammar, but not a whole number of base64 quanta.
    expect(run("sig1=:AAAAA=:")).toThrow(/not valid base64/);
  });

  /**
   * A reply signed for real with the vector key (seed 01 02 .. 20), so the
   * checks *after* the signature — body parse, timestamp, skew — can be reached
   * with a body the vector files do not contain.
   */
  function signedReply(body: string, createdAt = 1_764_460_800) {
    const seed = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
    const nonce = "q3JpX0dLm9wT2fV8aZcE1uYbN4sRhK7d";
    const path = "/v1/accounts/a/licenses/actions/validate-key";
    const requestBody = '{"key":"K"}';
    const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");
    const sha = (text: string) => `sha-256=:${b64(sha256(new TextEncoder().encode(text)))}:`;
    const params = `("@status" "content-digest" "@method";req "@path";req "content-digest";req);created=${createdAt};keyid="${VECTORS.kid}";alg="ed25519";nonce="${nonce}"`;
    const base = [
      '"@status": 200',
      `"content-digest": ${sha(body)}`,
      '"@method";req: POST',
      `"@path";req: ${path}`,
      `"content-digest";req: ${sha(requestBody)}`,
      `"@signature-params": ${params}`,
    ].join("\n");
    const signature = ed25519.sign(new TextEncoder().encode(base), seed);
    return {
      status: 200,
      headers: new Headers({
        "Content-Digest": sha(body),
        "Signature-Input": `sig1=${params}`,
        Signature: `sig1=:${b64(signature)}:`,
      }),
      bytes: new TextEncoder().encode(body),
      method: "POST",
      pathname: path,
      nonce,
      requestBody: new TextEncoder().encode(requestBody),
    };
  }

  it("accepts a self-signed reply built with the vector key (the helper is faithful)", () => {
    const ok = signedReply('{"data":{},"meta":{"ts":"2025-11-30T00:00:00.000Z"}}');
    expect(verifyResponseSignature(ok, { keySet: KEY_SET })).toBe(true);
  });

  it("rejects a correctly signed reply whose body is not JSON", () => {
    expect(() => verifyResponseSignature(signedReply("not json"), { keySet: KEY_SET })).toThrow(/body is not JSON/);
  });

  it.each([
    ["has no meta.ts", '{"data":{},"meta":{}}'],
    ["has a non-string ts", '{"data":{},"meta":{"ts":12}}'],
    ["has an unparseable ts", '{"data":{},"meta":{"ts":"yesterday"}}'],
    ["is not an object", "[1]"],
  ])("rejects a correctly signed reply that %s", (_label, body) => {
    expect(() => verifyResponseSignature(signedReply(body), { keySet: KEY_SET })).toThrow(/no signed timestamp/);
  });

  it.each([["a number", "42"], ["null", "null"]])("rejects a correctly signed reply whose body is %s", (_label, body) => {
    expect(() => verifyResponseSignature(signedReply(body), { keySet: KEY_SET })).toThrow(/no signed timestamp/);
  });

  it("uses the whole pathname when it has no /v1/ segment (and so cannot match)", () => {
    const reply = { ...signedReply('{"data":{},"meta":{"ts":"2025-11-30T00:00:00.000Z"}}'), pathname: "/other/path" };
    expect(() => verifyResponseSignature(reply, { keySet: KEY_SET })).toThrow(/does not verify/);
  });

  it("falls back to the top-level ts when the reply has no meta (flat quick-validate shape)", () => {
    const reply = signedReply('{"ts":"2025-11-30T00:00:00.000Z","valid":true}');
    expect(verifyResponseSignature(reply, { keySet: KEY_SET })).toBe(true);
  });
});

describe("unsigned responses", () => {
  const unsigned = { status: 200, headers: new Headers(), bytes: new Uint8Array(), method: "POST", pathname: "/v1/x", nonce: "n".repeat(32) };

  it("pass through unverified when the signature is not required", () => {
    expect(verifyResponseSignature(unsigned, { keySet: KEY_SET })).toBe(false);
  });

  it("raise RESPONSE_SIGNATURE_MISSING when it is required", () => {
    let error: unknown;
    try {
      verifyResponseSignature(unsigned, { keySet: KEY_SET, require: true });
    } catch (e) {
      error = e;
    }
    expect((error as ResponseSignatureError).code).toBe("RESPONSE_SIGNATURE_MISSING");
  });

  it("treat a partial set of signature headers as invalid, not as unsigned", () => {
    const headers = new Headers({ Signature: "sig1=:AAAA:" });
    expect(() => verifyResponseSignature({ ...unsigned, headers }, { keySet: KEY_SET })).toThrow(
      ResponseSignatureError,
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
    expect(acceptSignatureHeader("abc")).toBe('algorithm="ed25519"; nonce="abc"');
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
        new Response(testCase.response.body, {
          status: testCase.response.status,
          headers: testCase.response.headers,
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

  it("validate-key: sends the vector's request body verbatim and accepts the signed reply", async () => {
    const fetchMock = respondWith(validateKey);

    const result = await client(validateKey).validateByKey("TAMGA-VECTOR-KEY-0001", {
      scope: { product: VECTORS.expected_product_id, fingerprint },
    });

    const [, init] = fetchMock.mock.calls[0] as [URL, RequestInit];
    expect(init.body).toBe(validateKey.request.body);
    expect(new Headers(init.headers).get("Tamga-Accept-Signature")).toBe(
      validateKey.request.headers["Tamga-Accept-Signature"],
    );
    expect(result.meta.valid).toBe(true);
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

  it("raises on a tampered body and never returns its verdict", async () => {
    const tampered = caseNamed("tampered_body_valid_flipped");
    respondWith(tampered);
    await expect(
      client(tampered).validateByKey("TAMGA-VECTOR-KEY-0001", {
        scope: { product: VECTORS.expected_product_id, fingerprint },
      }),
    ).rejects.toMatchObject({ code: "RESPONSE_SIGNATURE_INVALID" });
  });

  it("raises on a stripped request body: the server signed a different request than the one sent", async () => {
    const stripped = caseNamed("stripped_request_body");
    respondWith(stripped);
    await expect(
      client(stripped).validateByKey("TAMGA-VECTOR-KEY-0001", {
        scope: { product: VECTORS.expected_product_id, fingerprint },
      }),
    ).rejects.toMatchObject({ code: "RESPONSE_SIGNATURE_INVALID" });
  });

  it("raises on a 4-component reply to a request that had a body (downgrade)", async () => {
    const downgrade = caseNamed("downgrade_4_component_reply_to_request_with_body");
    respondWith(downgrade);
    await expect(
      client(downgrade).validateByKey("TAMGA-VECTOR-KEY-0001", {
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
    await new TamgaClient({ accountId, baseUrl: "https://api.tamga.sh" }).validateByKey("K");
    const [, init] = fetchMock.mock.calls[0] as [URL, RequestInit];
    expect(new Headers(init.headers).has("Tamga-Accept-Signature")).toBe(false);
  });
});
