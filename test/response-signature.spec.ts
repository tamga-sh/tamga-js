/**
 * A5: signed validation responses, against the shared golden vectors
 * (`test/fixtures/security-hardening/response-signature.json`) and through the
 * client.
 */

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
  request: { method: string; path: string; tamga_accept_signature: string };
  response: { status: number; body: string; headers: Record<string, string> };
  expect: string;
}
interface Vectors {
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

function nonceOf(testCase: VectorCase): string {
  const match = /nonce="([^"]+)"/.exec(testCase.request.tamga_accept_signature);
  return (match as RegExpExecArray)[1] as string;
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
    },
    { keySet: KEY_SET, require },
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("response-signature vectors", () => {
  it("covers all six cases", () => {
    expect(VECTORS.cases.map((c) => c.name)).toEqual([
      "valid",
      "tampered_body_valid_flipped",
      "replayed_with_other_request_nonce",
      "replayed_on_other_path",
      "created_far_from_meta_ts",
      "valid_but_other_product",
    ]);
  });

  it("the vector key id is the kid of the vector key", () => {
    expect(KEY_SET.has(VECTORS.kid)).toBe(true);
  });

  it.each(["valid", "valid_but_other_product"])("verifies %s", (name) => {
    const testCase = VECTORS.cases.find((c) => c.name === name) as VectorCase;
    expect(verify(testCase)).toBe(true);
  });

  it.each([
    "tampered_body_valid_flipped",
    "replayed_with_other_request_nonce",
    "replayed_on_other_path",
    "created_far_from_meta_ts",
  ])("rejects %s with RESPONSE_SIGNATURE_INVALID", (name) => {
    const testCase = VECTORS.cases.find((c) => c.name === name) as VectorCase;
    let error: unknown;
    try {
      verify(testCase);
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(ResponseSignatureError);
    expect((error as ResponseSignatureError).code).toBe("RESPONSE_SIGNATURE_INVALID");
  });

  it("rejects the valid vector when the key set holds only another key", () => {
    const valid = VECTORS.cases[0] as VectorCase;
    const other = SigningKeySet.fromPublicKeys([VECTORS.other_public_key_b64]);
    expect(() =>
      verifyResponseSignature(
        {
          status: 200,
          headers: new Headers(valid.response.headers),
          bytes: new TextEncoder().encode(valid.response.body),
          method: "POST",
          pathname: valid.request.path,
          nonce: nonceOf(valid),
        },
        { keySet: other },
      ),
    ).toThrow(ResponseSignatureError);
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
        { status: 200, headers, bytes: new TextEncoder().encode(valid.response.body), method: "POST", pathname: valid.request.path, nonce: nonceOf(valid) },
        { keySet: KEY_SET },
      ),
    ).toThrow(/expected form/);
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
  const valid = VECTORS.cases[0] as VectorCase;
  const otherProduct = VECTORS.cases[5] as VectorCase;
  const accountId = "01936f3e-0000-7000-8000-00000000a001";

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

  function client(extra: { require?: boolean; productId?: string } = {}): TamgaClient {
    return new TamgaClient({
      accountId,
      baseUrl: "https://api.tamga.sh",
      ...(extra.productId !== undefined ? { productId: extra.productId } : {}),
      responseSigning: { keySet: KEY_SET, require: extra.require ?? false, generateNonce: () => nonceOf(valid) },
    });
  }

  it("sends Tamga-Accept-Signature with the injected nonce and accepts the valid vector", async () => {
    const fetchMock = respondWith(valid);

    const result = await client().validateByKey("KEY-1");

    const [, init] = fetchMock.mock.calls[0] as [URL, RequestInit];
    expect(new Headers(init.headers).get("Tamga-Accept-Signature")).toBe(
      valid.request.tamga_accept_signature,
    );
    expect(result.meta.valid).toBe(true);
  });

  it("raises on a tampered body and never returns its verdict", async () => {
    respondWith(VECTORS.cases[1] as VectorCase);
    await expect(client().validateByKey("KEY-1")).rejects.toMatchObject({
      code: "RESPONSE_SIGNATURE_INVALID",
    });
  });

  it("raises RESPONSE_SIGNATURE_MISSING for an unsigned reply when require is set", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async () => new Response(valid.response.body, { status: 200 })),
    );
    await expect(client({ require: true }).validateByKey("KEY-1")).rejects.toMatchObject({
      code: "RESPONSE_SIGNATURE_MISSING",
    });
  });

  it("passes an unsigned reply through when require is not set", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async () => new Response(valid.response.body, { status: 200 })),
    );
    await expect(client().validateByKey("KEY-1")).resolves.toMatchObject({ meta: { valid: true } });
  });

  it("flips a correctly signed reply for another product to PRODUCT_SCOPE_MISMATCH on a product-pinned client", async () => {
    respondWith(otherProduct);
    const result = await client({ productId: VECTORS.expected_product_id }).validateByKey("KEY-1");
    expect(result.meta).toMatchObject({ valid: false, code: "PRODUCT_SCOPE_MISMATCH" });
  });

  it("does not send the header when response signing is not configured", async () => {
    const fetchMock = respondWith(valid);
    await new TamgaClient({ accountId, baseUrl: "https://api.tamga.sh" }).validateByKey("KEY-1");
    const [, init] = fetchMock.mock.calls[0] as [URL, RequestInit];
    expect(new Headers(init.headers).has("Tamga-Accept-Signature")).toBe(false);
  });
});
