/**
 * 2026-12-01 server implementation notes: how the SDK maps the codes the
 * validation endpoints can answer with, and that a signed reply is hashed
 * over exactly the bytes on the wire.
 */

import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";

import { TamgaClient } from "../src/client.js";
import { SigningKeySet } from "../src/checkout/keySet.js";
import {
  ApiError,
  LicenseExpiredError,
  LicenseSuspendedError,
  SigningKeyMissingError,
  apiErrorFromResponseBody,
} from "../src/errors.js";
import { verifyResponseSignature } from "../src/internal/responseSignature.js";

afterEach(() => {
  vi.unstubAllGlobals();
});

const errorBody = (status: number, code: string, detail = "d") => ({
  errors: [{ status: String(status), code, detail }],
});

function respondWithError(status: number, code: string) {
  const fetchMock = vi.fn().mockImplementation(
    async () =>
      new Response(JSON.stringify(errorBody(status, code)), {
        status,
        headers: { "Content-Type": "application/vnd.api+json" },
      }),
  );
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function client(extra: Record<string, unknown> = {}): TamgaClient {
  return new TamgaClient({ accountId: "acct", baseUrl: "https://api.tamga.sh", ...extra });
}

describe("error mapping keys on the code, never on the HTTP status", () => {
  it.each([
    [401, "LICENSE_SUSPENDED", LicenseSuspendedError],
    [422, "LICENSE_SUSPENDED", LicenseSuspendedError],
    [401, "LICENSE_EXPIRED", LicenseExpiredError],
    [422, "LICENSE_EXPIRED", LicenseExpiredError],
  ] as const)("%i %s maps to the same typed error at either status", (status, code, type) => {
    const error = apiErrorFromResponseBody(status, errorBody(status, code));
    expect(error).toBeInstanceOf(type);
    expect(error.status).toBe(status);
    expect(error.code).toBe(code);
  });

  it.each([401, 422])("a %i LICENSE_SUSPENDED from a validation call raises LicenseSuspendedError", async (status) => {
    respondWithError(status, "LICENSE_SUSPENDED");
    await expect(client().validateByKey("K")).rejects.toBeInstanceOf(LicenseSuspendedError);
  });

  it("BODY_INVALID is a 422 for a rejected validate-key body, kept with its code and status", async () => {
    respondWithError(422, "BODY_INVALID");
    const error = await client()
      .validateByKey("K", { scope: { product: "p" } })
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).code).toBe("BODY_INVALID");
    expect((error as ApiError).status).toBe(422);
  });

  it("does not assume a status for BODY_INVALID: a 400 from an older server maps the same way", () => {
    const error = apiErrorFromResponseBody(400, errorBody(400, "BODY_INVALID"));
    expect(error.code).toBe("BODY_INVALID");
    expect(error.status).toBe(400);
  });
});

describe("SIGNING_KEY_MISSING", () => {
  const keySet = SigningKeySet.fromPublicKeys(["ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ="]);

  it.each([false, true])(
    "surfaces as a typed error from a signed validate call, with require=%s, never as a downgrade",
    async (require) => {
      // The server never answers unsigned in this case: it answers 422.
      respondWithError(422, "SIGNING_KEY_MISSING");
      const error = await client({ responseSigning: { keySet, require } })
        .validateByKey("K")
        .catch((e: unknown) => e);
      expect(error).toBeInstanceOf(SigningKeyMissingError);
      expect((error as SigningKeyMissingError).status).toBe(422);
    },
  );

  it("is raised for quick-validate and validate-by-id as well", async () => {
    respondWithError(422, "SIGNING_KEY_MISSING");
    const signed = client({ responseSigning: { keySet } });
    await expect(signed.validateById("lic-1")).rejects.toBeInstanceOf(SigningKeyMissingError);
    await expect(signed.quickValidate("lic-1")).rejects.toBeInstanceOf(SigningKeyMissingError);
  });
});

describe("no content-coding: the digest is over the bytes on the wire", () => {
  const VECTORS = JSON.parse(
    readFileSync(new URL("./fixtures/security-hardening/response-signature.json", import.meta.url), "utf8"),
  ) as {
    public_key_b64: string;
    cases: Array<{
      request: { method: string; path: string; body: string | null; headers: Record<string, string> };
      response: { status: number; body: string; headers: Record<string, string> };
    }>;
  };
  const valid = VECTORS.cases[0] as (typeof VECTORS.cases)[number];
  const nonce = (/nonce="([^"]+)"/.exec(valid.request.headers["Tamga-Accept-Signature"] as string) as RegExpExecArray)[1] as string;
  const keySet = SigningKeySet.fromPublicKeys([VECTORS.public_key_b64]);

  it("asks for an identity-coded reply on every signed request", async () => {
    const fetchMock = vi.fn().mockImplementation(async () => new Response(valid.response.body, { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    await client({ responseSigning: { keySet } }).validateByKey("K");
    const [, init] = fetchMock.mock.calls[0] as [URL, RequestInit];
    expect(new Headers(init.headers).get("Accept-Encoding")).toBe("identity");
  });

  it("does not touch Accept-Encoding on a request that asks for no signature", async () => {
    const fetchMock = vi.fn().mockImplementation(async () => new Response(valid.response.body, { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    await client().validateByKey("K");
    const [, init] = fetchMock.mock.calls[0] as [URL, RequestInit];
    expect(new Headers(init.headers).has("Accept-Encoding")).toBe(false);
  });

  it.each(["gzip", "br", "deflate", "zstd"])(
    "refuses a signed reply that is %s-coded: its wire bytes are not the bytes that were hashed",
    (coding) => {
      const headers = new Headers(valid.response.headers);
      headers.set("Content-Encoding", coding);
      expect(() =>
        verifyResponseSignature(
          {
            status: 200,
            headers,
            bytes: new TextEncoder().encode(valid.response.body),
            method: "POST",
            pathname: valid.request.path,
            nonce,
            requestBody: new TextEncoder().encode(valid.request.body as string),
          },
          { keySet },
        ),
      ).toThrow(/content-coded/);
    },
  );

  it("accepts an explicit identity coding", () => {
    const headers = new Headers(valid.response.headers);
    headers.set("Content-Encoding", "identity");
    expect(
      verifyResponseSignature(
        {
          status: 200,
          headers,
          bytes: new TextEncoder().encode(valid.response.body),
          method: "POST",
          pathname: valid.request.path,
          nonce,
          requestBody: new TextEncoder().encode(valid.request.body as string),
        },
        { keySet },
      ),
    ).toBe(true);
  });
});
