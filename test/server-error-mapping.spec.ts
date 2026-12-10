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
import { fixedKey } from "./helpers/mlDsa.js";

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
  const keySet = SigningKeySet.fromPublicKeys([fixedKey("server-error-mapping").spkiBase64]);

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

describe("content-coding: the signature travels inside the body", () => {
  const VECTORS = JSON.parse(
    readFileSync(new URL("./fixtures/ml-dsa/response-signature.json", import.meta.url), "utf8"),
  ) as { public_key_b64: string; cases: Array<{ response: { body: string } }> };
  const valid = VECTORS.cases[0] as (typeof VECTORS.cases)[number];
  const keySet = SigningKeySet.fromPublicKeys([VECTORS.public_key_b64]);

  it.each([
    ["a signed request", { responseSigning: { keySet } }],
    ["an unsigned request", {}],
  ] as const)("leaves Accept-Encoding to the runtime on %s (fetch decodes before the envelope is read)", async (_label, options) => {
    const fetchMock = vi.fn().mockImplementation(async () => new Response(valid.response.body, { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    await client(options).validateByKey("K");
    const [, init] = fetchMock.mock.calls[0] as [URL, RequestInit];
    expect(new Headers(init.headers).has("Accept-Encoding")).toBe(false);
  });
});
