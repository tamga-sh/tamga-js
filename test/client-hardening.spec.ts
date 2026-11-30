/**
 * 2026-11 hardening, B2 + B5: product pin, validate-key scope, the client-side
 * scope assertion, activateMachine's rollback, checkout defaults, new server
 * codes and the v2 offline proof field.
 */

import { afterEach, describe, expect, it, vi } from "vitest";

import { TamgaClient } from "../src/client.js";
import {
  ActivationRollbackError,
  EncryptionRequiredError,
  LicenseExpiredError,
  LicenseSuspendedError,
  apiErrorFromResponseBody,
} from "../src/errors.js";
import { lastCall, mockJsonApiResponse, sentJsonBody } from "./helpers/mockFetch.js";

const PRODUCT_A = "prod-a";
const PRODUCT_B = "prod-b";

afterEach(() => {
  vi.unstubAllGlobals();
});

function client(extra: Record<string, unknown> = {}): TamgaClient {
  return new TamgaClient({
    accountId: "acct_1",
    baseUrl: "https://api.tamga.sh",
    auth: { kind: "bearer", token: "tok-1" },
    ...extra,
  });
}

function licenseFor(product: string, policy = "pol-1") {
  return {
    id: "lic-1",
    type: "licenses",
    attributes: { key: "K", product_id: product, policy_id: policy, status: "ACTIVE" },
  };
}

const VALID = { ts: "t", valid: true, detail: "ok", code: "VALID" };

describe("B5.1: validateByKey carries a scope", () => {
  it("sends the top-level scope member and nothing else new", async () => {
    const fetchMock = mockJsonApiResponse(licenseFor(PRODUCT_A), { meta: VALID });

    await client().validateByKey("KEY-1", { scope: { product: PRODUCT_A, policy: "pol-1" } });

    const [url, init] = lastCall(fetchMock);
    expect(url.pathname).toBe("/v1/accounts/acct_1/licenses/actions/validate-key");
    expect(sentJsonBody(init)).toEqual({ key: "KEY-1", scope: { product: PRODUCT_A, policy: "pol-1" } });
  });

  it("keeps the flat body when there is no scope and no pin", async () => {
    const fetchMock = mockJsonApiResponse(licenseFor(PRODUCT_A), { meta: VALID });
    await client().validateByKey("KEY-1");
    expect(sentJsonBody(lastCall(fetchMock)[1])).toEqual({ key: "KEY-1" });
  });

  it("strips the deprecated version and checksum members, as validateById does", async () => {
    const fetchMock = mockJsonApiResponse(licenseFor(PRODUCT_A), { meta: VALID });
    await client().validateByKey("KEY-1", { scope: { product: PRODUCT_A, version: "1", checksum: "c" } });
    expect(sentJsonBody(lastCall(fetchMock)[1])).toEqual({ key: "KEY-1", scope: { product: PRODUCT_A } });
  });
});

describe("B2: the client-level product pin", () => {
  it("merges scope.product into validateByKey and validateById", async () => {
    const byKey = mockJsonApiResponse(licenseFor(PRODUCT_A), { meta: VALID });
    await client({ productId: PRODUCT_A }).validateByKey("KEY-1");
    expect(sentJsonBody(lastCall(byKey)[1])).toEqual({ key: "KEY-1", scope: { product: PRODUCT_A } });

    const byId = mockJsonApiResponse(licenseFor(PRODUCT_A), { meta: VALID });
    await client({ productId: PRODUCT_A }).validateById("lic-1", { scope: { policy: "pol-1" } });
    expect(sentJsonBody(lastCall(byId)[1])).toEqual({
      meta: { skip_touch: false, scope: { product: PRODUCT_A, policy: "pol-1" } },
    });
  });

  it("lets an explicit scope.product win over the pin", async () => {
    const fetchMock = mockJsonApiResponse(licenseFor(PRODUCT_B), { meta: VALID });
    const result = await client({ productId: PRODUCT_A }).validateByKey("KEY-1", {
      scope: { product: PRODUCT_B },
    });
    expect(sentJsonBody(lastCall(fetchMock)[1])).toEqual({ key: "KEY-1", scope: { product: PRODUCT_B } });
    expect(result.meta.valid).toBe(true);
  });
});

describe("B5.2: the client-side scope assertion", () => {
  it("flips a VALID reply for another product, whatever the server said (an old server drops scope)", async () => {
    mockJsonApiResponse(licenseFor(PRODUCT_B), { meta: VALID });
    const result = await client({ productId: PRODUCT_A }).validateByKey("KEY-1");
    expect(result.meta).toMatchObject({ valid: false, code: "PRODUCT_SCOPE_MISMATCH" });
  });

  it("flips a reply for another policy to POLICY_SCOPE_MISMATCH, for validateById too", async () => {
    mockJsonApiResponse(licenseFor(PRODUCT_A, "pol-other"), { meta: VALID });
    const result = await client().validateById("lic-1", { scope: { policy: "pol-1" } });
    expect(result.meta).toMatchObject({ valid: false, code: "POLICY_SCOPE_MISMATCH" });
  });

  it("leaves a matching reply alone", async () => {
    mockJsonApiResponse(licenseFor(PRODUCT_A), { meta: VALID });
    expect((await client({ productId: PRODUCT_A }).validateByKey("K")).meta.valid).toBe(true);
  });

  it("is fail-closed: a reply with no product_id under a product scope is PRODUCT_SCOPE_MISMATCH", async () => {
    mockJsonApiResponse({ id: "lic-1", type: "licenses", attributes: { key: "K" } }, { meta: VALID });
    const result = await client({ productId: PRODUCT_A }).validateByKey("K");
    expect(result.meta).toMatchObject({ valid: false, code: "PRODUCT_SCOPE_MISMATCH" });
    expect(result.meta.detail).toContain("names no product");
  });

  it("is fail-closed for the policy too, on validateById", async () => {
    mockJsonApiResponse({ id: "lic-1", type: "licenses", attributes: { product_id: PRODUCT_A } }, { meta: VALID });
    const result = await client().validateById("lic-1", { scope: { policy: "pol-1" } });
    expect(result.meta).toMatchObject({ valid: false, code: "POLICY_SCOPE_MISMATCH" });
  });

  it("does not relabel a non-2xx reply: it raises the usual typed error", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ errors: [{ status: "404", code: "NOT_FOUND", detail: "gone" }] }), {
          status: 404,
        }),
      ),
    );
    await expect(client({ productId: PRODUCT_A }).validateByKey("K")).rejects.toMatchObject({
      code: "NOT_FOUND",
    });
  });
});

describe("B5.3: activateMachine does not fail open", () => {
  const machine = { id: "m-1", type: "machines", attributes: { fingerprint: "fp-1" } };
  const json = (body: unknown) =>
    new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/vnd.api+json" } });
  const verdict = (code: string, product = PRODUCT_A) =>
    json({ data: licenseFor(product), meta: { ts: "t", valid: code === "VALID", detail: code, code } });

  function stub(...responses: Array<Response | Error>) {
    const fetchMock = vi.fn();
    for (const response of responses) {
      if (response instanceof Error) fetchMock.mockRejectedValueOnce(response);
      else fetchMock.mockResolvedValueOnce(response);
    }
    vi.stubGlobal("fetch", fetchMock);
    return fetchMock;
  }

  it.each([["SUSPENDED"], ["EXPIRED"], ["TOO_MANY_MACHINES"]])(
    "rolls the machine back on %s without any opt-in",
    async (code) => {
      const fetchMock = stub(json({ data: machine }), verdict(code), new Response(null, { status: 204 }));

      const result = await client().activateMachine("lic-1", "fp-1");

      expect(result.meta.code).toBe(code);
      expect(result.machine).toBeUndefined();
      expect((fetchMock.mock.calls[2] as [URL, RequestInit])[1].method).toBe("DELETE");
    },
  );

  it("rolls back on PRODUCT_SCOPE_MISMATCH raised by the client-side assertion", async () => {
    const fetchMock = stub(json({ data: machine }), verdict("VALID", PRODUCT_B), new Response(null, { status: 204 }));

    const result = await client({ productId: PRODUCT_A }).activateMachine("lic-1", "fp-1");

    expect(result.meta).toMatchObject({ valid: false, code: "PRODUCT_SCOPE_MISMATCH" });
    expect((fetchMock.mock.calls[2] as [URL, RequestInit])[1].method).toBe("DELETE");
  });

  it("does NOT roll back on HEARTBEAT_NOT_STARTED: a fresh machine cannot have pinged yet", async () => {
    const fetchMock = stub(json({ data: machine }), verdict("HEARTBEAT_NOT_STARTED"));

    const result = await client().activateMachine("lic-1", "fp-1");

    expect(fetchMock).toHaveBeenCalledTimes(2); // create + validate, no DELETE
    expect(result.machine?.id).toBe("m-1");
    expect(result.meta.code).toBe("HEARTBEAT_NOT_STARTED");
  });

  it("does not delete anything on a VALID verdict, and returns the machine", async () => {
    const fetchMock = stub(json({ data: machine }), verdict("VALID"));
    const result = await client().activateMachine("lic-1", "fp-1");
    expect(result.machine?.id).toBe("m-1");
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("reports a failed rollback with both failures instead of swallowing it", async () => {
    stub(
      json({ data: machine }),
      verdict("SUSPENDED"),
      new Response(JSON.stringify({ errors: [{ status: "500", code: "INTERNAL_SERVER_ERROR", detail: "db down" }] }), {
        status: 500,
        headers: { "Content-Type": "application/vnd.api+json" },
      }),
    );

    const error = await client()
      .activateMachine("lic-1", "fp-1")
      .then(
        () => undefined,
        (e: unknown) => e,
      );

    expect(error).toBeInstanceOf(ActivationRollbackError);
    const rollback = error as ActivationRollbackError;
    expect(rollback.machineId).toBe("m-1");
    expect(rollback.code).toBe("ACTIVATION_ROLLBACK_FAILED");
    expect(rollback.verdict.code).toBe("SUSPENDED");
    expect((rollback.rollbackError as Error).message).toContain("db down");
  });

  it("leaves the machine in place and surfaces the error when validate fails on the network", async () => {
    const fetchMock = stub(json({ data: machine }), new TypeError("fetch failed"));
    await expect(client().activateMachine("lic-1", "fp-1")).rejects.toMatchObject({ name: "TamgaNetworkError" });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("accepts the options-object form and the legacy positional scope", async () => {
    const options = stub(json({ data: machine }), verdict("VALID"));
    await client().activateMachine("lic-1", "fp-1", {}, { scope: { policy: "pol-1" } });
    expect(sentJsonBody((options.mock.calls[1] as [URL, RequestInit])[1])).toEqual({
      meta: { skip_touch: false, scope: { policy: "pol-1" } },
    });

    const positional = stub(json({ data: machine }), verdict("VALID"));
    await client().activateMachine("lic-1", "fp-1", {}, { policy: "pol-1" });
    expect(sentJsonBody((positional.mock.calls[1] as [URL, RequestInit])[1])).toEqual({
      meta: { skip_touch: false, scope: { policy: "pol-1" } },
    });
  });
});

describe("B5.5: checkout defaults and the new server codes", () => {
  const pem = "-----BEGIN LICENSE FILE-----\nx\n-----END LICENSE FILE-----";

  function textResponse() {
    const fetchMock = vi.fn().mockImplementation(async () => new Response(pem, { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    return fetchMock;
  }

  it("asks for an encrypted file under license-key auth, by default", async () => {
    const fetchMock = textResponse();
    await client({ auth: { kind: "license", key: "KEY" } }).checkOutLicense("lic-1");
    expect(lastCall(fetchMock)[0].searchParams.get("encrypt")).toBe("true");

    await client({ auth: { kind: "license", key: "KEY" } }).checkOutMachine("m-1", { ttl: 3600 });
    const url = lastCall(fetchMock)[0];
    expect(url.searchParams.get("encrypt")).toBe("true");
    expect(url.searchParams.get("ttl")).toBe("3600");
  });

  it("keeps the plain default for other credentials, and an explicit encrypt always wins", async () => {
    const fetchMock = textResponse();
    await client().checkOutLicense("lic-1");
    expect(lastCall(fetchMock)[0].searchParams.get("encrypt")).toBe("false");

    await client({ auth: { kind: "license", key: "KEY" } }).checkOutLicense("lic-1", { encrypt: false });
    expect(lastCall(fetchMock)[0].searchParams.get("encrypt")).toBe("false");
  });

  it("treats the license-key Basic form as license-key auth, and the other Basic forms as not", async () => {
    const fetchMock = textResponse();
    await client({ auth: { kind: "basic", form: "license-key", key: "KEY" } }).checkOutLicense("lic-1");
    expect(lastCall(fetchMock)[0].searchParams.get("encrypt")).toBe("true");
    await client({ auth: { kind: "basic", form: "token", token: "T" } }).checkOutLicense("lic-1");
    expect(lastCall(fetchMock)[0].searchParams.get("encrypt")).toBe("false");
  });

  it("sends encrypt: true in the JSON check-out body under license-key auth", async () => {
    const fetchMock = mockJsonApiResponse({ id: "x", type: "license-files", attributes: {} });
    await client({ auth: { kind: "license", key: "KEY" } }).checkOutLicenseJson("lic-1");
    expect(sentJsonBody(lastCall(fetchMock)[1])).toEqual({ meta: { encrypt: true, ttl: null } });
  });

  const errorBody = (code: string) => ({ errors: [{ status: "422", code, detail: "d" }] });

  it("parses ENCRYPTION_REQUIRED, LICENSE_SUSPENDED and LICENSE_EXPIRED (422) into typed errors", () => {
    expect(apiErrorFromResponseBody(422, errorBody("ENCRYPTION_REQUIRED"))).toBeInstanceOf(EncryptionRequiredError);
    const suspended = apiErrorFromResponseBody(422, errorBody("LICENSE_SUSPENDED"));
    expect(suspended).toBeInstanceOf(LicenseSuspendedError);
    expect(suspended.status).toBe(422);
    expect(apiErrorFromResponseBody(422, errorBody("LICENSE_EXPIRED"))).toBeInstanceOf(LicenseExpiredError);
  });
});

describe("A6: generateOfflineProof returns proof_v2", () => {
  const machine = { id: "m-1", type: "machines", attributes: {} };

  it("returns proofV2 next to the legacy proof", async () => {
    mockJsonApiResponse(machine, { meta: { proof: "v1x0.abc", proof_v2: "v2.a.b" } });
    await expect(client().generateOfflineProof("m-1", { nonce: "n" })).resolves.toMatchObject({
      proof: "v1x0.abc",
      proofV2: "v2.a.b",
    });
  });

  it("returns proofV2 null from a server that predates it", async () => {
    mockJsonApiResponse(machine, { meta: { proof: "v1x0.abc" } });
    const result = await client().generateOfflineProof("m-1");
    expect(result.proofV2).toBeNull();
  });
});
