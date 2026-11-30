/** B6: secrets never print. */

import { inspect } from "node:util";
import { afterEach, describe, expect, it, vi } from "vitest";

import { TamgaClient, type TamgaClientConfig } from "../src/client.js";
import { sendJsonApi, type AuthCredentials } from "../src/transport.js";
import { mockJsonApiResponse } from "./helpers/mockFetch.js";

afterEach(() => {
  vi.unstubAllGlobals();
});

const SECRET = "s3cr3t-credential-VALUE";

const AUTHS: Array<[string, AuthCredentials]> = [
  ["bearer", { kind: "bearer", token: SECRET }],
  ["basic email/password", { kind: "basic", form: "email-password", email: "a@b.c", password: SECRET }],
  ["basic token", { kind: "basic", form: "token", token: SECRET }],
  ["basic license-key", { kind: "basic", form: "license-key", key: SECRET }],
  ["license", { kind: "license", key: SECRET }],
  ["cookie", { kind: "cookie", sessionId: SECRET, origin: "https://app.example" }],
  ["query", { kind: "query", token: SECRET }],
];

function everyRendering(value: unknown): string[] {
  return [
    JSON.stringify(value),
    inspect(value, { depth: 8, showHidden: false }),
    inspect(value, { depth: 8, getters: true }),
    String(JSON.stringify({ wrapped: value })),
    Object.keys(value as object).join(","),
    JSON.stringify({ ...(value as object) }),
  ];
}

describe.each(AUTHS)("a client configured with %s auth", (_name, auth) => {
  const config: TamgaClientConfig = {
    accountId: "acct_1",
    baseUrl: "https://api.tamga.sh",
    auth,
    otp: "123456",
  };

  it("does not print the credential or the OTP from the client", () => {
    const client = new TamgaClient(config);
    for (const rendering of everyRendering(client)) {
      expect(rendering).not.toContain(SECRET);
      expect(rendering).not.toContain("123456");
    }
  });

  it("does not print the credential from client.config or client.config.auth", () => {
    const client = new TamgaClient(config);
    for (const rendering of [...everyRendering(client.config), ...everyRendering(client.config.auth)]) {
      expect(rendering).not.toContain(SECRET);
      expect(rendering).not.toContain("123456");
    }
  });

  it("still sends the credential: redaction hides it from printing, not from the transport", async () => {
    const fetchMock = mockJsonApiResponse({ id: "x" });
    await new TamgaClient(config).getLicense("lic-1");
    const [url, init] = fetchMock.mock.calls[0] as [URL, RequestInit];
    const headers = new Headers(init.headers);
    const sent =
      auth.kind === "query"
        ? url.searchParams.get("token")
        : `${headers.get("Authorization") ?? ""}${headers.get("Cookie") ?? ""}`;
    expect(auth.kind === "basic" ? atob(sent?.replace("Basic ", "") ?? "") : sent).toContain(SECRET);
  });

  it("leaves the caller's own auth object untouched", () => {
    new TamgaClient(config);
    expect(JSON.stringify(auth)).toContain(SECRET);
  });
});

describe("transport errors", () => {
  it("do not contain the query-param credential", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("fetch failed")));
    const error = await sendJsonApi(
      { baseUrl: "https://api.tamga.sh/v1/accounts/a", auth: { kind: "query", token: SECRET } },
      { method: "GET", path: "/licenses" },
    ).catch((e: unknown) => e);
    expect(String((error as Error).message)).not.toContain(SECRET);
  });
});

describe("the client's own rendering", () => {
  it("still says which account and credential kind it holds", () => {
    const client = new TamgaClient({
      accountId: "acct_1",
      baseUrl: "https://api.tamga.sh",
      auth: { kind: "license", key: SECRET },
      productId: "prod-1",
    });
    const rendered = JSON.stringify(client);
    expect(rendered).toContain("acct_1");
    expect(rendered).toContain("prod-1");
    expect(rendered).toContain("license");
    expect(rendered).toContain("***");
  });

  it("keeps config readable for existing callers", () => {
    const client = new TamgaClient({ accountId: "acct_1", baseUrl: "https://api.tamga.sh", timeoutMs: 5 });
    expect(client.config.accountId).toBe("acct_1");
    expect(client.config.timeoutMs).toBe(5);
  });
});

describe("a License parsed from an online response", () => {
  it("hides attributes.key from every rendering but keeps it readable", async () => {
    mockJsonApiResponse(
      { id: "lic-1", type: "licenses", attributes: { key: SECRET, status: "ACTIVE" } },
      { meta: { ts: "t", valid: true, detail: "ok", code: "VALID" } },
    );
    const result = await new TamgaClient({ accountId: "a", baseUrl: "https://api.tamga.sh" }).validateByKey(SECRET);

    expect(result.license.attributes.key).toBe(SECRET);
    for (const rendering of everyRendering(result)) {
      expect(rendering).not.toContain(SECRET);
    }
  });
});
