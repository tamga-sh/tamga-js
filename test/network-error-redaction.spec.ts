import { afterEach, describe, expect, it, vi } from "vitest";
import { sendJsonApi } from "../src/transport.js";
import { TamgaNetworkError } from "../src/errors.js";

const SECRET = "tok-secret-query-credential";
const config = {
  baseUrl: "https://api.tamga.sh/v1/accounts/acct",
  auth: { kind: "query", token: SECRET } as const,
};

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("network error messages with query-param auth", () => {
  it("does not put the query credential in the message of a failed request", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("fetch failed")));

    const error = await sendJsonApi(config, { method: "GET", path: "/licenses" }).catch(
      (e: unknown) => e,
    );

    expect(error).toBeInstanceOf(TamgaNetworkError);
    const message = (error as Error).message;
    expect(message).not.toContain(SECRET);
    expect(message).toContain("https://api.tamga.sh/v1/accounts/acct/licenses");
  });

  it("does not put the query credential in the message of a timed-out request", async () => {
    vi.useFakeTimers();
    vi.stubGlobal(
      "fetch",
      vi.fn(
        (_url: unknown, init?: RequestInit) =>
          new Promise((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () => reject(new Error("aborted")));
          }),
      ),
    );

    const pending = sendJsonApi(
      { ...config, timeoutMs: 100 },
      { method: "GET", path: "/licenses" },
    ).catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(150);
    const error = await pending;

    expect(error).toBeInstanceOf(TamgaNetworkError);
    expect((error as Error).message).toContain("timed out after 100ms");
    expect((error as Error).message).not.toContain(SECRET);
  });
});
