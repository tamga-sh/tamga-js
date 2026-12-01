/** `baseUrl` trailing-slash trimming must be linear (CodeQL js/polynomial-redos). */

import { describe, expect, it } from "vitest";

import { TamgaClient } from "../src/client.js";

describe("baseUrl normalisation", () => {
  it("trims a long run of slashes in linear time", () => {
    // `/\\/+$/` is quadratic on a string with many slashes that is not
    // slash-terminated: 80 000 of them took about 15 s.
    const hostile = `https://api.tamga.sh${"/".repeat(200_000)}x`;
    const started = performance.now();
    new TamgaClient({ accountId: "a", baseUrl: hostile });
    expect(performance.now() - started).toBeLessThan(1000);
  });

  it.each([
    ["https://api.tamga.sh", "https://api.tamga.sh/v1/accounts/a"],
    ["https://api.tamga.sh/", "https://api.tamga.sh/v1/accounts/a"],
    ["https://api.tamga.sh////", "https://api.tamga.sh/v1/accounts/a"],
    ["api.tamga.sh//", "https://api.tamga.sh/v1/accounts/a"],
    ["http://localhost:8080/", "http://localhost:8080/v1/accounts/a"],
  ])("normalises %s", async (baseUrl, expected) => {
    const seen: string[] = [];
    const fetchMock = (url: URL) => {
      seen.push(url.toString());
      return Promise.resolve(new Response(JSON.stringify({ data: {} }), { status: 200 }));
    };
    const original = globalThis.fetch;
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    try {
      await new TamgaClient({ accountId: "a", baseUrl }).getLicense("lic-1");
    } finally {
      globalThis.fetch = original;
    }
    expect(seen[0]).toBe(`${expected}/licenses/lic-1`);
  });
});
