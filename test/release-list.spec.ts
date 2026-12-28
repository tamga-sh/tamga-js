/** Release list and get, the upgrade check's `package`, and server codes this SDK does not model. */

import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiError, TamgaClient } from "../src/index.js";
import { jsonApi, lastCall, mockJsonApiResponse, mockSequence } from "./helpers/mockFetch.js";

afterEach(() => {
  vi.unstubAllGlobals();
});

const client = () => new TamgaClient({ accountId: "acct_1", baseUrl: "https://api.tamga.sh" });

const release = { id: "r-1", type: "releases", attributes: { version: "1.3.0" } };

describe("listReleases", () => {
  it("sends the filters and reads meta.page", async () => {
    const fetchMock = mockSequence(
      jsonApi({ data: [release], meta: { page: { number: 2, size: 10, total: 11, totalPages: 2 } } }),
    );

    const result = await client().listReleases({
      page: 2,
      size: 10,
      productId: "p-1",
      channel: ["stable", "beta"],
      status: "PUBLISHED",
    });

    const [url] = lastCall(fetchMock);
    expect(url.pathname).toBe("/v1/accounts/acct_1/releases");
    expect(Object.fromEntries(url.searchParams)).toEqual({
      "page[number]": "2",
      "page[size]": "10",
      "filter[product]": "p-1",
      "filter[channel]": "stable,beta",
      "filter[status]": "PUBLISHED",
    });
    expect(result.page.total).toBe(11);
    expect(result.items[0]?.attributes.version).toBe("1.3.0");
  });

  it("sends only pagination when unfiltered", async () => {
    const fetchMock = mockSequence(jsonApi({ data: [] }));
    await expect(client().listReleases()).resolves.toMatchObject({ items: [] });
    const [url] = lastCall(fetchMock);
    expect(Object.fromEntries(url.searchParams)).toEqual({ "page[number]": "1", "page[size]": "100" });
  });
});

describe("listReleases on a reply without data", () => {
  it("answers an empty page instead of throwing", async () => {
    mockSequence(jsonApi({ meta: { page: { number: 1, size: 100, total: 0, totalPages: 0 } } }));

    const result = await client().listReleases();

    expect(result.items).toEqual([]);
    expect(result.page).toEqual({ number: 1, size: 100, total: 0, totalPages: 0 });
  });
});

describe("getRelease", () => {
  it("reads one release", async () => {
    const fetchMock = mockJsonApiResponse(release);
    await expect(client().getRelease("r-1")).resolves.toMatchObject({ id: "r-1" });
    expect(lastCall(fetchMock)[0].pathname).toBe("/v1/accounts/acct_1/releases/r-1");
  });

  it.each([
    [409, "ARTIFACT_NOT_READY"],
    [400, "INVALID_QUERY"],
    [415, "UNSUPPORTED_MEDIA_TYPE"],
    [422, "UNPROCESSABLE_BODY"],
  ])("keeps status, code and detail of a %i %s answer", async (status, code) => {
    mockSequence(jsonApi({ errors: [{ status: String(status), code, detail: "why" }] }, status));

    const error = await client()
      .getRelease("r-1")
      .catch((e: unknown) => e);

    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ apiError: { status, code, detail: "why" } });
  });
});

describe("checkForUpgrade", () => {
  it("sends the package for an image release", async () => {
    const fetchMock = mockSequence(new Response(null, { status: 204 }));

    await expect(
      client().checkForUpgrade({
        productId: "p-1",
        platform: "linux/amd64",
        filetype: "oci",
        channel: "stable",
        version: "1.2.0",
        constraint: ">=1.0.0",
        package: "api",
      }),
    ).resolves.toBeUndefined();

    const [url] = lastCall(fetchMock);
    expect(url.searchParams.get("package")).toBe("api");
    expect(url.searchParams.get("constraint")).toBe(">=1.0.0");
  });
});
