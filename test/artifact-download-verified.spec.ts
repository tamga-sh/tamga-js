import { createHash } from "node:crypto";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ArtifactIntegrityError, TamgaClient, TamgaNetworkError } from "../src/index.js";
import { jsonApi, mockSequence, nthCall } from "./helpers/mockFetch.js";

const BYTES = new TextEncoder().encode("the artifact bytes, streamed in two chunks");
const STORAGE_URL = "https://storage.test/bucket/app.bin?X-Amz-Signature=secret-signature";

function digest(algorithm: string, encoding: "hex" | "base64" = "hex"): string {
  return createHash(algorithm).update(BYTES).digest(encoding);
}

function artifactResponse(attributes: { checksum: string | null; filesize: number | null }): Response {
  return jsonApi({
    data: { id: "art-1", type: "artifacts", attributes: { ...attributes, redirectUrl: STORAGE_URL } },
  });
}

function storageResponse(bytes: Uint8Array = BYTES, status = 200): Response {
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes.slice(0, 5));
      controller.enqueue(bytes.slice(5));
      controller.close();
    },
  });
  return new Response(body, { status });
}

const client = () =>
  new TamgaClient({ accountId: "acct", baseUrl: "https://api.test", auth: { kind: "license", key: "lic-key" } });

let dir: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "tamga-dl-"));
});

afterEach(async () => {
  vi.unstubAllGlobals();
  await rm(dir, { recursive: true, force: true });
});

describe("downloadArtifact", () => {
  it.each([
    ["sha256 hex", digest("sha256")],
    ["upper-case hex", digest("sha256").toUpperCase()],
    ["sha384 base64", digest("sha384", "base64")],
    ["sha512 unpadded base64", digest("sha512", "base64").replace(/=+$/, "")],
  ])("writes the file when size and %s checksum match", async (_name, checksum) => {
    const fetchMock = mockSequence(artifactResponse({ checksum, filesize: BYTES.length }), storageResponse());
    const target = join(dir, "app.bin");

    const result = await client().downloadArtifact("art-1", target);

    expect(result.bytes).toBe(BYTES.length);
    expect(new Uint8Array(await readFile(target))).toEqual(BYTES);
    expect(await readdir(dir)).toEqual(["app.bin"]);
    const [, init] = nthCall(fetchMock, 1);
    expect(init.headers).toBeUndefined();
    expect(init.credentials).toBe("omit");
    expect(init.redirect).toBe("manual");
  });

  it("refuses a redirect from the storage service without following it", async () => {
    let followed = 0;
    const server = createServer((request, response) => {
      if (request.url === "/elsewhere") followed += 1;
      response.writeHead(302, { location: "/elsewhere" }).end();
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const realFetch = globalThis.fetch;
    const storage = `http://127.0.0.1:${(server.address() as AddressInfo).port}/object`;
    vi.stubGlobal("fetch", (input: URL | string, init?: RequestInit) =>
      String(input).startsWith("http://127.0.0.1")
        ? realFetch(input, init)
        : Promise.resolve(
            jsonApi({
              data: {
                id: "art-1",
                type: "artifacts",
                attributes: { checksum: digest("sha256"), filesize: null, redirectUrl: storage },
              },
            }),
          ),
    );
    try {
      await expect(client().downloadArtifact("art-1", join(dir, "app.bin"))).rejects.toThrow("answered 302");
      expect(followed).toBe(0);
      expect(await readdir(dir)).toEqual([]);
    } finally {
      server.close();
    }
  });

  it("names a redirect a browser hides", async () => {
    const opaque = Object.defineProperties(new Response(null), {
      ok: { value: false },
      type: { value: "opaqueredirect" },
    });
    mockSequence(artifactResponse({ checksum: digest("sha256"), filesize: null }), opaque);
    await expect(client().downloadArtifact("art-1", join(dir, "app.bin"))).rejects.toThrow("answered a redirect");
  });

  it("verifies the checksum alone when the artifact has no size", async () => {
    mockSequence(artifactResponse({ checksum: digest("sha256"), filesize: null }), storageResponse());
    const result = await client().downloadArtifact("art-1", join(dir, "app.bin"));
    expect(result.bytes).toBe(BYTES.length);
  });

  it.each([
    ["checksum-mismatch", { checksum: "0".repeat(64), filesize: BYTES.length }],
    ["size-mismatch", { checksum: digest("sha256"), filesize: BYTES.length + 1 }],
    ["size-mismatch", { checksum: digest("sha256"), filesize: 3 }],
    ["checksum-missing", { checksum: null, filesize: BYTES.length }],
    ["checksum-unsupported", { checksum: digest("sha1"), filesize: BYTES.length }],
  ])("refuses with %s and leaves no partial file and the old file intact", async (kind, attributes) => {
    mockSequence(artifactResponse(attributes), storageResponse());
    const target = join(dir, "app.bin");
    await writeFile(target, "previous version");

    const error = await client()
      .downloadArtifact("art-1", target)
      .catch((e: unknown) => e);

    expect(error).toBeInstanceOf(ArtifactIntegrityError);
    expect((error as ArtifactIntegrityError).kind).toBe(kind);
    expect(await readdir(dir)).toEqual(["app.bin"]);
    expect(await readFile(target, "utf8")).toBe("previous version");
  });

  it("streams into a WritableStream and closes it only after verification", async () => {
    mockSequence(artifactResponse({ checksum: digest("sha256"), filesize: BYTES.length }), storageResponse());
    const chunks: number[] = [];
    let closed = false;
    const sink = new WritableStream<Uint8Array>({
      write: (chunk) => void chunks.push(...chunk),
      close: () => void (closed = true),
    });

    await client().downloadArtifact("art-1", sink);

    expect(new Uint8Array(chunks)).toEqual(BYTES);
    expect(closed).toBe(true);
  });

  it("aborts, never closes, a WritableStream on a mismatch", async () => {
    mockSequence(artifactResponse({ checksum: "0".repeat(64), filesize: null }), storageResponse());
    let closed = false;
    let aborted = false;
    const sink = new WritableStream<Uint8Array>({
      close: () => void (closed = true),
      abort: () => void (aborted = true),
    });

    await expect(client().downloadArtifact("art-1", sink)).rejects.toBeInstanceOf(ArtifactIntegrityError);
    expect({ closed, aborted }).toEqual({ closed: false, aborted: true });
  });

  it.each([
    ["before the download starts", { checksum: null, filesize: null }, storageResponse()],
    ["when storage refuses", { checksum: digest("sha256"), filesize: null }, storageResponse(BYTES, 403)],
  ])("aborts the caller's stream %s", async (_name, attributes, storage) => {
    mockSequence(artifactResponse(attributes), storage);
    let aborted = false;
    const sink = new WritableStream<Uint8Array>({ abort: () => void (aborted = true) });

    await expect(client().downloadArtifact("art-1", sink)).rejects.toBeInstanceOf(Error);
    expect(aborted).toBe(true);
  });

  it("aborts the fetch when the stream rejects a write", async () => {
    const fetchMock = mockSequence(
      artifactResponse({ checksum: digest("sha256"), filesize: null }),
      storageResponse(),
    );
    const sink = new WritableStream<Uint8Array>({ write: () => Promise.reject(new Error("disk full")) });

    await expect(client().downloadArtifact("art-1", sink)).rejects.toThrow("disk full");
    expect(nthCall(fetchMock, 1)[1].signal?.aborted).toBe(true);
  });

  it("reports a storage error without the presigned query string", async () => {
    mockSequence(artifactResponse({ checksum: digest("sha256"), filesize: null }), storageResponse(BYTES, 403));
    const error = await client()
      .downloadArtifact("art-1", join(dir, "app.bin"))
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(TamgaNetworkError);
    expect((error as Error).message).toContain("403");
    expect((error as Error).message).not.toContain("secret-signature");
    expect(await readdir(dir)).toEqual([]);
  });

  it("removes the partial file when the caller aborts", async () => {
    const controller = new AbortController();
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(artifactResponse({ checksum: digest("sha256"), filesize: null }))
      .mockImplementationOnce((_url: string, init: RequestInit) => {
        const body = new ReadableStream<Uint8Array>({
          start(stream) {
            stream.enqueue(BYTES.slice(0, 5));
            init.signal?.addEventListener("abort", () => stream.error(new Error("aborted")));
            setTimeout(() => controller.abort(), 5);
          },
        });
        return Promise.resolve(new Response(body));
      });
    vi.stubGlobal("fetch", fetchMock);

    await expect(
      client().downloadArtifact("art-1", join(dir, "app.bin"), { signal: controller.signal }),
    ).rejects.toThrow("aborted by the caller");
    expect(await readdir(dir)).toEqual([]);
  });
});
