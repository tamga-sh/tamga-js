/**
 * Streams an artifact's bytes to a file or a stream and verifies size and
 * checksum before reporting success. See
 * {@link import("./client.js").TamgaClient.downloadArtifact}.
 */

import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";

import { ArtifactIntegrityError, TamgaError, TamgaNetworkError } from "./errors.js";
import { base64Decode } from "./internal/base64.js";
import { nodeFileSystem } from "./internal/nodeRuntime.js";
import { randomBytes, toHex } from "./internal/randomHex.js";
import type { Artifact } from "./models/artifact.js";

/**
 * Where the bytes go: a file path (Node, Deno, Bun; never the browser build) or
 * any `WritableStream`.
 */
export type ArtifactDestination = string | WritableStream<Uint8Array>;

/** What a verified download produced. */
export interface DownloadedArtifact {
  artifact: Artifact;
  /** Bytes written. */
  bytes: number;
}

interface ExpectedDigest {
  readonly hasher: typeof sha256 | typeof sha384 | typeof sha512;
  readonly hex: string;
}

/** The server publishes the digest as hex or base64 and the algorithm follows from its length. */
function expectedDigest(artifact: Artifact): ExpectedDigest {
  const checksum = artifact.attributes.checksum;
  if (checksum === null || checksum === undefined || checksum === "") {
    throw new ArtifactIntegrityError(
      "checksum-missing",
      artifact.id,
      `artifact ${artifact.id} has no published checksum, so its bytes cannot be verified`,
    );
  }
  const unpadded = checksum.replace(/=+$/, "");
  let digest: Uint8Array | undefined;
  if (/^[0-9a-fA-F]+$/.test(unpadded)) {
    if (checksum.length % 2 === 0) {
      digest = Uint8Array.from({ length: checksum.length / 2 }, (_, i) => parseInt(checksum.slice(2 * i, 2 * i + 2), 16));
    }
  } else {
    try {
      digest = base64Decode(unpadded.padEnd(Math.ceil(unpadded.length / 4) * 4, "="));
    } catch {
      digest = undefined;
    }
  }
  const hashers = { 32: sha256, 48: sha384, 64: sha512 } as const;
  const hasher = digest === undefined ? undefined : hashers[digest.length as 32 | 48 | 64];
  if (digest === undefined || hasher === undefined) {
    throw new ArtifactIntegrityError(
      "checksum-unsupported",
      artifact.id,
      `artifact ${artifact.id} has a checksum that is not SHA-256, SHA-384 or SHA-512`,
    );
  }
  return { hasher, hex: toHex(digest) };
}

interface Sink {
  write(chunk: Uint8Array): Promise<void>;
  /** Makes the output final. Called only after verification succeeded. */
  commit(): Promise<void>;
  /** Removes the partial output. */
  discard(reason: unknown): Promise<void>;
}

async function fileSink(path: string): Promise<Sink> {
  const fs = nodeFileSystem();
  if (fs === undefined) {
    throw new TamgaError("downloading to a file path needs a file system: pass a WritableStream in this runtime");
  }
  const temp = `${path}.${toHex(randomBytes(6))}.part`;
  const handle = await fs.open(temp, "wx");
  let open = true;
  const close = async () => {
    if (!open) return;
    open = false;
    await handle.close();
  };
  return {
    write: async (chunk) => {
      await handle.writeFile(chunk);
    },
    commit: async () => {
      await handle.sync();
      await close();
      await fs.rename(temp, path);
    },
    discard: async () => {
      try {
        await close();
        await fs.rm(temp, { force: true });
      } catch (error) {
        throw new TamgaError(`the partial download ${temp} could not be removed: ${String(error)}`);
      }
    },
  };
}

function streamSink(stream: WritableStream<Uint8Array>): Sink {
  const writer = stream.getWriter();
  return {
    write: (chunk) => writer.write(chunk),
    commit: () => writer.close(),
    // An already errored stream rejects here with the failure that is being thrown anyway.
    discard: (reason) => writer.abort(reason).catch(() => undefined),
  };
}

export interface DownloadRequest {
  url: string;
  artifact: Artifact;
  destination: ArtifactDestination;
  /** Longest wait for the response or for the next chunk; `0` disables it. */
  idleTimeoutMs: number;
  signal?: AbortSignal | undefined;
}

/** The URL is a bearer credential for the bytes, so only origin and path may reach a message. */
function describe(url: string): string {
  const parsed = new URL(url);
  return `${parsed.origin}${parsed.pathname}`;
}

export async function downloadVerified(request: DownloadRequest): Promise<DownloadedArtifact> {
  const { url, artifact, destination, idleTimeoutMs, signal } = request;
  const expected = expectedDigest(artifact);
  const size = artifact.attributes.filesize;
  const controller = new AbortController();
  const onAbort = () => controller.abort();
  signal?.addEventListener("abort", onAbort, { once: true });
  if (signal?.aborted) controller.abort();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const arm = () => {
    clearTimeout(timer);
    if (idleTimeoutMs > 0) timer = setTimeout(() => controller.abort(), idleTimeoutMs);
  };

  const networkError = (error: unknown) =>
    new TamgaNetworkError(
      `downloading ${describe(url)} failed: ${
        controller.signal.aborted
          ? signal?.aborted
            ? "aborted by the caller"
            : `no data for ${idleTimeoutMs}ms`
          : error instanceof Error
            ? error.message
            : String(error)
      }`,
      error,
    );

  let sink: Sink | undefined;
  try {
    arm();
    let response: Response;
    try {
      // No headers and no cookies: the presigned URL is the whole authorization.
      // Storage answers the object itself, so a redirect is refused, never followed.
      response = await fetch(url, { signal: controller.signal, credentials: "omit", redirect: "manual" });
    } catch (error) {
      throw networkError(error);
    }
    if (!response.ok || response.body === null) {
      await response.body?.cancel();
      // A browser hides the status of an unfollowed redirect behind `opaqueredirect`.
      const answer = response.type === "opaqueredirect" ? "a redirect" : response.status;
      throw new TamgaNetworkError(`artifact storage answered ${answer} for ${describe(url)}`);
    }

    sink = typeof destination === "string" ? await fileSink(destination) : streamSink(destination);
    const hash = expected.hasher.create();
    const reader = response.body.getReader();
    let bytes = 0;
    for (;;) {
      arm();
      let chunk: Awaited<ReturnType<typeof reader.read>>;
      try {
        chunk = await reader.read();
      } catch (error) {
        throw networkError(error);
      }
      if (chunk.done) break;
      bytes += chunk.value.length;
      if (size !== null && size !== undefined && bytes > size) {
        await reader.cancel();
        break;
      }
      hash.update(chunk.value);
      clearTimeout(timer);
      await sink.write(chunk.value);
    }
    if (size !== null && size !== undefined && bytes !== size) {
      throw new ArtifactIntegrityError(
        "size-mismatch",
        artifact.id,
        `artifact ${artifact.id} should be ${size} bytes, received ${bytes > size ? "more" : bytes}`,
      );
    }
    if (toHex(hash.digest()) !== expected.hex) {
      throw new ArtifactIntegrityError(
        "checksum-mismatch",
        artifact.id,
        `artifact ${artifact.id} does not match its published checksum`,
      );
    }
    await sink.commit();
    return { artifact, bytes };
  } catch (error) {
    // Also stops a transfer nobody will read, such as after a failed write.
    controller.abort();
    await sink?.discard(error);
    throw error;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onAbort);
  }
}
