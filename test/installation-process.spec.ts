/** What keeps a real process alive while it waits on a held identity lock. */

import { spawn } from "node:child_process";
import { mkdtemp, rm, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

let dir: string;
let sdk: string;

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "tamga-proc-"));
  const outfile = join(dir, "sdk.mjs");
  await build({ entryPoints: ["src/index.ts"], bundle: true, format: "esm", platform: "node", outfile });
  sdk = pathToFileURL(outfile).href;
});

afterAll(async () => {
  await rm(dir, { recursive: true, force: true });
});

/** Runs `body` with the SDK imported; `onWaiting` fires once it has printed "waiting". */
async function child(name: string, body: string, onWaiting: () => Promise<void>) {
  const script = join(dir, `${name}.mjs`);
  await writeFile(script, `import { InstallationIdentity, TamgaClient } from ${JSON.stringify(sdk)};\n${body}`);
  const proc = spawn(process.execPath, [script], { timeout: 20_000 });
  let out = "";
  let waiting: Promise<void> | undefined;
  proc.stdout.on("data", (chunk) => {
    out += String(chunk);
    if (out.includes("waiting")) waiting ??= onWaiting();
  });
  const code = await new Promise<number | null>((resolve) => proc.on("close", resolve));
  await waiting;
  return { code, out };
}

describe("a held identity lock", () => {
  it("keeps a one-shot process alive until its direct call gets an answer", async () => {
    const path = join(dir, "direct");
    await writeFile(`${path}.lock`, "held");
    const { code, out } = await child(
      "direct",
      `const identity = InstallationIdentity.fromFile(${JSON.stringify(path)});
       const answer = identity.id();
       console.log("waiting");
       console.log("got", await answer);`,
      async () => {
        await new Promise((resolve) => setTimeout(resolve, 400));
        await unlink(`${path}.lock`);
      },
    );
    expect(out).toMatch(/got [0-9a-f-]{36}/);
    expect(code).toBe(0);
  });

  it("does not keep a process alive for a stopped scheduler's wait", async () => {
    const path = join(dir, "scheduled");
    await writeFile(`${path}.lock`, "held");
    const { code } = await child(
      "scheduled",
      `const client = new TamgaClient({ accountId: "a", baseUrl: "https://api.invalid", auth: { kind: "license", key: "k" } });
       const identity = InstallationIdentity.fromFile(${JSON.stringify(path)});
       const stop = client.startHeartbeat("m", 1000, { identity });
       setTimeout(stop, 1200);
       console.log("waiting");`,
      async () => {},
    );
    expect(code).toBe(0);
  });
});
