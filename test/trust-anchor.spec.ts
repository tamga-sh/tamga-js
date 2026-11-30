/**
 * B8 trust-anchor rule: the docs must say a fetched key set is for vendor
 * backends only and an installed application embeds its keys. The text is the
 * only thing that carries this rule, so it is pinned.
 */

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const read = (path: string): string => readFileSync(new URL(path, import.meta.url), "utf8");

describe("trust anchor wording", () => {
  const client = read("../src/client.ts");

  function docBefore(source: string, signature: string): string {
    const end = source.indexOf(signature);
    expect(end).toBeGreaterThan(0);
    return source.slice(source.lastIndexOf("/**", end), end);
  }

  it.each(["async listSigningKeys(", "async getSigningKeySet("])(
    "%s documents that fetched keys are for vendor backends only",
    (signature) => {
      const doc = docBefore(client, signature);
      expect(doc).toMatch(/vendor/i);
      expect(doc).toMatch(/compiled into|compiled-in|embedded|pinned/i);
      expect(doc).toMatch(/never merge|must never merge/i);
    },
  );

  it("README states the rule and no longer presents fetched and pinned keys as equivalent", () => {
    const readme = read("../README.md");
    expect(readme).toContain("Secure integration checklist");
    expect(readme).toMatch(/must verify\s+only\s+against\s+keys\s+compiled\s+into\s+its\s+build/i);
    expect(readme).toMatch(/never\s+merge/i);
    expect(readme).not.toMatch(/two ways round it/i);
    expect(readme).not.toMatch(/fetch the key set again/i);
  });

  it("no source doc tells a client app to fetch the key set again", () => {
    for (const file of ["../src/errors.ts", "../src/checkout/keySet.ts", "../src/checkout/licenseFile.ts"]) {
      expect(read(file)).not.toMatch(/fetch the (account's )?key set again|Fetch the account's key set/);
    }
  });
});
