/**
 * `scripts/hardware-smoke.mjs` carries a copy of the placeholder strings (it runs from a scratch
 * install, without the repository). The copy must equal the shared vectors' list and the code's
 * own table, so it cannot drift silently.
 */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { isPlaceholder, PLACEHOLDER_STRINGS } from "../src/hardware/parse/placeholder.js";
import { loadVector } from "./helpers/hardwareVectors.js";

const script = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "scripts", "hardware-smoke.mjs"), "utf8");

function copiedStrings(): string[] {
  const body = /const PLACEHOLDER_STRINGS = new Set\(\[([\s\S]*?)\]\);/.exec(script)?.[1];
  if (body === undefined) throw new Error("the placeholder copy was not found in scripts/hardware-smoke.mjs");
  return [...body.matchAll(/"([^"]*)"/g)].map((match) => match[1] as string);
}

describe("the placeholder copy in scripts/hardware-smoke.mjs", () => {
  const copy = copiedStrings();

  it("is the vectors' list of placeholder strings", () => {
    const { lists } = loadVector<{ lists: { strings: string[] } }>("placeholders.json");
    expect(copy.length).toBeGreaterThan(0);
    expect([...copy].sort()).toEqual([...lists.strings].sort());
  });

  it("is the code's own table", () => {
    expect([...copy].sort()).toEqual([...PLACEHOLDER_STRINGS].sort());
  });

  it("is made of strings the code rejects", () => {
    for (const value of copy) expect({ value, placeholder: isPlaceholder(value) }).toEqual({ value, placeholder: true });
  });
});
