import { describe, expect, it } from "vitest";

import { compareBytewise } from "../src/hardware/bytewise.js";

describe("compareBytewise", () => {
  it("orders by UTF-8 bytes, so uppercase precedes lowercase and digits sort as text", () => {
    expect(["eth2", "eth10", "Eth0", "eno1"].sort(compareBytewise)).toEqual(["Eth0", "eno1", "eth10", "eth2"]);
  });

  it("puts a string before any longer string it prefixes", () => {
    expect(compareBytewise("eth", "eth0")).toBeLessThan(0);
    expect(compareBytewise("eth0", "eth")).toBeGreaterThan(0);
    expect(compareBytewise("eth", "eth")).toBe(0);
  });
});
