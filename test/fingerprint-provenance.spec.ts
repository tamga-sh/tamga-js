/**
 * The server's fingerprint provenance (tamga-api 0.5.2): the four read-only
 * machine attributes, the policy minimum, and the list filter.
 *
 * Every shape here is what the server's own serializers emit
 * (`machines/serializer.rs`, `policies/serializer.rs`, `list_machines.rs`),
 * plus the two shapes an SDK must keep decoding: a response from a server that
 * predates the attributes, and a strength level it does not know yet.
 *
 * `FingerprintStrength` is the SERVER's rating (upper-case). It is a different
 * type from the lower-case `strength` this SDK claims in `metadata.fingerprint`.
 */

import { afterEach, describe, expect, it, vi } from "vitest";

import { verifyMachineFileWithClaims } from "../src/checkout/machineFile.js";
import { TamgaClient } from "../src/client.js";
import { fingerprintStrengthOf } from "../src/models/machine.js";
import type { FingerprintStrength, Machine } from "../src/models/machine.js";
import {
  buildMachinePem,
  machinePayloadJsonWithAttributes,
  representativeMachinePayloadJson,
} from "./helpers/checkoutFixtures.js";
import { jsonApi, lastCall, mockJsonApiResponse, mockSequence } from "./helpers/mockFetch.js";

afterEach(() => {
  vi.unstubAllGlobals();
});

const NOW = 1_767_225_600 + 3600;
const KNOWN_LEVELS: FingerprintStrength[] = ["HARDWARE", "HARDWARE_WEAK", "OS_INSTALL", "CUSTOM", "UNREPORTED"];

function client(): TamgaClient {
  return new TamgaClient({ accountId: "acct_1", baseUrl: "https://api.tamga.sh" });
}

function machineResource(provenance: Record<string, unknown>): unknown {
  return {
    id: "m-1",
    type: "machines",
    attributes: { fingerprint: "fp-abc123", heartbeat_status: "ALIVE", metadata: {}, ...provenance },
  };
}

function policyResource(minimum: Record<string, unknown>): unknown {
  return { id: "pol-1", type: "policies", attributes: { name: "Pro", max_users: null, ...minimum } };
}

describe("machine provenance attributes", () => {
  it("carries the four attributes the server serializes", async () => {
    mockJsonApiResponse(
      machineResource({
        fingerprint_scheme: "tamga-hw-v1",
        fingerprint_source: "permanent-mac",
        fingerprint_strength: "HARDWARE_WEAK",
        fingerprint_below_minimum: true,
      }),
    );

    const { attributes } = await client().getMachine("m-1");

    expect(attributes.fingerprint_scheme).toBe("tamga-hw-v1");
    expect(attributes.fingerprint_source).toBe("permanent-mac");
    expect(attributes.fingerprint_strength).toBe("HARDWARE_WEAK");
    expect(attributes.fingerprint_below_minimum).toBe(true);
  });

  it.each(KNOWN_LEVELS)("passes the known level %s through as its wire spelling", async (level) => {
    mockJsonApiResponse(
      machineResource({
        fingerprint_scheme: null,
        fingerprint_source: null,
        fingerprint_strength: level,
        fingerprint_below_minimum: false,
      }),
    );

    const { attributes } = await client().getMachine("m-1");

    expect(attributes.fingerprint_strength).toBe(level);
    expect(fingerprintStrengthOf(attributes)).toBe(level);
  });

  it("reads a response from a server without provenance as unreported", async () => {
    // Servers before 0.5.2 send none of the four attributes.
    mockJsonApiResponse(machineResource({}));

    const { attributes } = await client().getMachine("m-1");

    expect(attributes.fingerprint_scheme ?? null).toBeNull();
    expect(attributes.fingerprint_source ?? null).toBeNull();
    expect(fingerprintStrengthOf(attributes)).toBe("UNREPORTED");
    expect(attributes.fingerprint_below_minimum ?? false).toBe(false);
  });

  it("keeps a level the server adds later as its string and still returns the machine", async () => {
    mockJsonApiResponse(
      machineResource({
        fingerprint_scheme: "tamga-hw-v2",
        fingerprint_source: "tpm-key",
        fingerprint_strength: "HARDWARE_ATTESTED",
        fingerprint_below_minimum: false,
      }),
    );

    const { attributes } = await client().getMachine("m-1");

    expect(attributes.fingerprint_strength).toBe("HARDWARE_ATTESTED");
    expect(fingerprintStrengthOf(attributes)).toBe("HARDWARE_ATTESTED");
    expect(attributes.fingerprint).toBe("fp-abc123");
    expect(attributes.fingerprint_source).toBe("tpm-key");
  });
});

describe("policy fingerprint_min_strength", () => {
  it.each<[string, Record<string, unknown>, unknown]>([
    ["absent", {}, undefined],
    ["null", { fingerprint_min_strength: null }, null],
    ["HARDWARE", { fingerprint_min_strength: "HARDWARE" }, "HARDWARE"],
    ["OS_INSTALL", { fingerprint_min_strength: "OS_INSTALL" }, "OS_INSTALL"],
    ["an unknown level", { fingerprint_min_strength: "SOMETHING_NEW" }, "SOMETHING_NEW"],
  ])("reads %s as given", async (_label, wire, expected) => {
    mockJsonApiResponse(policyResource(wire));

    const { attributes } = await client().getPolicy("pol-1");

    expect(attributes.fingerprint_min_strength).toBe(expected);
    // Absent and null both mean "no minimum".
    expect(attributes.fingerprint_min_strength ?? null).toBe(expected ?? null);
  });
});

describe("listMachines fingerprintStrength filter", () => {
  it("sends several levels as ONE comma-separated filter[fingerprint_strength]", async () => {
    const fetchMock = mockSequence(jsonApi({ data: [], meta: {} }));

    await client().listMachines({ fingerprintStrength: ["HARDWARE_WEAK", "OS_INSTALL", "UNREPORTED"] });

    const [url] = lastCall(fetchMock);
    expect(url.searchParams.getAll("filter[fingerprint_strength]")).toEqual([
      "HARDWARE_WEAK,OS_INSTALL,UNREPORTED",
    ]);
  });

  it("sends a single level as is", async () => {
    const fetchMock = mockSequence(jsonApi({ data: [], meta: {} }));

    await client().listMachines({ fingerprintStrength: ["CUSTOM"] });

    const [url] = lastCall(fetchMock);
    expect(url.searchParams.getAll("filter[fingerprint_strength]")).toEqual(["CUSTOM"]);
  });

  it.each<[string, FingerprintStrength[] | undefined]>([
    ["an empty list", []],
    ["no list", undefined],
  ])("sends no filter parameter for %s", async (_label, levels) => {
    const fetchMock = mockSequence(jsonApi({ data: [], meta: {} }));

    await client().listMachines(levels === undefined ? {} : { fingerprintStrength: levels });

    const [url] = lastCall(fetchMock);
    expect([...url.searchParams.keys()].some((key) => key.includes("fingerprint_strength"))).toBe(false);
  });
});

describe("signed .mach files and the provenance attributes", () => {
  // Built with this repo's own helpers; never added to the server-fixture directory.
  async function verified(payload: string): Promise<Machine> {
    const { pem, publicKey } = await buildMachinePem("ED25519_SIGN", payload);
    return (await verifyMachineFileWithClaims(pem, "ED25519_SIGN", publicKey, undefined, NOW)).machine;
  }

  it("carries the provenance the server signed into the file", async () => {
    const machine = await verified(
      machinePayloadJsonWithAttributes({
        fingerprint_scheme: "tamga-hw-v1",
        fingerprint_source: "boot-disk-serial",
        fingerprint_strength: "HARDWARE",
        fingerprint_below_minimum: false,
      }),
    );

    expect(machine.attributes.fingerprint_source).toBe("boot-disk-serial");
    expect(fingerprintStrengthOf(machine.attributes)).toBe("HARDWARE");
  });

  it("still verifies a file issued before the attributes existed and reads it as unreported", async () => {
    const machine = await verified(representativeMachinePayloadJson());

    expect(machine.attributes.fingerprint_scheme ?? null).toBeNull();
    expect(fingerprintStrengthOf(machine.attributes)).toBe("UNREPORTED");
    expect(machine.attributes.fingerprint_below_minimum ?? false).toBe(false);
  });

  it("keeps an unknown level in a signed file as its string", async () => {
    const machine = await verified(machinePayloadJsonWithAttributes({ fingerprint_strength: "HARDWARE_ATTESTED" }));

    expect(fingerprintStrengthOf(machine.attributes)).toBe("HARDWARE_ATTESTED");
  });
});
