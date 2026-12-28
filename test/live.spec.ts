/**
 * Integration group against a running Tamga API. It runs only when
 * TAMGA_TEST_URL, TAMGA_TEST_ACCOUNT and TAMGA_TEST_LICENSE_KEY are all set;
 * the license's policy must allow license-key authentication.
 */
import { describe, expect, it } from "vitest";

import { InstallationIdentity, TamgaClient, type InstallationStorage } from "../src/index.js";

const { TAMGA_TEST_URL: url, TAMGA_TEST_ACCOUNT: account, TAMGA_TEST_LICENSE_KEY: key } = process.env;

describe.runIf(url && account && key)("live server: installation identity and heartbeat sequence", () => {
  it("activates, sends two sequenced heartbeats and deactivates", { timeout: 60_000 }, async () => {
    let data: Uint8Array | undefined;
    const storage: InstallationStorage = {
      load: () => Promise.resolve(data),
      store: (next) => {
        data = next;
        return Promise.resolve();
      },
    };
    const identity = new InstallationIdentity(storage);
    const client = new TamgaClient({
      accountId: account as string,
      baseUrl: url as string,
      auth: { kind: "license", key: key as string },
    });
    const { license } = await client.validateByKey(key as string);

    const activation = await client.activateMachine(license.id, await identity.fingerprint());
    const machineId = activation.machine?.id;
    expect(machineId, activation.meta.detail).toBeDefined();
    try {
      const first = await client.pingHeartbeatWithSequence(machineId as string, identity);
      expect(first.sequenceStatus).toBe("ENROLLED");
      const second = await client.pingHeartbeatWithSequence(machineId as string, identity);
      expect(second.sequenceStatus).toBe("OK");
    } finally {
      await client.deleteMachine(machineId as string);
    }
  });
});
