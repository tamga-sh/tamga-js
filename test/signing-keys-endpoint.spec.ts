/**
 * `GET /signing-keys` — `listSigningKeys` and `getSigningKeySet`.
 *
 * The response shape is transcribed from the server's `accounts/serializer.rs`:
 * resource `id` is the `kid` (not a UUID), and `publicKey` is the one camelCase
 * attribute in an otherwise snake_case resource.
 */

import { afterEach, describe, expect, it, vi } from "vitest";

import { TamgaClient } from "../src/client.js";
import { SigningKeySet } from "../src/checkout/keySet.js";
import { ForbiddenError } from "../src/errors.js";
import { lastCall, mockApiError, mockJsonApiResponse } from "./helpers/mockFetch.js";
import { fixedKey, kidOfSpki } from "./helpers/mlDsa.js";

const KEY = fixedKey("endpoint");
const ZERO_KEY_B64 = KEY.spkiBase64;
const ZERO_KEY_KID = kidOfSpki(KEY.spki);
const NEW_KEY = fixedKey("endpoint: after rotation");
const NEW_KEY_KID = kidOfSpki(NEW_KEY.spki);

function client(): TamgaClient {
  return new TamgaClient({
    accountId: "acct_1",
    baseUrl: "https://api.tamga.sh",
    auth: { kind: "bearer", token: "tok_1" },
  });
}

/** The two-key response an account that has rotated once returns. */
function rotatedAccountKeys(): unknown[] {
  return [
    {
      type: "signing-keys",
      id: NEW_KEY_KID,
      attributes: {
        algorithm: "ml_dsa_87",
        publicKey: NEW_KEY.spkiBase64,
        status: "active",
        created: "2026-06-01T00:00:00Z",
      },
    },
    {
      type: "signing-keys",
      id: ZERO_KEY_KID,
      attributes: {
        algorithm: "ml_dsa_87",
        publicKey: ZERO_KEY_B64,
        status: "retired",
        created: "2026-01-01T00:00:00Z",
        retired: "2026-06-01T00:00:00Z",
      },
    },
  ];
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("listSigningKeys", () => {
  it("GETs the account-scoped /signing-keys route", async () => {
    const fetchMock = mockJsonApiResponse(rotatedAccountKeys());

    await client().listSigningKeys();

    const [url, init] = lastCall(fetchMock);
    expect(url.pathname).toBe("/v1/accounts/acct_1/signing-keys");
    expect(init.method).toBe("GET");
  });

  it("returns the retired key as well as the active one", async () => {
    // The whole point of the route. A response filtered to active keys cannot
    // verify anything issued before the last rotation.
    mockJsonApiResponse(rotatedAccountKeys());

    const keys = await client().listSigningKeys();

    expect(keys).toHaveLength(2);
    expect(keys.map((k) => k.attributes.status)).toEqual(["active", "retired"]);
  });

  it("reads the id as the kid, not a UUID", async () => {
    mockJsonApiResponse(rotatedAccountKeys());

    const keys = await client().listSigningKeys();

    expect(keys[0]?.id).toBe(NEW_KEY_KID);
    expect(keys[0]?.id).not.toMatch(/-/);
  });

  it("reads publicKey from the camelCase wire name", async () => {
    mockJsonApiResponse(rotatedAccountKeys());

    const keys = await client().listSigningKeys();

    expect(keys[0]?.attributes.publicKey).toBe(NEW_KEY.spkiBase64);
  });

  it("leaves retired absent on an active key rather than nulling it", async () => {
    mockJsonApiResponse(rotatedAccountKeys());

    const keys = await client().listSigningKeys();

    expect(keys[0]?.attributes.retired).toBeUndefined();
    expect(keys[1]?.attributes.retired).toBe("2026-06-01T00:00:00Z");
  });

  it("surfaces the license-key role's 403 as ForbiddenError", async () => {
    // Gated on `account.read`, which the license-key role does not hold. No
    // amount of account configuration changes this, so it must not look like a
    // retryable auth failure.
    mockApiError(403, "FORBIDDEN");

    await expect(client().listSigningKeys()).rejects.toThrow(ForbiddenError);
  });
});

describe("getSigningKeySet", () => {
  it("returns a set indexed by the computed kids, retired key marked", async () => {
    mockJsonApiResponse(rotatedAccountKeys());

    const keySet = await client().getSigningKeySet();

    expect(keySet).toBeInstanceOf(SigningKeySet);
    expect(keySet.keyIds).toEqual([NEW_KEY_KID, ZERO_KEY_KID]);
    expect(keySet.isRetired(NEW_KEY_KID)).toBe(false);
    expect(keySet.isRetired(ZERO_KEY_KID)).toBe(true);
    expect(keySet.mismatches).toEqual([]);
  });

  it("leaves out and flags a key served under an id that is not its kid", async () => {
    mockJsonApiResponse([
      {
        type: "signing-keys",
        id: "aaaaaaaaaaaaaaaa",
        attributes: {
          algorithm: "ml_dsa_87",
          publicKey: ZERO_KEY_B64,
          status: "active",
          created: "2026-06-01T00:00:00Z",
        },
      },
    ]);

    const keySet = await client().getSigningKeySet();

    expect(keySet.size).toBe(0);
    expect(keySet.mismatches).toHaveLength(1);
    expect(keySet.mismatches[0]?.servedKeyId).toBe("aaaaaaaaaaaaaaaa");
    expect(keySet.mismatches[0]?.computedKeyId).toBe(ZERO_KEY_KID);
  });

  it("skips an unusable published key without failing the whole set", async () => {
    mockJsonApiResponse([
      {
        type: "signing-keys",
        id: "bbbbbbbbbbbbbbbb",
        attributes: {
          algorithm: "ml-dsa-44",
          publicKey: ZERO_KEY_B64,
          status: "active",
          created: "2026-06-01T00:00:00Z",
        },
      },
      ...rotatedAccountKeys(),
    ]);

    const keySet = await client().getSigningKeySet();

    expect(keySet.size).toBe(2);
    expect(keySet.has("bbbbbbbbbbbbbbbb")).toBe(false);
  });

  it("returns an empty set for an account with no published keys", async () => {
    mockJsonApiResponse([]);

    const keySet = await client().getSigningKeySet();

    expect(keySet.size).toBe(0);
  });
});
