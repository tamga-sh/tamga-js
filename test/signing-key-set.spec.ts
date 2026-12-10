/**
 * `SigningKeySet` construction and lookup.
 *
 * The set is what turns "this file does not verify" into a question with two
 * different answers, so its two builders have deliberately opposite policies on
 * a bad key and both are pinned here.
 */

import { describe, expect, it } from "vitest";

import { SigningKeySet, isWellFormedKeyId } from "../src/checkout/keySet.js";
import { signingKeyId } from "../src/crypto/keyId.js";
import { SigningKeyError } from "../src/errors.js";
import type { SigningKey } from "../src/models/signingKey.js";
import { fixedKey, kidOfSpki, vectorKey } from "./helpers/mlDsa.js";

const KEY_A = fixedKey("set-a");
const KEY_B = fixedKey("set-b");
/** Two well-formed keys; named after the old tests' stand-ins to keep the cases comparable. */
const ZERO_KEY_B64 = KEY_A.spkiBase64;
const ZERO_KEY_KID = kidOfSpki(KEY_A.spki);
const SEQUENTIAL_KEY_B64 = KEY_B.spkiBase64;
const SEQUENTIAL_KEY_KID = kidOfSpki(KEY_B.spki);

function resource(
  id: string,
  overrides: Partial<SigningKey["attributes"]> = {},
): SigningKey {
  return {
    id,
    type: "signing-keys",
    attributes: {
      algorithm: "ml_dsa_87",
      publicKey: ZERO_KEY_B64,
      status: "retired",
      created: "2026-01-01T00:00:00Z",
      ...overrides,
    },
  };
}

describe("SigningKeySet.fromPublicKeys — the offline, keys-in-the-binary path", () => {
  it("indexes an embedded key by its computed kid", () => {
    const set = SigningKeySet.fromPublicKeys([ZERO_KEY_B64]);

    expect(set.size).toBe(1);
    expect(set.has(ZERO_KEY_KID)).toBe(true);
    expect(set.find(ZERO_KEY_KID)).toEqual(KEY_A.spki);
    expect(set.keyIds).toEqual([ZERO_KEY_KID]);
  });

  it("computes each id with the same rule the server uses", () => {
    const set = SigningKeySet.fromPublicKeys([ZERO_KEY_B64, SEQUENTIAL_KEY_B64]);

    expect(set.keyIds).toEqual([signingKeyId(ZERO_KEY_B64), signingKeyId(SEQUENTIAL_KEY_B64)]);
    expect(set.keyIds).toEqual([ZERO_KEY_KID, SEQUENTIAL_KEY_KID]);
  });

  it("indexes the shared conformance vector's key under the published kid", () => {
    const vector = vectorKey();
    expect(SigningKeySet.fromPublicKeys([vector.spkiBase64]).keyIds).toEqual([vector.kid]);
  });

  it("fails loudly on a mistyped key rather than silently dropping it", () => {
    // The alternative — skipping it — produces a set that reports every genuine
    // file as signed by an unknown key, at runtime, in the field.
    expect(() => SigningKeySet.fromPublicKeys(["not base64 at all"])).toThrow(SigningKeyError);
    expect(() => SigningKeySet.fromPublicKeys(["QUJD"])).toThrow(/2614-byte ML-DSA-87/);

    try {
      SigningKeySet.fromPublicKeys(["QUJD"]);
      expect.unreachable("a 3-byte key must not build a set");
    } catch (error) {
      expect(error).toBeInstanceOf(SigningKeyError);
      expect((error as SigningKeyError).kind).toBe("invalid-key");
    }
  });

  it("refuses a key that is not an ML-DSA-87 SPKI, whatever else it is", () => {
    // A 32-byte raw Ed25519 key, a P-256 SPKI, the 2592-byte raw ML-DSA-87 key,
    // an ML-DSA-65 SPKI prefix on the right length, and a truncated SPKI.
    const p256Spki = Buffer.from(
      "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbvXGCDzy8rZwk+ZTVvCBqzCIyjdL7P1d4mUuPrEmSoAtNEYBPnTxxOvARmUOeCm9xrG0hXx43TqAAlPPqUZuag==",
      "base64",
    ).toString("base64");
    const otherOid = Buffer.from(KEY_A.spki);
    otherOid[16] = 0x12; // the last OID byte: id-ml-dsa-65
    for (const bad of [
      Buffer.alloc(32).toString("base64"),
      p256Spki,
      Buffer.from(KEY_A.spki.subarray(22)).toString("base64"),
      otherOid.toString("base64"),
      Buffer.from(KEY_A.spki.subarray(0, 2613)).toString("base64"),
      Buffer.concat([KEY_A.spki, Buffer.from([0])]).toString("base64"),
    ]) {
      expect(() => SigningKeySet.fromPublicKeys([bad])).toThrow(SigningKeyError);
    }
  });

  it("ignores a repeated key rather than double-listing it", () => {
    const set = SigningKeySet.fromPublicKeys([ZERO_KEY_B64, ZERO_KEY_B64]);
    expect(set.size).toBe(1);
  });

  it("records no mismatches — it derives every id itself", () => {
    expect(SigningKeySet.fromPublicKeys([ZERO_KEY_B64]).mismatches).toEqual([]);
  });
});

describe("SigningKeySet.fromPublicKeys liveness", () => {
  it("holds every pinned key as live unless the application passes it as retired", () => {
    const set = SigningKeySet.fromPublicKeys([ZERO_KEY_B64], { retired: [SEQUENTIAL_KEY_B64] });

    expect([...set.keyIds].sort()).toEqual([SEQUENTIAL_KEY_KID, ZERO_KEY_KID].sort());
    expect(set.has(SEQUENTIAL_KEY_KID)).toBe(true);
    expect(set.isLive(ZERO_KEY_KID)).toBe(true);
    expect(set.isLive(SEQUENTIAL_KEY_KID)).toBe(false);
    expect(SigningKeySet.fromPublicKeys([ZERO_KEY_B64]).isLive(ZERO_KEY_KID)).toBe(true);
  });

  it("treats a key listed both as current and as retired as retired", () => {
    const set = SigningKeySet.fromPublicKeys([ZERO_KEY_B64], { retired: [ZERO_KEY_B64] });
    expect(set.size).toBe(1);
    expect(set.isLive(ZERO_KEY_KID)).toBe(false);
  });

  it("is as strict about a retired key as about a current one", () => {
    expect(() => SigningKeySet.fromPublicKeys([ZERO_KEY_B64], { retired: ["QUJD"] })).toThrow(SigningKeyError);
  });
});

describe("SigningKeySet.fromResources — the published-key-set path", () => {
  /** A published resource for `key`, served under its own computed kid unless `id` says otherwise. */
  function published(
    key: { spki: Uint8Array; spkiBase64: string },
    overrides: Partial<SigningKey["attributes"]> = {},
    id = kidOfSpki(key.spki),
  ): SigningKey {
    return resource(id, { publicKey: key.spkiBase64, ...overrides });
  }

  const KEY_C = fixedKey("set-c");
  const KEY_D = fixedKey("set-d");

  it("indexes each key by the kid computed from its own public key", () => {
    const set = SigningKeySet.fromResources([resource(ZERO_KEY_KID)]);

    expect(set.keyIds).toEqual([ZERO_KEY_KID]);
    expect(set.find(ZERO_KEY_KID)).toEqual(KEY_A.spki);
  });

  it("keeps retired keys — dropping them is the defect, not the fix", () => {
    const set = SigningKeySet.fromResources([
      published(KEY_A, { status: "active" }),
      published(KEY_B, { status: "retired", retired: "2026-06-01T00:00:00Z" }),
    ]);

    expect(set.size).toBe(2);
    expect(set.has(SEQUENTIAL_KEY_KID)).toBe(true);
  });

  it.each([
    ["active, no retired value", { status: "active" }, true],
    ["retired", { status: "retired", retired: "2026-06-01T00:00:00Z" }, false],
    ["active but with a retired value", { status: "active", retired: "2026-06-01T00:00:00Z" }, false],
    ["an unknown status", { status: "compromised" }, false],
    ["a differently cased status", { status: "Active" }, false],
    ["an empty status", { status: "" }, false],
    ["a missing status", { status: undefined as unknown as string }, false],
  ] as const)("treats a fetched key with %s as live: %s", (_label, attributes, live) => {
    const set = SigningKeySet.fromResources([published(KEY_A, attributes)]);
    expect(set.has(ZERO_KEY_KID)).toBe(true);
    expect(set.isLive(ZERO_KEY_KID)).toBe(live);
  });

  it("is not live for a kid it does not hold", () => {
    expect(SigningKeySet.fromResources([published(KEY_A, { status: "active" })]).isLive("0000000000000000")).toBe(false);
  });

  it("skips one unusable row without stranding the others", () => {
    // A future algorithm, a key that does not decode and one too short are
    // all skipped; the ML-DSA-87 row after them still verifies its files.
    const set = SigningKeySet.fromResources([
      published(KEY_A, { algorithm: "ml-dsa-44" }),
      published(KEY_B, { publicKey: "!!!not base64!!!" }),
      published(KEY_C, { publicKey: "QUJD" }),
      published(KEY_D),
    ]);

    expect(set.keyIds).toEqual([kidOfSpki(KEY_D.spki)]);
  });

  it("accepts an unknown status, because a key history is not re-issuable", () => {
    const set = SigningKeySet.fromResources([published(KEY_A, { status: "compromised" })]);
    expect(set.has(ZERO_KEY_KID)).toBe(true);
  });

  it("matches the algorithm case-insensitively", () => {
    const set = SigningKeySet.fromResources([published(KEY_A, { algorithm: "ML_DSA_87" })]);
    expect(set.size).toBe(1);
  });

  it("skips a retired-era key of any other algorithm that the server may still list", () => {
    const set = SigningKeySet.fromResources([
      resource("6666666666666666", { algorithm: "ed25519", publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" }),
      resource("7777777777777777", { algorithm: "rsa" }),
    ]);
    expect(set.size).toBe(0);
  });

  it("skips a key served under an id that is not its own kid, and reports it", () => {
    // The served id is text in a response. Trusting it would let a response
    // file a key under another key's kid; the computed kid decides instead.
    const set = SigningKeySet.fromResources([
      published(KEY_A, {}, "ffffffffffffffff"),
      published(KEY_B, {}, ZERO_KEY_KID),
      published(KEY_C),
    ]);

    expect(set.keyIds).toEqual([kidOfSpki(KEY_C.spki)]);
    expect(set.has("ffffffffffffffff")).toBe(false);
    expect(set.has(ZERO_KEY_KID)).toBe(false);
    expect(set.has(SEQUENTIAL_KEY_KID)).toBe(false);
    expect(set.mismatches).toEqual([
      { servedKeyId: "ffffffffffffffff", computedKeyId: ZERO_KEY_KID, publicKey: ZERO_KEY_B64 },
      { servedKeyId: ZERO_KEY_KID, computedKeyId: SEQUENTIAL_KEY_KID, publicKey: SEQUENTIAL_KEY_B64 },
    ]);
  });

  it("keeps the first of two rows with the same key", () => {
    const set = SigningKeySet.fromResources([
      published(KEY_A, { status: "active" }),
      published(KEY_A, { status: "retired" }),
    ]);
    expect(set.keyIds).toEqual([ZERO_KEY_KID]);
    expect(set.isLive(ZERO_KEY_KID)).toBe(true);
  });

  it("reports no mismatch when the server's id agrees with the computed one", () => {
    const set = SigningKeySet.fromResources([resource(ZERO_KEY_KID)]);
    expect(set.mismatches).toEqual([]);
  });
});

describe("lookup", () => {
  it("matches exactly and case-sensitively", () => {
    const set = SigningKeySet.fromPublicKeys([ZERO_KEY_B64]);

    expect(set.find(ZERO_KEY_KID.toUpperCase())).toBeUndefined();
    expect(set.find(ZERO_KEY_KID.slice(0, -1))).toBeUndefined();
    expect(set.find("")).toBeUndefined();
  });

  it("an empty set builds and finds nothing", () => {
    const set = SigningKeySet.fromResources([]);

    expect(set.size).toBe(0);
    expect(set.keyIds).toEqual([]);
    expect(set.find(ZERO_KEY_KID)).toBeUndefined();
    expect(SigningKeySet.fromPublicKeys([]).size).toBe(0);
  });

  it("exposes keyIds as a copy, so a caller cannot mutate the set", () => {
    const set = SigningKeySet.fromPublicKeys([ZERO_KEY_B64]);
    (set.keyIds as string[]).push("tampered");

    expect(set.keyIds).toEqual([ZERO_KEY_KID]);
  });
});

describe("isWellFormedKeyId", () => {
  it("accepts exactly 16 lowercase hex characters", () => {
    expect(isWellFormedKeyId(ZERO_KEY_KID)).toBe(true);
    expect(isWellFormedKeyId("0123456789abcdef")).toBe(true);
  });

  it("rejects the wrong length, uppercase, and non-hex", () => {
    expect(isWellFormedKeyId("")).toBe(false);
    expect(isWellFormedKeyId(ZERO_KEY_KID.slice(1))).toBe(false);
    expect(isWellFormedKeyId(`${ZERO_KEY_KID}0`)).toBe(false);
    expect(isWellFormedKeyId(ZERO_KEY_KID.toUpperCase())).toBe(false);
    expect(isWellFormedKeyId("51643eac9777b63g")).toBe(false);
  });
});
