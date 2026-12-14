import { createCipheriv, createDecipheriv } from "node:crypto";

import { describe, expect, it } from "vitest";

import { decryptAesGcm, encryptAesGcm } from "../src/crypto/aesGcm.js";
import { deriveOfflineStateKey, OFFLINE_STATE_AAD } from "../src/crypto/hkdf.js";
import { SIGNING_CONTEXTS } from "../src/crypto/mlDsa.js";

const encoder = new TextEncoder();

describe("offline bundle signing context", () => {
  it("is the wire-contract string of docs/sdk.md section 19.3", () => {
    expect(SIGNING_CONTEXTS.offlineBundle).toBe("tamga/offline-bundle/v1");
  });
});

describe("deriveOfflineStateKey", () => {
  it("matches an HKDF-SHA256 answer computed by Python cryptography", () => {
    // ikm = licence key, salt = "tamga:offline-state-v1",
    // info = account_id || 0x00 || product_id || 0x00 || fingerprint
    const key = deriveOfflineStateKey(
      "TAMGA-VECTOR-KEY-0001",
      "01936f3e-0000-7000-8000-00000000a001",
      "01936f3e-0000-7000-8000-00000000d001",
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );
    expect(Buffer.from(key).toString("hex")).toBe(
      "d2494c17898f0eb0f59276f8040d2f6468b96bc3f73c99a3235d156465c1263a",
    );
  });

  it("separates its fields with a zero byte, so moving a character across a boundary changes the key", () => {
    const a = deriveOfflineStateKey("k", "ab", "c", "f");
    const b = deriveOfflineStateKey("k", "a", "bc", "f");
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(false);
  });

  it("names the AAD of the sealed record", () => {
    expect(OFFLINE_STATE_AAD).toBe("tamga-offline-state/v1");
  });
});

describe("AES-256-GCM with additional authenticated data", () => {
  const key = new Uint8Array(32).fill(7);
  const plaintext = encoder.encode("sealed record");
  const aad = encoder.encode("tamga-offline-state/v1");

  it("seals so that node:crypto opens it with the same AAD", async () => {
    const { nonce, ciphertextAndTag } = await encryptAesGcm(plaintext, key, aad);
    const tag = ciphertextAndTag.slice(ciphertextAndTag.length - 16);
    const body = ciphertextAndTag.slice(0, ciphertextAndTag.length - 16);
    const decipher = createDecipheriv("aes-256-gcm", key, nonce);
    decipher.setAAD(Buffer.from(aad));
    decipher.setAuthTag(Buffer.from(tag));
    const opened = Buffer.concat([decipher.update(body), decipher.final()]);
    expect(opened.toString()).toBe("sealed record");
  });

  it("opens what node:crypto sealed with an AAD", async () => {
    const nonce = new Uint8Array(12).fill(3);
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(Buffer.from(aad));
    const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const sealed = new Uint8Array(Buffer.concat([body, cipher.getAuthTag()]));
    const opened = await decryptAesGcm(nonce, sealed, key, aad);
    expect(new TextDecoder().decode(opened)).toBe("sealed record");
  });

  it("refuses a different AAD, and a missing one, on open", async () => {
    const { nonce, ciphertextAndTag } = await encryptAesGcm(plaintext, key, aad);
    await expect(decryptAesGcm(nonce, ciphertextAndTag, key, encoder.encode("other"))).rejects.toThrow();
    await expect(decryptAesGcm(nonce, ciphertextAndTag, key)).rejects.toThrow();
  });

  it("keeps the AAD-less behaviour of the file formats", async () => {
    const { nonce, ciphertextAndTag } = await encryptAesGcm(plaintext, key);
    const opened = await decryptAesGcm(nonce, ciphertextAndTag, key);
    expect(new TextDecoder().decode(opened)).toBe("sealed record");
    await expect(decryptAesGcm(nonce, ciphertextAndTag, key, aad)).rejects.toThrow();
  });
});
