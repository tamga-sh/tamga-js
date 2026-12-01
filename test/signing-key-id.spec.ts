/**
 * `kid` computation, against vectors this repository did not generate.
 *
 * The vectors come from `test/fixtures/signing-keys/signing-key-ids.json` —
 * produced by an independent SHA-256 implementation and confirmed against
 * `tamga-rust`'s committed vector. See that directory's `PROVENANCE.md` for why
 * a self-generated vector would be worthless here: this repo has already
 * shipped a green suite over a verifier that could not read anything the server
 * emitted, because the fixture builder made the identical mistake on the other
 * side.
 *
 * The file is read from disk and iterated, so a vector added to it is exercised
 * with no edit to this spec.
 */

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import { signingKeyId, UNBACKFILLED_ACCOUNT_KEY_ID, SIGNING_KEY_ID_LENGTH } from "../src/crypto/keyId.js";

interface KeyIdVectors {
  vectors: { name: string; publicKey: string; kid: string; note: string }[];
  negative: {
    name: string;
    publicKey: string;
    correctKid: string;
    wrongKidIfDecodedFirst: string;
    note: string;
  };
}

const vectorPath = fileURLToPath(
  new URL("./fixtures/signing-keys/signing-key-ids.json", import.meta.url),
);
const fixtures = JSON.parse(readFileSync(vectorPath, "utf8")) as KeyIdVectors;

describe("signingKeyId reproduces the server's key_id()", () => {
  it("has vectors to run at all", () => {
    // Guards against a fixture that silently became empty — an `it.each` over
    // an empty array reports as a pass.
    expect(fixtures.vectors.length).toBeGreaterThanOrEqual(5);
  });

  it.each(fixtures.vectors)("$name — $note", ({ publicKey, kid }) => {
    expect(signingKeyId(publicKey)).toBe(kid);
  });

  it.each(fixtures.vectors)("$name is 16 lowercase hex characters", ({ publicKey }) => {
    const kid = signingKeyId(publicKey);
    expect(kid).toHaveLength(SIGNING_KEY_ID_LENGTH);
    expect(kid).toMatch(/^[0-9a-f]{16}$/);
  });
});

describe("the base64-string-versus-decoded-bytes trap", () => {
  /**
   * ⚠️ The assertion that actually bites. The server hands `key_id` the stored
   * base64 **string**, never the 32 decoded bytes, and the natural assumption
   * is the wrong one. A port that decodes first produces a plausible id that
   * matches nothing the server emits, so every authentic file reports as signed
   * by an unknown key.
   *
   * Both halves are asserted on purpose: the positive alone does not name what
   * went wrong when it fails, and — more importantly — it does not prove the
   * implementation isn't arriving at the right answer by some other route.
   */
  it("hashes the base64 string, and specifically does not hash the decoded bytes", () => {
    const { publicKey, correctKid, wrongKidIfDecodedFirst } = fixtures.negative;

    expect(signingKeyId(publicKey)).toBe(correctKid);
    expect(signingKeyId(publicKey)).not.toBe(wrongKidIfDecodedFirst);
  });

  it("the two ids really are different, so the assertion above is not vacuous", () => {
    // If the fixture ever carried the same value twice, the `not.toBe` above
    // would pass against a decode-first implementation.
    expect(fixtures.negative.correctKid).not.toBe(fixtures.negative.wrongKidIfDecodedFirst);
  });
});

describe("the unbackfilled-account key id", () => {
  it("is the id of the empty string", () => {
    // `check_out_license.rs` passes `ed25519_public_key.unwrap_or_default()`,
    // so an account whose key column was never populated signs every file with
    // this one id.
    expect(signingKeyId("")).toBe(UNBACKFILLED_ACCOUNT_KEY_ID);
  });

  it("matches the value the independent vector set carries", () => {
    const vector = fixtures.vectors.find((v) => v.publicKey === "");
    expect(vector).toBeDefined();
    expect(UNBACKFILLED_ACCOUNT_KEY_ID).toBe(vector?.kid);
  });
});

/**
 * The strongest evidence available in this repository: the `kid` rule checked
 * against certificates the **server itself** minted.
 *
 * `test/fixtures/machine-file-v2/manifest.json` records, for each of the 12
 * server-produced machine files, both the `kid` the server stamped into the
 * signed payload and the base64 public key it signed with. If `signingKeyId`
 * reproduces the server's `key_id()`, hashing the manifest's `public_key_b64`
 * must reproduce the manifest's `kid` — for every entry, with no exceptions.
 *
 * Unlike `signing-key-ids.json`, which is independent of this SDK but still not
 * the server, these values came out of the server's own encoder. See
 * `test/fixtures/machine-file-v2/PROVENANCE.md`.
 */
interface MachineFileManifestEntry {
  scheme: string;
  kid: string;
  public_key_b64: string;
}

const manifest = JSON.parse(
  readFileSync(
    fileURLToPath(new URL("./fixtures/machine-file-v2/manifest.json", import.meta.url)),
    "utf8",
  ),
) as Record<string, MachineFileManifestEntry>;

describe("the server's own certificates agree with signingKeyId", () => {
  const entries = Object.entries(manifest);

  it("has certificates to check", () => {
    expect(entries.length).toBe(12);
  });

  /**
   * The server stamps `key_id(<account Ed25519 public key>)` into every file,
   * whichever scheme signed it (see the README of the server-regenerated
   * fixtures). So the kid is the hash of the signing key **only for Ed25519
   * files**. For an ECDSA or RSA file it names the account's Ed25519 key, which
   * signed nothing there: the manifest records the scheme's own key, and the
   * Ed25519 key behind the kid is not part of the fixtures.
   */
  it.each(entries.filter(([, entry]) => entry.scheme === "Ed25519Sign"))(
    "%s — the stamped kid is the hash of the key that signed it",
    (_name, entry) => {
      expect(signingKeyId(entry.public_key_b64)).toBe(entry.kid);
    },
  );

  it.each(entries.filter(([, entry]) => entry.scheme !== "Ed25519Sign"))(
    "%s — the stamped kid names the account's Ed25519 key, not the key that signed the file",
    (_name, entry) => {
      expect(entry.kid).toMatch(/^[0-9a-f]{16}$/);
      expect(signingKeyId(entry.public_key_b64)).not.toBe(entry.kid);
    },
  );

  /**
   * One kid per scheme group: each group was generated with its own account key
   * set, so four groups give four kids. Settled by measurement; it does not
   * change what this SDK does — a key set holds Ed25519 keys only, so a
   * non-Ed25519 file cannot be verified through one either way.
   */
  it("stamps one kid per generated account key set: four groups, four kids", () => {
    const kids = new Set(entries.map(([, entry]) => entry.kid));
    const schemes = new Set(entries.map(([, entry]) => entry.scheme));

    expect(kids.size).toBe(4);
    expect(kids.size).toBe(schemes.size);
  });
});
