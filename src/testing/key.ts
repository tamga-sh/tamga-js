/**
 * A throwaway ML-DSA-87 signing key for tests.
 *
 * Signs through `@noble/post-quantum`, the same pure-TypeScript implementation
 * Deno, Bun and browsers verify with, so it works on every runtime this SDK
 * supports. Nothing here can import a key from any other format: a key exists
 * only as a fresh random one or as a 32-byte seed the caller made up.
 *
 * TEST-ONLY. See {@link TestSigningKey}.
 */

import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

import { base64Encode } from "../internal/base64.js";
import { signingKeyId, SIGNING_CONTEXTS, type SigningContext } from "@tamga/sdk";

/** The fixed 22-byte `SubjectPublicKeyInfo` prefix of an ML-DSA-87 key (`id-ml-dsa-87`). */
const SPKI_PREFIX = Uint8Array.from([
  0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13, 0x03, 0x82,
  0x0a, 0x21, 0x00,
]);

/** Length of the FIPS 204 seed `ξ` a key can be derived from, in bytes. */
export const TEST_KEY_SEED_LENGTH = 32;

const ENCODER = new TextEncoder();
const KNOWN_CONTEXTS: ReadonlySet<string> = new Set(Object.values(SIGNING_CONTEXTS));

/**
 * A throwaway ML-DSA-87 key pair that signs exactly the way the Tamga server
 * does: pure ML-DSA-87 (FIPS 204) with the format's context string.
 *
 * **Test-only.** Use it to build the signed artefacts your own tests feed to
 * this SDK's verifiers, and nothing else:
 *
 * - never embed {@link TestSigningKey.publicKeyBase64} in a build you ship —
 *   anyone holding the matching seed (or this module) can then mint licence
 *   files your application accepts;
 * - never use it with real licences, machines or customer data;
 * - never log or print it. The key material is held in private fields, so
 *   `console.log(key)` and `JSON.stringify(key)` show only the `kid`.
 *
 * The private key cannot be read back out; keep the seed you pass to
 * {@link TestSigningKey.fromSeed} if you need the same key again.
 */
export class TestSigningKey {
  readonly #secretKey: Uint8Array;
  readonly #spki: Uint8Array;
  readonly #kid: string;

  private constructor(secretKey: Uint8Array, publicKey: Uint8Array) {
    const spki = new Uint8Array(SPKI_PREFIX.length + publicKey.length);
    spki.set(SPKI_PREFIX, 0);
    spki.set(publicKey, SPKI_PREFIX.length);
    this.#secretKey = secretKey;
    this.#spki = spki;
    this.#kid = signingKeyId(base64Encode(spki));
  }

  /** A fresh random key pair, from the platform CSPRNG. */
  static generate(): TestSigningKey {
    const { secretKey, publicKey } = ml_dsa87.keygen();
    return new TestSigningKey(secretKey, publicKey);
  }

  /**
   * The key pair derived from a 32-byte FIPS 204 seed `ξ`, so a fixture can use
   * the same key on every run. The seed is copied; the same seed always gives
   * the same key (signatures stay randomised and differ run to run).
   *
   * @throws {RangeError} when `seed` is not exactly 32 bytes.
   */
  static fromSeed(seed: Uint8Array): TestSigningKey {
    if (!(seed instanceof Uint8Array) || seed.length !== TEST_KEY_SEED_LENGTH) {
      throw new RangeError(`an ML-DSA-87 seed is exactly ${TEST_KEY_SEED_LENGTH} bytes`);
    }
    const { secretKey, publicKey } = ml_dsa87.keygen(new Uint8Array(seed));
    return new TestSigningKey(secretKey, publicKey);
  }

  /** The public key as `SubjectPublicKeyInfo` DER (2614 bytes), the form the verifiers take. A fresh copy. */
  get publicKeySpki(): Uint8Array {
    return new Uint8Array(this.#spki);
  }

  /**
   * The public key as standard base64 of {@link TestSigningKey.publicKeySpki}
   * — the encoding the server publishes, and what `SigningKeySet.fromPublicKeys`
   * takes.
   */
  get publicKeyBase64(): string {
    return base64Encode(this.#spki);
  }

  /** The key id: the first 8 bytes of SHA-384 over the SPKI, lower-case hex (16 characters). */
  get kid(): string {
    return this.#kid;
  }

  /**
   * Pure ML-DSA-87 over `message` under the FIPS 204 `context` of the format
   * being signed: a 4627-byte signature. `message` is signed as is (ML-DSA
   * hashes internally); the signature is randomised, so two calls differ.
   *
   * @throws {TypeError} when `context` is not one of `SIGNING_CONTEXTS`.
   */
  sign(message: Uint8Array, context: SigningContext): Uint8Array {
    if (typeof context !== "string" || !KNOWN_CONTEXTS.has(context)) {
      throw new TypeError("context must be one of SIGNING_CONTEXTS; use signWithRawContext for anything else");
    }
    return this.signWithRawContext(message, ENCODER.encode(context));
  }

  /**
   * As {@link TestSigningKey.sign} with arbitrary context bytes (at most 255).
   *
   * **For negative tests only** — to prove your code refuses a signature made
   * under the wrong context or none (`new Uint8Array()`). A Tamga verifier
   * accepts only the four contexts of `SIGNING_CONTEXTS`.
   */
  signWithRawContext(message: Uint8Array, context: Uint8Array): Uint8Array {
    return ml_dsa87.sign(message, this.#secretKey, { context });
  }

  /** Only the `kid`: a serialised key must never carry key material. */
  toJSON(): { kid: string } {
    return { kid: this.#kid };
  }
}
